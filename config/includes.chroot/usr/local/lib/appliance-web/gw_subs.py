"""
Proxy subscription synchronization: schedule normalization, appliance-sub-sync timer management and subscription CRUD.
"""

import datetime
import hashlib
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import applog
import gw_common
import gw_profile
import metrics_logs_mgr
import sb_compile
import sb_nodes



log = applog.get_logger(__name__)

SUB_SYNC_TIMER_DROPIN = Path("/run/systemd/system/appliance-sub-sync.timer.d/override.conf")

SUB_SYNC_TIMER_UNIT = "appliance-sub-sync.timer"

SUB_UPDATE_SCHEDULES = {
    "manual": 0,
    "daily": 23 * 3600,
    "weekly": 6 * 86400 + 23 * 3600,
    "monthly": 29 * 86400 + 23 * 3600,
}

def _normalize_sub_schedule(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if val in SUB_UPDATE_SCHEDULES:
        return val
    return "manual"

def reconcile_sub_sync_timer() -> dict:
    """Enable/stop RAM-only appliance-sub-sync.timer based on whether any subscription uses auto-update."""
    auto_count = 0
    for eng in ("sing-box", "mirage-rs"):
        try:
            prof = gw_profile.load_gateway_profile(eng)
            for s in (prof.get("subscriptions") or []):
                if s.get("enabled", True) and _normalize_sub_schedule(s.get("update_schedule")) != "manual":
                    auto_count += 1
        except Exception as exc:
            log.warning("Failed reading gateway profile while reconciling subscription timer: %s", exc)

    has_systemd = Path("/run/systemd/system").is_dir()
    if auto_count > 0:
        dropin = (
            "# Managed in RAM by appliance-web from proxy profile subscriptions\n"
            "[Timer]\n"
            "OnCalendar=\n"
            "OnCalendar=*-*-* 04:30:00\n"
            "RandomizedDelaySec=20m\n"
            "Persistent=false\n"
        )
        prev_dropin = SUB_SYNC_TIMER_DROPIN.read_text(encoding="utf-8") if SUB_SYNC_TIMER_DROPIN.is_file() else ""
        dropin_changed = prev_dropin != dropin
        if dropin_changed:
            SUB_SYNC_TIMER_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            tmp = SUB_SYNC_TIMER_DROPIN.with_suffix(".conf.tmp")
            tmp.write_text(dropin, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, SUB_SYNC_TIMER_DROPIN)
        if has_systemd:
            is_act = gw_common._run(["systemctl", "is-active", "--quiet", SUB_SYNC_TIMER_UNIT], timeout=5).returncode == 0
            if dropin_changed:
                gw_common._run(["systemctl", "daemon-reload"], timeout=15)
            if dropin_changed or not is_act:
                gw_common._run(["systemctl", "restart", SUB_SYNC_TIMER_UNIT], timeout=15)
    else:
        if has_systemd and gw_common._run(["systemctl", "is-active", "--quiet", SUB_SYNC_TIMER_UNIT], timeout=5).returncode == 0:
            gw_common._run(["systemctl", "stop", SUB_SYNC_TIMER_UNIT], timeout=15)
        removed = False
        try:
            if SUB_SYNC_TIMER_DROPIN.is_file():
                SUB_SYNC_TIMER_DROPIN.unlink()
                removed = True
            if SUB_SYNC_TIMER_DROPIN.parent.is_dir() and not any(SUB_SYNC_TIMER_DROPIN.parent.iterdir()):
                SUB_SYNC_TIMER_DROPIN.parent.rmdir()
        except OSError:
            pass
        if has_systemd and removed:
            gw_common._run(["systemctl", "daemon-reload"], timeout=15)

    return {"active": auto_count > 0, "scheduled_subscriptions": auto_count}

def run_scheduled_subscription_sync(force: bool = False) -> dict:
    """Refresh all due subscriptions across sing-box and mirage-rs; reload active engine if its nodes updated."""
    now_ts = int(time.time())
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    active_bucket = "mirage-rs" if active_eng == "mirage-rs" else ("sing-box" if active_eng in ("sing-box", "sing-box-ebpf") else "")
    updated = []
    errors = []
    touched_buckets = set()

    for bucket in ("sing-box", "mirage-rs"):
        prof = gw_profile.load_gateway_profile(bucket)
        for s in list(prof.get("subscriptions") or []):
            sched = _normalize_sub_schedule(s.get("update_schedule"))
            min_age = SUB_UPDATE_SCHEDULES.get(sched, 0)
            if not s.get("enabled", True) or min_age <= 0:
                continue
            last_ts = int(s.get("updated_ts") or 0)
            if not force and last_ts > 0 and (now_ts - last_ts) < min_age:
                continue
            try:
                res = sync_subscription(sub_id=str(s.get("id") or ""), engine=bucket, reconcile_timer=False)
                updated.append({"engine": bucket, "id": s.get("id"), "name": s.get("name"), "nodes": res.get("added_count", 0)})
                touched_buckets.add(bucket)
            except Exception as exc:
                errors.append({"engine": bucket, "id": s.get("id"), "name": s.get("name"), "error": str(exc)})

    reloaded_engine = ""
    if st.get("running") and active_bucket and active_bucket in touched_buckets:
        try:
            prof = gw_profile.load_gateway_profile(active_bucket)
            gw_profile.apply_gateway_profile(prof, engine=active_eng, activate=True)
            reloaded_engine = active_eng
        except Exception as exc:
            errors.append({"engine": active_eng, "error": f"reload failed: {exc}"})

    return {"ok": len(errors) == 0, "updated": updated, "errors": errors, "reloaded_engine": reloaded_engine}

def sync_subscription(
    sub_id: str = "",
    name: str = "",
    url: str = "",
    engine: str = "",
    update_schedule: str = "",
    reconcile_timer: bool = True,
) -> dict:
    """Create or update a persisted subscription and refresh only its owned nodes in the engine's isolated profile."""
    eng = "mirage-rs" if str(engine or "").strip() == "mirage-rs" else "sing-box"
    with gw_common._config_lock():
        prof = gw_profile.load_gateway_profile(eng)
        subs = list(prof.get("subscriptions") or [])
        sid = str(sub_id or "").strip()
        existing_sub = next((s for s in subs if s["id"] == sid), None) if sid else None

        target_url = str(url or (existing_sub["url"] if existing_sub else "")).strip()
        if not target_url:
            raise ValueError("Subscription URL is required.")
        parsed_u = urllib.parse.urlsplit(target_url)
        default_name = parsed_u.hostname or "Subscription"
        sub_name = str(name or (existing_sub["name"] if existing_sub else "") or default_name).strip()[:64]
        if str(update_schedule or "").strip():
            sched_raw = str(update_schedule).strip().lower()
            if sched_raw not in SUB_UPDATE_SCHEDULES:
                raise ValueError(f"Unsupported subscription update_schedule '{sched_raw}'.")
            sub_sched = sched_raw
        else:
            sub_sched = _normalize_sub_schedule(existing_sub.get("update_schedule") if existing_sub else "manual")
        if not sid:
            sid = "sub-" + hashlib.sha256(f"{target_url}:{time.time()}".encode("utf-8")).hexdigest()[:8]

    fetched = sb_nodes.fetch_and_parse_subscription(target_url)
    raw_nodes = fetched.get("outbounds") or []
    warns = list(fetched.get("warnings") or [])
    if eng == "mirage-rs":
        compat = [ob for ob in raw_nodes if str(ob.get("type") or "").lower() in sb_compile.MIRAGE_SUPPORTED_NODE_TYPES]
        skipped = len(raw_nodes) - len(compat)
        if skipped > 0:
            warns.append(f"Skipped {skipped} non-Mirage node(s); Mirage-rs supports mirage/pyreality/shadowsocks/wireguard.")
        raw_nodes = compat

    with gw_common._config_lock():
        # Re-read profile after network I/O so concurrent edits to other subs/nodes/rules are never clobbered
        prof = gw_profile.load_gateway_profile(eng)
        subs = list(prof.get("subscriptions") or [])
        existing_sub = next((s for s in subs if s["id"] == sid), None)

        # Remember previous selector/urltest/enabled flags for nodes in this subscription
        prev_prefs = {
            n["tag"]: (bool(n.get("in_selector", True)), bool(n.get("in_urltest", False)), bool(n.get("enabled", True)))
            for n in (prof.get("nodes") or [])
            if n.get("sub_id") == sid and n.get("tag")
        }
        kept_nodes = [n for n in (prof.get("nodes") or []) if n.get("sub_id") != sid]
        used_tags = {n.get("tag") for n in kept_nodes} | {
            "direct", "block",
            (prof.get("groups") or {}).get("selector_tag", "proxy"),
            (prof.get("groups") or {}).get("urltest_tag", "auto"),
        }

        rename_map = {}
        new_nodes = []
        for ob in raw_nodes:
            item = dict(ob)
            orig_tag = str(item.get("tag") or item.get("type") or "node").strip()
            tag = orig_tag
            seq = 2
            while tag in used_tags:
                tag = f"{orig_tag}-{seq}"
                seq += 1
            if tag != orig_tag:
                rename_map[orig_tag] = tag
            item["tag"] = tag
            item["sub_id"] = sid
            is_underlay = str(item.get("type") or "").lower() == "shadowtls"
            if tag in prev_prefs:
                item["in_selector"], item["in_urltest"], item["enabled"] = prev_prefs[tag]
            else:
                item.setdefault("in_selector", not is_underlay)
                item.setdefault("in_urltest", False)
                item.setdefault("enabled", True)
            used_tags.add(tag)
            new_nodes.append(item)

        for item in new_nodes:
            if item.get("detour") and item["detour"] in rename_map:
                item["detour"] = rename_map[item["detour"]]

        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        sub_rec = {
            "id": sid,
            "name": sub_name,
            "url": target_url,
            "update_schedule": sub_sched,
            "updated_at": now_str,
            "updated_ts": int(time.time()),
            "node_count": len(new_nodes),
            "enabled": True,
        }
        if existing_sub:
            subs = [sub_rec if s["id"] == sid else s for s in subs]
        else:
            subs.append(sub_rec)

        prof["subscriptions"] = subs
        prof["nodes"] = kept_nodes + new_nodes
        saved = gw_profile.save_gateway_profile(prof, engine=eng)
    if reconcile_timer:
        reconcile_sub_sync_timer()
    return {
        "ok": True,
        "subscription": sub_rec,
        "format": fetched.get("format", ""),
        "added_count": len(new_nodes),
        "warnings": warns,
        "profile": saved,
        "message": f"Updated '{sub_name}': {len(new_nodes)} node(s) ({fetched.get('format', 'auto')}).",
    }

def delete_subscription(sub_id: str, engine: str = "") -> dict:
    sid = str(sub_id or "").strip()
    if not sid:
        raise ValueError("Subscription ID is required.")
    eng = "mirage-rs" if str(engine or "").strip() == "mirage-rs" else "sing-box"
    with gw_common._config_lock():
        prof = gw_profile.load_gateway_profile(eng)
        before_subs = len(prof.get("subscriptions") or [])
        before_nodes = len(prof.get("nodes") or [])
        prof["subscriptions"] = [s for s in (prof.get("subscriptions") or []) if s.get("id") != sid]
        if len(prof["subscriptions"]) == before_subs:
            raise ValueError(f"Subscription '{sid}' not found.")
        prof["nodes"] = [n for n in (prof.get("nodes") or []) if n.get("sub_id") != sid]
        removed_nodes = before_nodes - len(prof["nodes"])
        saved = gw_profile.save_gateway_profile(prof, engine=eng)
    reconcile_sub_sync_timer()
    return {
        "ok": True,
        "removed_nodes": removed_nodes,
        "profile": saved,
        "message": f"Removed subscription and {removed_nodes} node(s).",
    }
