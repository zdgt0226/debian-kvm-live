"""
M2 (mid-term evolution batch 2): proactive alert push — pure-stdlib webhook /
Telegram notifications for watchdog card-reset reboots, OTA auto-rollback,
remote backup failures, Smart Select all-nodes-offline and BIRD dataplane
fail-open events.

Config lives in Tier 1 `/etc/appliance/alerts.json` (mode 0600, written under
persistence_mgr.config_lock() with tmp + fsync + os.replace atomicity).
Runtime state (per-event cooldown timestamps + the most recent delivery
records) is volatile and kept under /run only (RAM-only invariant preserved).
Delivery uses stdlib urllib only — no third-party packages.

Secrets (webhook signing secret, custom header value, Telegram bot token) are
never echoed by the API: sanitize_alerts_config() returns `*_set` booleans
with empty strings, and blank / "__KEEP__" submissions preserve the stored
value (same convention as remote_backup_mgr).
"""

import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import appinfo
import applog
import persistence_mgr

log = applog.get_logger(__name__)

ALERTS_CONF = Path("/etc/appliance/alerts.json")

# Volatile runtime state (RAM-only; never persisted to USB).
ALERTS_STATE_FILE = Path("/run/appliance-alerts-state.json")
ALERTS_HISTORY_FILE = Path("/run/appliance-alerts-history.json")

# Overridable module constants so unit tests can point them at temp paths.
WATCHDOG_SYSFS_DIR = Path("/sys/class/watchdog")
WDIOF_CARDRESET = 0x20  # linux/watchdog.h: device recorded a hardware card reset

HISTORY_KEEP = 50
OVERVIEW_HISTORY_KEEP = 20
DELIVERY_TIMEOUT_SEC = 10
COOLDOWN_MIN_SEC = 30
COOLDOWN_MAX_SEC = 86400
KEEP_TOKEN = "__KEEP__"

ALERT_EVENTS = ("watchdog_reboot", "ota_rollback", "backup_failed", "all_nodes_offline", "bird_failopen")

# (config group, secret field) pairs never returned by the API.
_SECRET_FIELDS = (
    ("webhook", "secret"),
    ("webhook", "header_value"),
    ("telegram", "bot_token"),
)

# Default title/detail used by check_boot_anomalies() for the boot-time events.
_EVENT_DEFAULTS = {
    "watchdog_reboot": (
        "Hardware watchdog reset detected",
        "The previous boot ended with a watchdog card reset (WDIOF_CARDRESET), "
        "likely a kernel panic or hardware watchdog timeout.",
    ),
    "ota_rollback": (
        "OTA firmware rolled back",
        "The previous Try-Once OTA boot failed and GRUB rolled back to the "
        "golden active slot.",
    ),
}

# RFC 7230 token — valid HTTP header name characters.
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")


# ==================== CONFIG LOAD / SAVE / SANITIZE ====================

def default_alerts_config() -> dict:
    return {
        "enabled": False,
        "cooldown_sec": 300,
        "webhook": {
            "enabled": False,
            "url": "",
            "secret": "",
            "header_name": "",
            "header_value": "",
            "tls_verify": True,
        },
        "telegram": {
            "enabled": False,
            "bot_token": "",
            "chat_id": "",
            "api_base": "https://api.telegram.org",
        },
        "events": {ev: True for ev in ALERT_EVENTS},
    }


def _scheme_ok(url: str) -> bool:
    try:
        return urllib.parse.urlsplit(url).scheme in ("http", "https")
    except ValueError:
        return False


def _clamp_cooldown(val) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        n = 300
    return max(COOLDOWN_MIN_SEC, min(COOLDOWN_MAX_SEC, n))


def _merge_secret(current: str, submitted, clear: bool) -> str:
    """Blank or '__KEEP__' submissions preserve the stored secret; explicit
    clear_secrets=True wipes it; anything else replaces it."""
    if clear:
        return ""
    val = "" if submitted is None else str(submitted)
    if val == "" or val == KEEP_TOKEN:
        return current
    return val


def _merge_into(cfg: dict, raw: dict, clear_secrets: bool = False) -> dict:
    """Validate-and-merge a raw patch into `cfg` (raises ValueError on bad input)."""
    if not isinstance(raw, dict):
        raise ValueError("Alerts config must be an object.")
    cfg["enabled"] = bool(raw.get("enabled", cfg["enabled"]))
    if "cooldown_sec" in raw:
        cfg["cooldown_sec"] = _clamp_cooldown(raw.get("cooldown_sec"))

    wh = cfg["webhook"]
    raw_wh = raw.get("webhook") if isinstance(raw.get("webhook"), dict) else {}
    if "enabled" in raw_wh:
        wh["enabled"] = bool(raw_wh["enabled"])
    if "url" in raw_wh:
        url = str(raw_wh.get("url") or "").strip()
        if url and not _scheme_ok(url):
            raise ValueError("Webhook URL must start with http:// or https://.")
        wh["url"] = url
    if "secret" in raw_wh:
        wh["secret"] = _merge_secret(wh["secret"], raw_wh.get("secret"), clear_secrets)
    if "header_name" in raw_wh:
        hn = str(raw_wh.get("header_name") or "").strip()
        if hn and not _HEADER_NAME_RE.match(hn):
            raise ValueError(f"Invalid HTTP header name '{hn}'.")
        wh["header_name"] = hn
    if "header_value" in raw_wh:
        wh["header_value"] = _merge_secret(wh["header_value"], raw_wh.get("header_value"), clear_secrets)
    if "tls_verify" in raw_wh:
        wh["tls_verify"] = bool(raw_wh["tls_verify"])

    tg = cfg["telegram"]
    raw_tg = raw.get("telegram") if isinstance(raw.get("telegram"), dict) else {}
    if "enabled" in raw_tg:
        tg["enabled"] = bool(raw_tg["enabled"])
    if "bot_token" in raw_tg:
        tg["bot_token"] = _merge_secret(tg["bot_token"], raw_tg.get("bot_token"), clear_secrets)
    if "chat_id" in raw_tg:
        tg["chat_id"] = str(raw_tg.get("chat_id") or "").strip()
    if "api_base" in raw_tg:
        base = str(raw_tg.get("api_base") or "").strip().rstrip("/")
        if base and not _scheme_ok(base):
            raise ValueError("Telegram API Base must start with http:// or https://.")
        tg["api_base"] = base or "https://api.telegram.org"

    ev = cfg["events"]
    raw_ev = raw.get("events") if isinstance(raw.get("events"), dict) else {}
    for key in ALERT_EVENTS:
        if key in raw_ev:
            ev[key] = bool(raw_ev[key])

    if clear_secrets:
        wh["secret"] = ""
        wh["header_value"] = ""
        tg["bot_token"] = ""

    # Consistency gates: an enabled channel needs its minimum fields.
    if wh["enabled"] and not wh["url"]:
        raise ValueError("Webhook URL is required when the Webhook channel is enabled.")
    if tg["enabled"] and (not tg["bot_token"] or not tg["chat_id"]):
        raise ValueError("Telegram Bot Token and Chat ID are required when the Telegram channel is enabled.")
    return cfg


def sanitize_alerts_config(cfg: dict) -> dict:
    """UI-safe copy: secrets replaced with empty strings plus `*_set` booleans."""
    out = {
        "enabled": bool(cfg.get("enabled")),
        "cooldown_sec": int(cfg.get("cooldown_sec") or 300),
        "webhook": dict(cfg.get("webhook") or {}),
        "telegram": dict(cfg.get("telegram") or {}),
        "events": dict(cfg.get("events") or {}),
    }
    for grp, key in _SECRET_FIELDS:
        out[grp][key + "_set"] = bool(out[grp].get(key))
        out[grp][key] = ""
    return out


def _read_conf() -> dict:
    try:
        if ALERTS_CONF.is_file():
            raw = json.loads(ALERTS_CONF.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
    except Exception as exc:
        log.warning("Corrupt alerts config, falling back to defaults: %s", exc)
    return {}


def load_alerts_config() -> dict:
    cfg = default_alerts_config()
    stored = _read_conf()
    if stored:
        try:
            _merge_into(cfg, stored)
        except ValueError as exc:
            log.warning("Invalid stored alerts config (%s); using defaults.", exc)
    return cfg


def _write_conf(cfg: dict) -> None:
    ALERTS_CONF.parent.mkdir(parents=True, exist_ok=True)
    tmp = ALERTS_CONF.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, ALERTS_CONF)


def save_alerts_config(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("Alerts config payload must be an object.")
    clear = bool(raw.get("clear_secrets"))
    merged = default_alerts_config()
    # Audit DF-04①/A-22: read-merge-write must be ONE atomic unit under the
    # shared config lock — otherwise a concurrent writer between _read_conf()
    # and _write_conf() would have its changes silently clobbered.
    with persistence_mgr.config_lock():
        try:
            _merge_into(merged, _read_conf(), clear_secrets=False)
        except ValueError:
            pass  # corrupt stored config: defaults + the incoming patch win
        _merge_into(merged, raw, clear_secrets=clear)
        _write_conf(merged)
    return {
        "ok": True,
        "config": sanitize_alerts_config(merged),
        "message": "Saved proactive alert settings.",
    }


# ==================== RUNTIME STATE / HISTORY (volatile /run) ====================

# Audit DF-04①/A-22: /run state is read-modify-write from several delivery
# threads (webhook + Telegram fan-out, best-effort hooks); serialize the
# whole read-modify-write so concurrent appends never interleave torn files.
_RUN_STATE_LOCK = threading.Lock()


def _read_run_json(path: Path):
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return None


def _write_run_json(path: Path, obj) -> None:
    # Audit DF-04①: unique per-process-per-thread tmp name — a fixed
    # ".tmp" suffix would let two threads crash into each other's staged file.
    tmp = path.parent / f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    tmp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _read_state() -> dict:
    with _RUN_STATE_LOCK:
        st = _read_run_json(ALERTS_STATE_FILE)
    return st if isinstance(st, dict) else {}


def _last_event_epoch(event: str):
    with _RUN_STATE_LOCK:
        st = _read_run_json(ALERTS_STATE_FILE)
    events = st.get("events") if isinstance(st, dict) else None
    last = events.get(event) if isinstance(events, dict) else None
    try:
        return float(last)
    except (TypeError, ValueError):
        return None


def _record_state(event: str, epoch: float) -> None:
    with _RUN_STATE_LOCK:
        st = _read_run_json(ALERTS_STATE_FILE)
        if not isinstance(st, dict):
            st = {}
        events = st.get("events") if isinstance(st.get("events"), dict) else {}
        events[str(event)] = epoch
        st["events"] = events
        try:
            _write_run_json(ALERTS_STATE_FILE, st)
        except OSError as exc:
            log.warning("Could not persist alert state: %s", exc)


def _append_history(payload: dict, channels: list, sent: bool) -> None:
    with _RUN_STATE_LOCK:
        hist = _read_run_json(ALERTS_HISTORY_FILE)
        if not isinstance(hist, list):
            hist = []
        hist.append({
            "ts": payload["timestamp"],
            "epoch": time.time(),
            "event": payload["event"],
            "severity": payload["severity"],
            "title": str(payload["title"])[:160],
            "detail": str(payload["detail"])[:300],
            "sent": bool(sent),
            "channels": [
                {"channel": c.get("channel"), "ok": bool(c.get("ok")), "error": str(c.get("error") or "")[:200]}
                for c in channels
            ],
        })
        if len(hist) > HISTORY_KEEP:
            hist = hist[-HISTORY_KEEP:]
        try:
            _write_run_json(ALERTS_HISTORY_FILE, hist)
        except OSError as exc:
            log.warning("Could not persist alert history: %s", exc)


# ==================== DELIVERY TRANSPORT (stdlib urllib) ====================

def _http_post(url: str, body: bytes, headers: dict, tls_verify: bool = True,
               timeout: int = DELIVERY_TIMEOUT_SEC) -> int:
    """POST `body` to `url`; returns the HTTP status code. Raises on transport errors."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid alert URL: {url}")
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    ctx = None
    if parsed.scheme == "https":
        ctx = ssl.create_default_context() if tls_verify else ssl._create_unverified_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return int(getattr(resp, "status", None) or resp.getcode())


def _deliver_webhook(wh: dict, payload: dict) -> dict:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": appinfo.user_agent()}
    secret = str(wh.get("secret") or "")
    if secret:
        sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-Appliance-Signature-256"] = f"sha256={sig}"
    hname = str(wh.get("header_name") or "").strip()
    hvalue = str(wh.get("header_value") or "")
    if hname and hvalue and _HEADER_NAME_RE.match(hname):
        headers[hname] = hvalue
    try:
        status = _http_post(wh["url"], body, headers, tls_verify=bool(wh.get("tls_verify", True)))
        ok = 200 <= status < 300
        return {"channel": "webhook", "ok": ok, "status": status, "error": "" if ok else f"HTTP {status}"}
    except Exception as exc:
        return {"channel": "webhook", "ok": False, "status": 0, "error": str(exc)[:200]}


def _deliver_telegram(tg: dict, payload: dict) -> dict:
    base = str(tg.get("api_base") or "https://api.telegram.org").rstrip("/")
    url = f"{base}/bot{str(tg.get('bot_token') or '')}/sendMessage"
    text = "\n".join([
        f"[{str(payload['severity']).upper()}] {payload['title']}",
        payload["detail"],
        f"{payload['hostname']} · {payload['version']} · {payload['timestamp']}",
    ])
    body = json.dumps(
        {"chat_id": str(tg.get("chat_id") or ""), "text": text},
        ensure_ascii=False,
    ).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": appinfo.user_agent()}
    try:
        status = _http_post(url, body, headers, tls_verify=True)
        ok = 200 <= status < 300
        return {"channel": "telegram", "ok": ok, "status": status, "error": "" if ok else f"HTTP {status}"}
    except Exception as exc:
        return {"channel": "telegram", "ok": False, "status": 0, "error": str(exc)[:200]}


# ==================== PUBLIC API ====================

def emit_alert(event: str, title: str, detail: str, severity: str = "warning",
               extra: dict = None, force: bool = False, cfg_override: dict = None) -> dict:
    """Deliver one alert to the enabled channels (webhook and/or Telegram).

    `force=True` skips the global enable flag, the per-event switch and the
    cooldown window (used by the manual test button). `cfg_override` merges
    over the stored config for one-off delivery (blank secrets preserve the
    stored ones). Never raises for delivery failures — results are reported
    in the returned dict and recorded in the volatile history.
    """
    event = str(event or "").strip()
    if not event:
        raise ValueError("Alert event name is required.")
    if isinstance(cfg_override, dict):
        cfg = load_alerts_config()
        _merge_into(cfg, cfg_override)
    else:
        cfg = load_alerts_config()

    now = time.time()
    if not force:
        if not cfg["enabled"]:
            return {"ok": True, "sent": False, "suppressed": "disabled", "channels": []}
        if not cfg["events"].get(event, True):
            return {"ok": True, "sent": False, "suppressed": "event_disabled", "channels": []}
        last = _last_event_epoch(event)
        if last is not None and (now - last) < cfg["cooldown_sec"]:
            return {
                "ok": True,
                "sent": False,
                "suppressed": "cooldown",
                "channels": [],
                "retry_after_sec": max(1, int(round(last + cfg["cooldown_sec"] - now))),
            }

    payload = {
        "event": event,
        "severity": str(severity or "warning"),
        "hostname": socket.gethostname() or "debian-kvm",
        "version": appinfo.get_raw_version(),
        "title": str(title or ""),
        "detail": str(detail or ""),
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "extra": extra if isinstance(extra, dict) else {},
    }

    channels = []
    wh = cfg["webhook"]
    if wh["enabled"] and wh["url"]:
        channels.append(_deliver_webhook(wh, payload))
    tg = cfg["telegram"]
    if tg["enabled"] and tg["bot_token"] and tg["chat_id"]:
        channels.append(_deliver_telegram(tg, payload))

    sent = any(c.get("ok") for c in channels)
    if channels:
        _record_state(event, now)
        _append_history(payload, channels, sent)
        log.info("alert event=%s severity=%s delivered=%s channels=%s",
                 event, payload["severity"], sent, [c["channel"] for c in channels])
    return {"ok": True, "sent": sent, "suppressed": "", "channels": channels}


def emit_alert_best_effort(event: str, title: str, detail: str, severity: str = "warning",
                           extra: dict = None, force: bool = False, cfg_override: dict = None):
    """Fire-and-forget alert delivery in a daemon thread; never raises and
    never blocks the caller (hook sites: remote backup failures, Smart
    Select all-nodes-offline)."""
    kwargs = dict(
        event=event, title=title, detail=detail, severity=severity,
        extra=extra, force=force, cfg_override=cfg_override,
    )

    def _run():
        try:
            emit_alert(**kwargs)
        except Exception as exc:
            log.warning("Alert delivery failed (%s): %s", event, exc)

    t = threading.Thread(target=_run, name="appliance-alerts", daemon=True)
    t.start()
    return t


def send_test_alert(cfg_override: dict = None) -> dict:
    res = emit_alert(
        "test",
        "Test alert",
        "Manual test alert dispatched from the appliance management console.",
        severity="info",
        force=True,
        cfg_override=cfg_override,
    )
    if res.get("sent"):
        res["message"] = "Test alert delivered."
    else:
        reason = res.get("suppressed") or "no enabled channel"
        res["message"] = f"Test not delivered: {reason}."
    return res


def get_alerts_overview() -> dict:
    hist = _read_run_json(ALERTS_HISTORY_FILE)
    if not isinstance(hist, list):
        hist = []
    return {
        "config": sanitize_alerts_config(load_alerts_config()),
        "history": list(reversed(hist[-OVERVIEW_HISTORY_KEEP:])),
    }


def check_boot_anomalies(ota_confirm_res: dict = None) -> dict:
    """Boot-time anomaly scan (best effort; synchronous, bounded by the 10 s
    per-channel delivery timeout — called at the end of appliance-ota-confirm).

    1. Watchdog card reset: any /sys/class/watchdog/watchdog*/bootstatus with
       WDIOF_CARDRESET (0x20) set means the last boot ended in a hardware
       (watchdog) reset instead of a clean shutdown.
    2. OTA auto-rollback: `ota_confirm_res["rolled_back"]` from
       appliance-ota-confirm (boot_ok=0 + running == active_slot + no pending
       try_slot => GRUB already fell back to the golden slot); as a fallback
       the volatile boot-status file's "rolled_back" flag is honoured.
    """
    triggered = []
    try:
        for wd_dir in sorted(WATCHDOG_SYSFS_DIR.glob("watchdog*")):
            bootstatus = wd_dir / "bootstatus"
            if not bootstatus.is_file():
                continue
            raw = bootstatus.read_text(encoding="utf-8", errors="ignore").strip()
            if int(raw, 0) & WDIOF_CARDRESET:
                triggered.append("watchdog_reboot")
                break
    except (OSError, ValueError):
        pass

    rolled_back = False
    if isinstance(ota_confirm_res, dict) and ota_confirm_res.get("rolled_back"):
        rolled_back = True
    else:
        try:
            boot_st = _read_run_json(persistence_mgr.BOOT_STATUS_FILE)
            if isinstance(boot_st, dict) and boot_st.get("rolled_back"):
                rolled_back = True
        except Exception:
            pass
    if rolled_back:
        triggered.append("ota_rollback")

    for ev in triggered:
        title, detail = _EVENT_DEFAULTS.get(ev, (ev, ""))
        try:
            emit_alert(ev, title, detail, severity="critical")
        except Exception as exc:
            log.warning("Boot anomaly alert (%s) skipped: %s", ev, exc)
    return {"ok": True, "triggered": triggered}