"""
Smart Select (智能优选) runtime decision engine: clean-pool candidate probing,
dual-threshold hysteresis switching, outage failover & stable failback for the
`smart-select` selector group. Pure Python 3 stdlib + existing appliance modules;
hot-switches go through the live engine API only and NEVER touch profile.json.
"""

import json
import os
import signal
import threading
import time
import urllib.parse
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import applog
import gw_binaries
import gw_common
import gw_profile
import gw_telemetry
import metrics_logs_mgr
import sb_compile
import sb_profile


STATE_FILE = Path("/run/appliance-smart-select.json")

PID_FILE = Path("/run/appliance-smart-select.pid")

PROBE_FILE = Path("/run/appliance-smart-select-probe.json")

_PREVIEW_LOCK = threading.Lock()

_PREVIEW_ACTIVE = False

_PROBE_WRITE_LOCK = threading.Lock()

MAX_LOG_ENTRIES = 150

DEFAULT_PROBE_URL = "https://www.gstatic.com/generate_204"

# Exponential per-node failure backoff ladder: 5m -> 15m -> 1h (capped).
BACKOFF_LADDER_SEC = (300, 900, 3600)

log = applog.get_logger(__name__)


def _safe_int(val, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _probe_ms(res) -> int:
    """Extract a positive integer delay (ms) from a probe result tuple, else None."""
    if isinstance(res, (tuple, list)) and res:
        try:
            ms = int(res[0])
        except (TypeError, ValueError):
            return None
        return ms if ms > 0 else None
    return None


def _iso_utc(ts: float) -> str:
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return ""


def _compat_nodes_for_engine(profile: dict, engine: str) -> list:
    """Nodes of the unified profile whose protocol the target engine can run."""
    supported = (
        sb_compile.MIRAGE_SUPPORTED_NODE_TYPES
        if str(engine or "").strip() == "mirage-rs"
        else sb_compile.SINGBOX_SUPPORTED_NODE_TYPES
    )
    out = []
    for n in (profile or {}).get("nodes") or []:
        if isinstance(n, dict) and str(n.get("type") or "").lower() in supported:
            out.append(n)
    return out


def live_switch_selector(engine: str, api_base: str, group_tag: str, node_tag: str) -> None:
    """Pure runtime hot-switch of a selector group via the engine's local API.

    Writes nothing to profile.json and never calls gw_profile.save_gateway_profile:
    the selection lives only in the running engine process until the next compile.
    """
    eng = str(engine or "").strip()
    base = str(api_base or "").rstrip("/")
    gtag = str(group_tag or "").strip()
    ntag = str(node_tag or "").strip()
    if not base or not gtag or not ntag:
        raise ValueError("live_switch_selector requires api_base, group_tag and node_tag")
    if eng == "mirage-rs":
        gw_telemetry._http_json(
            f"{base}/api/proxies/select", method="POST",
            body={"group": gtag, "selected": ntag}, timeout=3.0,
        )
    else:
        gw_telemetry._http_json(
            f"{base}/proxies/{urllib.parse.quote(gtag, safe='')}", method="PUT",
            body={"name": ntag}, timeout=3.0,
        )


class SmartSelectAdapter:
    """Talks to the running engine's local API for snapshots, probes and hot-switches."""

    def read_runtime_snapshot(self, engine: str, api_base: str, group_tag: str) -> dict:
        """Return {"active_node": str, "total_bytes": int, "nodes": {tag: {"alive", "delay_ms"}}}."""
        eng = str(engine or "").strip()
        base = str(api_base or "").rstrip("/")
        gtag = str(group_tag or "").strip()
        if eng == "mirage-rs":
            return self._snapshot_mirage(base, gtag)
        return self._snapshot_singbox(base, gtag)

    def _snapshot_singbox(self, base: str, group_tag: str) -> dict:
        try:
            px = gw_telemetry._http_json(f"{base}/proxies", timeout=2.5).get("proxies") or {}
        except Exception:
            px = {}
        if not isinstance(px, dict):
            px = {}
        active_node = ""
        grp = px.get(group_tag)
        if isinstance(grp, dict):
            active_node = str(grp.get("now") or "")
        nodes = {}
        for tag, pinfo in px.items():
            if not isinstance(pinfo, dict):
                continue
            hist = pinfo.get("history") or []
            last_d = hist[-1].get("delay") if hist and isinstance(hist[-1], dict) else None
            delay_ms = int(last_d) if isinstance(last_d, (int, float)) and last_d > 0 else None
            nodes[str(tag)] = {"alive": bool(pinfo.get("alive", delay_ms is not None)), "delay_ms": delay_ms}
        total_bytes = 0
        try:
            cd = gw_telemetry._http_json(f"{base}/connections", timeout=2.5)
            total_bytes = _safe_int(cd.get("uploadTotal")) + _safe_int(cd.get("downloadTotal"))
        except Exception:
            pass
        return {"active_node": active_node, "total_bytes": max(0, total_bytes), "nodes": nodes}

    def _snapshot_mirage(self, base: str, group_tag: str) -> dict:
        try:
            mp = gw_telemetry._http_json(f"{base}/api/proxies", timeout=2.5)
        except Exception:
            mp = {}
        if not isinstance(mp, dict):
            mp = {}
        active_node = ""
        nodes = {}
        for grp_item in mp.get("groups") or []:
            if not isinstance(grp_item, dict):
                continue
            gtag = str(grp_item.get("tag") or "")
            gnow = str(grp_item.get("now") or grp_item.get("selected") or "")
            if gtag == group_tag and gnow:
                active_node = gnow
            for mem in (grp_item.get("members") or grp_item.get("nodes") or []):
                if not isinstance(mem, dict) or not mem.get("tag"):
                    continue
                delay_ms = None
                for key in ("rtt_ms", "delay_ms"):
                    raw_d = mem.get(key)
                    if raw_d is None:
                        continue
                    try:
                        d = int(raw_d)
                    except (TypeError, ValueError):
                        continue
                    if d > 0:
                        delay_ms = d
                        break
                nodes[str(mem["tag"])] = {"alive": bool(mem.get("healthy", True)), "delay_ms": delay_ms}
        total_bytes = 0
        try:
            ov = gw_telemetry._http_json(f"{base}/api/overview", timeout=2.5)
            total_bytes = (_safe_int(ov.get("tx_bytes")) or _safe_int(ov.get("upload_bytes"))) + \
                          (_safe_int(ov.get("rx_bytes")) or _safe_int(ov.get("download_bytes")))
        except Exception:
            pass
        return {"active_node": active_node, "total_bytes": max(0, total_bytes), "nodes": nodes}

    def read_active_node_traffic(self, engine: str, api_base: str, group_tag: str, node_tag: str) -> dict:
        """Lightweight traffic stats for the node currently selected in ``group_tag``:
        {"active_conns": int, "tx_bytes": int, "rx_bytes": int}, aggregated from the
        Clash API /connections chains. Returns zeros on any failure (e.g. mirage-rs
        without a /connections endpoint or a stopped engine)."""
        base = str(api_base or "").rstrip("/")
        node = str(node_tag or "").strip()
        out = {"active_conns": 0, "tx_bytes": 0, "rx_bytes": 0}
        if not node:
            return out
        try:
            cd = gw_telemetry._http_json(f"{base}/connections", timeout=2.5)
        except Exception:
            return out
        conns = cd.get("connections") if isinstance(cd, dict) else None
        for c in conns or []:
            if not isinstance(c, dict):
                continue
            chains = [str(x) for x in (c.get("chains") or []) if str(x).strip()]
            if node not in chains:
                continue
            out["active_conns"] += 1
            out["tx_bytes"] += _safe_int(c.get("upload"))
            out["rx_bytes"] += _safe_int(c.get("download"))
        return out

    def probe_node(self, engine: str, api_base: str, node_obj: dict, probe_url: str, timeout_ms: int,
                   snap_nodes: dict = None, force_active: bool = False) -> tuple:
        """Probe one node; returns (delay_ms|None, method)."""
        eng = str(engine or "").strip()
        base = str(api_base or "").rstrip("/")
        node = node_obj if isinstance(node_obj, dict) else {}
        tag = str(node.get("tag") or "").strip()
        ntype = str(node.get("type") or "").strip().lower()
        if not tag:
            return (None, "none")
        if eng == "mirage-rs":
            rec = (snap_nodes or {}).get(tag)
            if not force_active and isinstance(rec, dict) and rec.get("alive"):
                cached_ms = _probe_ms((rec.get("delay_ms"), "mirage_api"))
                if cached_ms is not None:
                    return (cached_ms, "mirage_api")
            if ntype == "mirage":
                try:
                    delays = gw_telemetry._probe_via_ephemeral_mirage([node], probe_url, timeout_ms) or {}
                except Exception as exc:
                    log.warning("Mirage-rs ephemeral probe failed for '%s': %s", tag, exc)
                    delays = {}
                return (delays.get(tag), "mirage_test")
            host = str(node.get("server") or "").strip()
            port = _safe_int(node.get("server_port"))
            if not host and ":" in str(node.get("endpoint") or ""):
                ep_h, ep_p = str(node["endpoint"]).rsplit(":", 1)
                host = ep_h.strip("[]")
                port = _safe_int(ep_p)
            return (gw_telemetry._tcping_ms(host, port, timeout_s=max(0.5, timeout_ms / 1000.0)), "tcping")
        # sing-box / sing-box-ebpf: real HTTP delay test through the live Clash API
        ms = None
        try:
            ms, reason = gw_telemetry._probe_clash_delay_detail(base, tag, probe_url, timeout_ms)
            if ms is None and reason not in ("timeout", "bad_delay"):
                log.warning("Clash API delay probe failed for '%s': %s", tag, reason)
        except Exception as exc:
            log.warning("Clash API delay probe failed for '%s': %s", tag, exc)
        return (ms, "clash_http")

    def probe_pool(self, engine: str, api_base: str, candidate_nodes: list, probe_url: str, timeout_ms: int,
                   snap_nodes: dict = None, force_active: bool = False, on_progress=None) -> dict:
        """Probe all candidates concurrently; returns {tag: (delay_ms|None, method)}.

        ``on_progress(done, total, tag, ms, method)`` fires incrementally (via
        ``as_completed``) as cached + live probes finish; ``total`` is the full
        candidate count so progress stays smooth across sub-pools.
        """
        eng = str(engine or "").strip()
        base = str(api_base or "").rstrip("/")
        nodes = []
        for n in candidate_nodes or []:
            if isinstance(n, str) and n.strip():
                nodes.append({"tag": n.strip()})
            elif isinstance(n, dict) and str(n.get("tag") or "").strip():
                nodes.append(n)
        results = {}
        if not nodes:
            return results
        total = len(nodes)
        done = 0

        def _fire(tag, res):
            nonlocal done
            done += 1
            if callable(on_progress):
                try:
                    ms, method = _probe_ms(res), (res[1] if isinstance(res, (tuple, list)) and len(res) > 1 else None)
                    on_progress(done, total, tag, ms, method)
                except Exception:
                    pass

        if eng == "mirage-rs":
            # Reuse healthy /api/proxies RTTs when not forcing; cap real probes at 2 workers.
            need = []
            for n in nodes:
                tag = str(n.get("tag") or "").strip()
                rec = (snap_nodes or {}).get(tag)
                cached = None
                if not force_active and isinstance(rec, dict) and rec.get("alive"):
                    ms = _probe_ms((rec.get("delay_ms"), "mirage_api"))
                    if ms is not None:
                        cached = (ms, "mirage_api")
                if cached is not None:
                    results[tag] = cached
                    _fire(tag, cached)
                else:
                    need.append(n)
            workers = 2
        else:
            need = nodes
            workers = 6
        if need:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = {}
                for n in need:
                    tag = str(n.get("tag") or "").strip()
                    futs[ex.submit(self.probe_node, eng, base, n, probe_url, timeout_ms, snap_nodes, force_active)] = (n, tag)
                for fut in as_completed(futs):
                    n, tag = futs[fut]
                    try:
                        res = fut.result()
                    except Exception as exc:
                        res = (None, f"error:{str(exc)[:80]}")
                    results[tag] = res
                    _fire(tag, res)
        return results

    def switch_node(self, engine: str, api_base: str, group_tag: str, node_tag: str) -> None:
        """Delegate the hot-switch to the pure runtime helper (no profile.json writes)."""
        live_switch_selector(engine, api_base, group_tag, node_tag)

    def probe_preview_pool(self, engine: str, profile: dict, candidate_nodes: list, probe_url: str,
                           timeout_ms: int, proxy_running: bool, on_progress=None) -> dict:
        """Dry-run preview probe of the candidate pool; NEVER touches live traffic.

        Returns {tag: (delay_ms|None, method)}. ``on_progress(done, total, tag, ms,
        method)`` fires incrementally with a cumulative ``done`` across all
        sub-pools (live Clash API, ephemeral sing-box, ephemeral mirage-rs, TCPing)
        and ``total = len(candidate_nodes)``, so progress stays smooth 0..N.
        """
        eng = str(engine or "").strip()
        prof = profile if isinstance(profile, dict) else {}
        raw_nodes = []
        for n in candidate_nodes or []:
            if isinstance(n, str) and n.strip():
                raw_nodes.append({"tag": n.strip()})
            elif isinstance(n, dict) and str(n.get("tag") or "").strip():
                raw_nodes.append(n)
        results = {}
        if not raw_nodes:
            return results
        all_nodes = [n for n in (prof.get("nodes") or []) if isinstance(n, dict)]
        by_tag = {str(n.get("tag") or "").strip(): n for n in all_nodes if str(n.get("tag") or "").strip()}
        nodes = [
            by_tag[tg] if (tg in by_tag and isinstance(by_tag[tg], dict) and by_tag[tg]) else n
            for n in raw_nodes
            for tg in [str(n.get("tag") or "").strip()]
        ]
        total = len(nodes)
        counter = {"done": 0}
        fired_tags = set()

        def _fire(tag, ms, method):
            if tag in fired_tags:
                return
            fired_tags.add(tag)
            counter["done"] += 1
            if callable(on_progress):
                try:
                    on_progress(counter["done"], total, tag, ms, method)
                except Exception:
                    pass

        def _node_for(tag, node):
            p = by_tag.get(tag)
            if isinstance(p, dict) and p:
                return p
            return node if isinstance(node, dict) and node else {"tag": tag}

        def _tcping_one(node):
            tag = str(node.get("tag") or "").strip()
            host = str(node.get("server") or "").strip()
            port = _safe_int(node.get("server_port"))
            if not host and ":" in str(node.get("endpoint") or ""):
                ep_h, ep_p = str(node["endpoint"]).rsplit(":", 1)
                host = ep_h.strip("[]")
                port = _safe_int(ep_p)
            ms = gw_telemetry._tcping_ms(host, port, timeout_s=max(0.5, timeout_ms / 1000.0))
            results[tag] = (ms, "tcping")
            _fire(tag, ms, "tcping")

        if eng == "mirage-rs":
            mr_installed = gw_binaries.MIRAGE_BIN.is_file()
            mr_nodes = []
            other_nodes = []
            for node in nodes:
                r = _node_for(str(node.get("tag") or "").strip(), node)
                if mr_installed and str(r.get("type") or "").lower() == "mirage":
                    mr_nodes.append(r)
                else:
                    other_nodes.append(node)
            if mr_nodes:
                with ThreadPoolExecutor(max_workers=2) as ex:
                    futs = {
                        ex.submit(gw_telemetry._probe_via_ephemeral_mirage, [r], probe_url, timeout_ms):
                            str(r.get("tag") or "").strip()
                        for r in mr_nodes
                    }
                    for fut in as_completed(futs):
                        tag = futs[fut]
                        try:
                            ms = (fut.result() or {}).get(tag)
                        except Exception:
                            ms = None
                        results[tag] = (ms, "mirage_test")
                        _fire(tag, ms, "mirage_test")
            for node in other_nodes:
                _tcping_one(node)
            return results

        # sing-box / sing-box-ebpf
        sb_installed = gw_binaries.resolve_engine_bin("sing-box").is_file()
        api_base = gw_telemetry._api_base_url(prof)
        if proxy_running:
            live_tags = set()
            try:
                live_tags = set(self._snapshot_singbox(api_base, sb_profile.SMART_SELECT_TAG)["nodes"].keys())
            except Exception:
                live_tags = set()
            live_nodes = []
            extra_nodes = []
            for node in nodes:
                tag = str(node.get("tag") or "").strip()
                (live_nodes if tag in live_tags else extra_nodes).append(node)
            if live_nodes:
                try:
                    live_results = self.probe_pool(
                        eng, api_base, live_nodes, probe_url, timeout_ms,
                        on_progress=lambda _d, _t, tag, ms, method: _fire(tag, ms, method))
                    results.update(live_results)
                except Exception:
                    pass
            if extra_nodes:
                if sb_installed:
                    ephem_nodes = [_node_for(str(n.get("tag") or "").strip(), n) for n in extra_nodes]
                    try:
                        ephem_results, _err = gw_telemetry._probe_via_ephemeral_singbox(
                            ephem_nodes, all_nodes, probe_url, timeout_ms,
                            on_progress=lambda _d, _t, tag, ms, method: _fire(tag, ms, method))
                    except Exception:
                        ephem_results = {}
                    for n in extra_nodes:
                        tag = str(n.get("tag") or "").strip()
                        if tag not in results:
                            ms = ephem_results.get(tag)
                            results[tag] = (ms, "http_ephemeral")
                            _fire(tag, ms, "http_ephemeral")
                else:
                    for n in extra_nodes:
                        _tcping_one(n)
            return results

        # Offline engine support: nothing is loaded in the live Clash API.
        if sb_installed:
            ephem_nodes = []
            tcping_nodes = []
            for node in nodes:
                r = _node_for(str(node.get("tag") or "").strip(), node)
                nt = str(r.get("type") or "").lower()
                if nt in sb_compile.SINGBOX_SUPPORTED_NODE_TYPES and nt != "shadowtls":
                    ephem_nodes.append(r)
                else:
                    tcping_nodes.append(node)
            if ephem_nodes:
                try:
                    ephem_results, _err = gw_telemetry._probe_via_ephemeral_singbox(
                        ephem_nodes, all_nodes, probe_url, timeout_ms,
                        on_progress=lambda _d, _t, tag, ms, method: _fire(tag, ms, method))
                except Exception:
                    ephem_results = {}
                for n in ephem_nodes:
                    tag = str(n.get("tag") or "").strip()
                    if tag not in results:
                        ms = ephem_results.get(tag)
                        results[tag] = (ms, "http_ephemeral")
                        _fire(tag, ms, "http_ephemeral")
            for node in tcping_nodes:
                _tcping_one(node)
            return results

        # sing-box binary not installed -> raw TCPing for every candidate.
        with ThreadPoolExecutor(max_workers=6) as ex:
            futs = [ex.submit(_tcping_one, _node_for(str(n.get("tag") or "").strip(), n)) for n in nodes]
            for fut in as_completed(futs):
                try:
                    fut.result()
                except Exception:
                    pass
        return results


class SmartSelectController:
    """In-memory decision engine (no side effects on the gateway profile).

    State machine: probe active node -> outage failover -> high-bandwidth silence ->
    strategy-specific optimization (latency hysteresis / sticky failback). Every
    switch is a live API hot-switch; profile.json is never rewritten.
    """

    def __init__(self, adapter=None, time_fn=None):
        self.adapter = adapter if adapter is not None else SmartSelectAdapter()
        self.time_fn = time_fn if callable(time_fn) else time.time
        self.current_node = ""
        self.fail_streak = 0
        self.last_bytes = None
        self.last_bytes_ts = 0.0
        self.last_optimize_ts = 0.0
        self.win_candidate = ""
        self.win_streak = 0
        self.failback_streak = 0
        self.last_bw_kbps = 0.0
        self.last_delay_ms = None
        self.state_mode = "idle"
        self.logs = deque(maxlen=MAX_LOG_ENTRIES)
        self.node_delays = {}
        self._last_silent_log_ts = 0.0
        self._node_fail_streaks = {}
        self._node_backoff_until = {}
        self._stall_node = ""
        self._stall_tx_prev = None
        self._stall_rx_prev = None
        self._stall_streak = 0
        self._ss_cfg_sig = None
        self.probing = {"active": False, "mode": "live", "done": 0, "total": 0, "started_at": 0.0}

    # -- helpers ----------------------------------------------------------------
    def _log(self, event: str, message: str, now: float = None) -> None:
        ts = self.time_fn() if now is None else float(now)
        entry = {"ts": ts, "iso": _iso_utc(ts), "event": str(event), "message": str(message)[:500]}
        self.logs.append(entry)
        log.info("smart-select [%s] %s", entry["event"], entry["message"])

    def _close_connections_after_switch(self, engine: str, now: float) -> None:
        """Best-effort cleanup of connections stuck on the old node after a
        successful hot-switch (close_conns_on_switch). Disconnection failures
        must NEVER affect the switch outcome; only the closed count is logged."""
        try:
            res = gw_telemetry.close_connections(group_tag=sb_profile.SMART_SELECT_TAG, engine=engine)
            self._log("info", f"close_conns_on_switch: closed {int(res.get('closed') or 0)} connection(s) after switch.", now)
        except Exception as exc:
            log.warning("Smart Select post-switch connection close failed: %s", exc)

    def _record_probe_result(self, tag: str, delay_ms, now: float) -> None:
        """Track per-node consecutive failures & the exponential backoff ladder
        (5m -> 15m -> 1h, capped); a successful probe clears the node's
        streak/backoff state."""
        tag = str(tag or "").strip()
        if not tag:
            return
        if delay_ms is not None:
            self._node_fail_streaks.pop(tag, None)
            self._node_backoff_until.pop(tag, None)
            return
        streak = self._node_fail_streaks.get(tag, 0) + 1
        self._node_fail_streaks[tag] = streak
        idx = min(streak, len(BACKOFF_LADDER_SEC)) - 1
        self._node_backoff_until[tag] = now + BACKOFF_LADDER_SEC[idx]

    def _snapshot(self, now: float, engine: str, running: bool, smart_cfg: dict, pool_info: dict) -> dict:
        return {
            "updated_at": now,
            "engine": str(engine or ""),
            "running": bool(running),
            "state_mode": self.state_mode,
            "strategy": str(smart_cfg.get("strategy") or "latency_failover"),
            "baseline_node": str(pool_info.get("baseline") or ""),
            "current_node": self.current_node,
            "current_delay_ms": self.last_delay_ms,
            "bw_kbps": round(float(self.last_bw_kbps), 1),
            "win_candidate": self.win_candidate,
            "win_streak": self.win_streak,
            "fail_streak": self.fail_streak,
            "failback_streak": self.failback_streak,
            "node_backoff": {
                tag: {
                    "fails": self._node_fail_streaks.get(tag, 0),
                    "until": until,
                    "remaining_sec": max(0, round(until - now, 1)),
                }
                for tag, until in self._node_backoff_until.items()
                if until > now
            },
            "candidates": list(pool_info.get("candidates") or []),
            "excluded": [dict(e) for e in (pool_info.get("excluded") or [])],
            "node_delays": {k: dict(v) for k, v in self.node_delays.items()},
            "probing": dict(self.probing),
            "logs": [dict(e) for e in self.logs],
        }

    @staticmethod
    def _node_obj_for(compat_by_tag: dict, tag: str) -> dict:
        return compat_by_tag.get(tag) or {"tag": tag}

    # -- main loop -----------------------------------------------------------------
    def step(self, profile: dict, engine: str, running: bool, now_ts: float = None,
             force_optimize: bool = False, on_progress=None) -> dict:
        snap = None
        try:
            snap = self._step_inner(profile, engine, running, now_ts, force_optimize, on_progress)
        finally:
            # Always reset the progress flag before returning on ANY path.
            self.probing["active"] = False
            if isinstance(snap, dict):
                snap["probing"] = dict(self.probing)
        return snap

    def _step_inner(self, profile: dict, engine: str, running: bool, now_ts: float = None,
                    force_optimize: bool = False, on_progress=None) -> dict:
        now = float(now_ts) if now_ts is not None else float(self.time_fn())
        eng = str(engine or "").strip()
        profile = profile if isinstance(profile, dict) else {}
        raw_ss = profile.get("smart_select")
        smart_cfg = raw_ss if isinstance(raw_ss, dict) and raw_ss else sb_profile.default_smart_select()
        # Manual force-optimize (immediate probe) or a reloaded/changed smart_select
        # configuration clears every node backoff state.
        cfg_sig = json.dumps(smart_cfg, ensure_ascii=False, sort_keys=True, default=str)
        if force_optimize or (self._ss_cfg_sig is not None and cfg_sig != self._ss_cfg_sig):
            self._node_fail_streaks.clear()
            self._node_backoff_until.clear()
        self._ss_cfg_sig = cfg_sig
        compat = _compat_nodes_for_engine(profile, eng)
        compat_by_tag = {str(n.get("tag") or "").strip(): n for n in compat if str(n.get("tag") or "").strip()}
        pool_info = sb_profile.filter_smart_select_candidates(smart_cfg, compat)
        candidates = list(pool_info.get("candidates") or [])
        baseline = str(pool_info.get("baseline") or "")

        # 1/2. Gate: disabled / engine stopped / empty pool -> clean idle snapshot.
        if not smart_cfg.get("enabled") or not running or not candidates:
            if not smart_cfg.get("enabled"):
                self.state_mode = "disabled"
            elif not running:
                self.state_mode = "stopped"
            else:
                self.state_mode = "no_candidates"
            self.fail_streak = 0
            self.win_streak = 0
            self.win_candidate = ""
            self.failback_streak = 0
            return self._snapshot(now, eng, running, smart_cfg, pool_info)

        # 3. Runtime snapshot: active node + traffic counters.
        api_base = gw_telemetry._api_base_url(profile)
        snap = self.adapter.read_runtime_snapshot(eng, api_base, sb_profile.SMART_SELECT_TAG)
        if not isinstance(snap, dict):
            snap = {}
        active = str(snap.get("active_node") or "")
        if active in candidates:
            self.current_node = active
        elif self.current_node not in candidates:
            self.current_node = baseline or candidates[0]

        total_bytes = _safe_int(snap.get("total_bytes"))
        bw_kbps = 0.0
        if self.last_bytes is not None:
            dt = now - self.last_bytes_ts
            if dt > 0:
                bw_kbps = max(0.0, total_bytes - self.last_bytes) / dt / 1024.0
        self.last_bytes = total_bytes
        self.last_bytes_ts = now
        self.last_bw_kbps = bw_kbps

        # Stall trigger (#5): active traffic that keeps sending but never receives
        # across consecutive healthy cycles hints at a broken upstream path; force
        # an immediate evaluation, bypassing the optimize interval & comfort silence.
        stall_force = False
        if bool(smart_cfg.get("stall_trigger_enabled", False)) and running and self.current_node:
            try:
                traf = self.adapter.read_active_node_traffic(eng, api_base, sb_profile.SMART_SELECT_TAG, self.current_node)
            except Exception:
                traf = None
            if isinstance(traf, dict) and _safe_int(traf.get("active_conns")) > 0:
                tx = _safe_int(traf.get("tx_bytes"))
                rx = _safe_int(traf.get("rx_bytes"))
                if self._stall_tx_prev is None or self._stall_node != self.current_node:
                    self._stall_streak = 0
                d_tx = tx - self._stall_tx_prev if self._stall_tx_prev is not None else 0
                d_rx = rx - self._stall_rx_prev if self._stall_rx_prev is not None else 0
                self._stall_node = self.current_node
                self._stall_tx_prev = tx
                self._stall_rx_prev = rx
                if d_tx > 1024 and d_rx <= 0:
                    self._stall_streak += 1
                else:
                    self._stall_streak = 0
                if self._stall_streak >= 2:
                    self._stall_streak = 0
                    stall_force = True
                    self._log(
                        "warn",
                        f"stall_hint: '{self.current_node}' sent {d_tx} B but received 0 B "
                        "across 2 cycles; forcing immediate evaluation.",
                        now,
                    )

        probe_url = str(smart_cfg.get("probe_url") or DEFAULT_PROBE_URL)
        probe_timeout_ms = _safe_int(smart_cfg.get("probe_timeout_ms"), 4000)
        snap_nodes = snap.get("nodes") if isinstance(snap.get("nodes"), dict) else {}

        # 4. Probe the active node; failover to the fastest healthy standby on outage.
        node_obj = self._node_obj_for(compat_by_tag, self.current_node)
        delay, _method = self.adapter.probe_node(
            eng, api_base, node_obj, probe_url, probe_timeout_ms, snap_nodes=snap_nodes,
        )
        # Always record the active-node probe result (before any silence returns).
        self.node_delays[self.current_node] = {
            "delay_ms": (int(delay) if delay is not None else None),
            "method": _method,
            "ts": now,
        }
        self._record_probe_result(self.current_node, delay, now)
        if delay is None:
            self.fail_streak += 1
            fail_threshold = _safe_int(smart_cfg.get("fail_threshold"), 2)
            if self.fail_streak >= fail_threshold or force_optimize:
                standby = [t for t in candidates if t != self.current_node]
                results = self.adapter.probe_pool(
                    eng, api_base,
                    [self._node_obj_for(compat_by_tag, t) for t in standby],
                    probe_url, probe_timeout_ms, snap_nodes=snap_nodes,
                )
                best_tag = ""
                best_ms = None
                for t in standby:
                    ms = _probe_ms(results.get(t))
                    self._record_probe_result(t, ms, now)
                    if ms is not None and (best_ms is None or ms < best_ms):
                        best_tag, best_ms = t, ms
                if best_tag:
                    old_node = self.current_node
                    try:
                        self.adapter.switch_node(eng, api_base, sb_profile.SMART_SELECT_TAG, best_tag)
                    except Exception as exc:
                        log.warning("Smart Select failover switch to '%s' failed: %s", best_tag, exc)
                        self._log("warn", f"Failover switch to '{best_tag}' failed: {exc}", now)
                        self.state_mode = "probing_retry"
                        return self._snapshot(now, eng, running, smart_cfg, pool_info)
                    self.current_node = best_tag
                    self.last_delay_ms = best_ms
                    self.node_delays[best_tag] = {"delay_ms": best_ms, "method": "failover", "ts": now}
                    self._log(
                        "failover",
                        f"Active node '{old_node}' unreachable ({self.fail_streak} failures); "
                        f"switched to '{best_tag}' ({best_ms} ms).",
                        now,
                    )
                    if bool(smart_cfg.get("close_conns_on_switch", False)):
                        self._close_connections_after_switch(eng, now)
                    self.fail_streak = 0
                    self.win_streak = 0
                    self.win_candidate = ""
                    self.failback_streak = 0
                    self.state_mode = "running"
                    return self._snapshot(now, eng, running, smart_cfg, pool_info)
                log.warning("Smart Select node '%s' unreachable and no healthy standby found", self.current_node)
                self._log("warn", f"Node '{self.current_node}' unreachable and no healthy standby found", now)
                # M2: best-effort proactive alert push; the per-event cooldown
                # in alerts_mgr prevents repeat spam while the outage persists.
                try:
                    import alerts_mgr
                    alerts_mgr.emit_alert_best_effort(
                        "all_nodes_offline",
                        "All Smart Select nodes unreachable",
                        f"No healthy standby node found for active node '{self.current_node}'.",
                        severity="error",
                    )
                except Exception:
                    pass
            else:
                log.warning(
                    "Smart Select active node '%s' probe failed (%d/%d)",
                    self.current_node, self.fail_streak, fail_threshold,
                )
            self.state_mode = "probing_retry"
            return self._snapshot(now, eng, running, smart_cfg, pool_info)
        self.fail_streak = 0
        self.last_delay_ms = int(delay)

        # 5. High-bandwidth silence: heavy transfer => leave the path alone.
        high_bw_kbps = _safe_int(smart_cfg.get("high_bw_kbps"), 512)
        if not force_optimize and high_bw_kbps > 0 and bw_kbps >= high_bw_kbps:
            self.state_mode = "bw_silent"
            self.win_streak = 0
            self.win_candidate = ""
            if now - self._last_silent_log_ts >= 60.0:
                self._log("info", f"Bandwidth {bw_kbps:.0f} KB/s >= {high_bw_kbps} KB/s threshold; silent.", now)
                self._last_silent_log_ts = now
            return self._snapshot(now, eng, running, smart_cfg, pool_info)

        # 6/7. Strategy-specific optimization.
        strategy = str(smart_cfg.get("strategy") or "latency_failover").strip().lower()
        if strategy == "failover_sticky":
            return self._step_sticky(running, now, eng, api_base, smart_cfg, pool_info, baseline,
                                     compat_by_tag, probe_url, probe_timeout_ms, snap_nodes, force_optimize,
                                     delay, on_progress, stall_force)
        return self._step_latency(running, now, eng, api_base, smart_cfg, pool_info, candidates,
                                  compat_by_tag, probe_url, probe_timeout_ms, snap_nodes, delay, force_optimize,
                                  on_progress, stall_force)

    def _probe_pool_tracked(self, now, eng, running, smart_cfg, pool_info, api_base, candidates,
                            compat_by_tag, probe_url, probe_timeout_ms, snap_nodes, on_progress,
                            force: bool = False) -> dict:
        """Probe the candidate pool while streaming live progress (self.probing + on_progress).

        With ``backoff_enabled`` (and not a manual ``force`` probe), nodes inside
        their exponential backoff window are skipped; when that would leave no
        non-active standby to probe (or everything skipped), an emergency
        fallback probes the full candidate list anyway."""
        probe_candidates = list(candidates)
        if (not force) and bool(smart_cfg.get("backoff_enabled", True)):
            backoff_set = {t for t in candidates if self._node_backoff_until.get(t, 0.0) > now}
            if backoff_set:
                filtered = [t for t in candidates if t not in backoff_set]
                if not any(t != self.current_node for t in filtered):
                    filtered = list(candidates)
                probe_candidates = filtered
        self.probing = {"active": True, "mode": "live", "done": 0, "total": len(probe_candidates), "started_at": now}
        if callable(on_progress):
            try:
                on_progress(self._snapshot(now, eng, running, smart_cfg, pool_info))
            except Exception:
                pass

        def _pool_progress(done, _total, tag, ms, method):
            self.probing["done"] = done
            if tag:
                self.node_delays[tag] = {"delay_ms": ms, "method": method, "ts": self.time_fn()}
            if callable(on_progress):
                try:
                    on_progress(self._snapshot(now, eng, running, smart_cfg, pool_info))
                except Exception:
                    pass

        try:
            return self.adapter.probe_pool(
                eng, api_base,
                [self._node_obj_for(compat_by_tag, t) for t in probe_candidates],
                probe_url, probe_timeout_ms, snap_nodes=snap_nodes,
                on_progress=_pool_progress,
            )
        finally:
            self.probing["active"] = False

    def _step_sticky(self, running, now, eng, api_base, smart_cfg, pool_info, baseline,
                     compat_by_tag, probe_url, probe_timeout_ms, snap_nodes, force_optimize,
                     delay=None, on_progress=None, stall_force=False) -> dict:
        if self.current_node == baseline:
            if not (force_optimize or stall_force):
                self.state_mode = "comfort_silent"
                self.failback_streak = 0
                return self._snapshot(now, eng, running, smart_cfg, pool_info)
            # force_optimize while pinned on a healthy baseline: refresh the pool
            # measurements (streaming progress) but KEEP current_node on baseline.
            candidates = list(pool_info.get("candidates") or [])
            results = self._probe_pool_tracked(now, eng, running, smart_cfg, pool_info, api_base,
                                               candidates, compat_by_tag, probe_url, probe_timeout_ms,
                                               snap_nodes, on_progress, force=force_optimize)
            for tag, res in (results or {}).items():
                ms, m = (_probe_ms(res), (res[1] if isinstance(res, (tuple, list)) and len(res) > 1 else None))
                self.node_delays[str(tag)] = {"delay_ms": ms, "method": m, "ts": now}
                self._record_probe_result(str(tag), ms, now)
            best_tag = ""
            best_ms = None
            reachable = 0
            for t in candidates:
                ms = _probe_ms(results.get(t))
                if ms is not None:
                    reachable += 1
                    if best_ms is None or ms < best_ms:
                        best_tag, best_ms = t, ms
            base_ms = int(delay) if delay is not None else 0
            if reachable:
                self._log(
                    "probe_summary",
                    f"Sticky check: baseline '{baseline}' healthy ({base_ms} ms); "
                    f"{reachable}/{len(candidates)} reachable, fastest '{best_tag}' ({best_ms} ms).",
                    now,
                )
            else:
                self._log(
                    "probe_summary",
                    f"Sticky check: baseline '{baseline}' healthy ({base_ms} ms); "
                    f"0/{len(candidates)} reachable.",
                    now,
                )
            self.state_mode = "comfort_silent"
            self.failback_streak = 0
            return self._snapshot(now, eng, running, smart_cfg, pool_info)
        health_interval = _safe_int(smart_cfg.get("health_interval_sec"), 30)
        if force_optimize or (now - self.last_optimize_ts) >= health_interval:
            base_obj = self._node_obj_for(compat_by_tag, baseline)
            base_delay, _bm = self.adapter.probe_node(
                eng, api_base, base_obj, probe_url, probe_timeout_ms, snap_nodes=snap_nodes,
            )
            self.last_optimize_ts = now
            if base_delay is not None:
                self.failback_streak += 1
                if self.failback_streak >= _safe_int(smart_cfg.get("failback_stable_rounds"), 3):
                    old_node = self.current_node
                    try:
                        self.adapter.switch_node(eng, api_base, sb_profile.SMART_SELECT_TAG, baseline)
                    except Exception as exc:
                        log.warning("Smart Select failback switch to '%s' failed: %s", baseline, exc)
                        self._log("warn", f"Failback switch to '{baseline}' failed: {exc}", now)
                        self.state_mode = "standby_active"
                        return self._snapshot(now, eng, running, smart_cfg, pool_info)
                    self._log(
                        "failback",
                        f"Baseline '{baseline}' healthy ({int(base_delay)} ms) x{self.failback_streak}; "
                        f"failed back from '{old_node}'.",
                        now,
                    )
                    if bool(smart_cfg.get("close_conns_on_switch", False)):
                        self._close_connections_after_switch(eng, now)
                    self.failback_streak = 0
                    self.current_node = baseline
                    self.last_delay_ms = int(base_delay)
                    self.state_mode = "comfort_silent"
                    return self._snapshot(now, eng, running, smart_cfg, pool_info)
                self.state_mode = "standby_active"
            else:
                self.failback_streak = 0
                self.state_mode = "standby_active"
        else:
            self.state_mode = "standby_active"
        return self._snapshot(now, eng, running, smart_cfg, pool_info)

    def _step_latency(self, running, now, eng, api_base, smart_cfg, pool_info, candidates,
                      compat_by_tag, probe_url, probe_timeout_ms, snap_nodes, delay, force_optimize,
                      on_progress=None, stall_force=False) -> dict:
        comfort_ms = _safe_int(smart_cfg.get("comfort_ms"), 130)
        if not (force_optimize or stall_force) and delay is not None and delay <= comfort_ms:
            # Comfort zone: do not touch the path (and do not probe the pool at all).
            self.state_mode = "comfort_silent"
            self.win_streak = 0
            self.win_candidate = ""
            return self._snapshot(now, eng, running, smart_cfg, pool_info)
        optimize_interval = _safe_int(smart_cfg.get("optimize_interval_sec"), 600)
        if not (force_optimize or stall_force or self.last_optimize_ts == 0 or (now - self.last_optimize_ts) >= optimize_interval):
            self.state_mode = "running"
            return self._snapshot(now, eng, running, smart_cfg, pool_info)

        self.last_optimize_ts = now
        results = self._probe_pool_tracked(now, eng, running, smart_cfg, pool_info, api_base,
                                           candidates, compat_by_tag, probe_url, probe_timeout_ms,
                                           snap_nodes, on_progress, force=force_optimize)
        for tag, res in (results or {}).items():
            ms, m = (_probe_ms(res), (res[1] if isinstance(res, (tuple, list)) and len(res) > 1 else None))
            self.node_delays[str(tag)] = {"delay_ms": ms, "method": m, "ts": now}
            self._record_probe_result(str(tag), ms, now)

        best_tag = ""
        best_ms = None
        for t in candidates:
            ms = _probe_ms(results.get(t))
            if ms is not None and (best_ms is None or ms < best_ms):
                best_tag, best_ms = t, ms
        cur_ms = delay
        cur_res = results.get(self.current_node)
        cur_res_ms = _probe_ms(cur_res)
        if cur_res_ms is not None:
            cur_ms = cur_res_ms

        decision_logged = False
        hold_reason = "no qualifying improvement found"
        if best_tag and best_ms is not None and best_tag != self.current_node and cur_ms:
            abs_gain = cur_ms - best_ms
            rel_pct = (abs_gain * 100.0 / cur_ms) if cur_ms > 0 else 0.0
            improve_ms = _safe_int(smart_cfg.get("improve_ms"), 60)
            improve_percent = _safe_int(smart_cfg.get("improve_percent"), 35)
            if abs_gain >= improve_ms and rel_pct >= improve_percent:
                if self.win_candidate == best_tag:
                    self.win_streak += 1
                else:
                    self.win_candidate = best_tag
                    self.win_streak = 1
                if self.win_streak >= _safe_int(smart_cfg.get("consecutive_wins"), 2):
                    old_node = self.current_node
                    try:
                        self.adapter.switch_node(eng, api_base, sb_profile.SMART_SELECT_TAG, best_tag)
                    except Exception as exc:
                        log.warning("Smart Select optimize switch to '%s' failed: %s", best_tag, exc)
                        self._log("warn", f"Optimize switch to '{best_tag}' failed: {exc}", now)
                        self.win_candidate = ""
                        self.win_streak = 0
                        self.state_mode = "optimizing"
                        decision_logged = True
                        return self._snapshot(now, eng, running, smart_cfg, pool_info)
                    self.current_node = best_tag
                    self.last_delay_ms = best_ms
                    self._log(
                        "optimize_switch",
                        f"Switched '{old_node}' -> '{best_tag}' ({cur_ms} -> {best_ms} ms, -{rel_pct:.0f}%).",
                        now,
                    )
                    if bool(smart_cfg.get("close_conns_on_switch", False)):
                        self._close_connections_after_switch(eng, now)
                    self.win_candidate = ""
                    self.win_streak = 0
                    self.state_mode = "running"
                    decision_logged = True
                else:
                    self._log(
                        "hysteresis_hold",
                        f"Winner '{best_tag}' {best_ms} ms vs current {cur_ms} ms "
                        f"(-{abs_gain} ms, -{rel_pct:.0f}%); win {self.win_streak}/"
                        f"{_safe_int(smart_cfg.get('consecutive_wins'), 2)}.",
                        now,
                    )
                    self.state_mode = "optimizing"
                    decision_logged = True
            else:
                hold_reason = (f"gain {abs_gain} ms / {rel_pct:.0f}% below threshold "
                               f"{improve_ms} ms / {improve_percent}%")
                self.win_candidate = ""
                self.win_streak = 0
                self.state_mode = "running"
        else:
            if best_tag and best_ms is not None and best_tag == self.current_node:
                hold_reason = "current node is fastest"
            self.win_candidate = ""
            self.win_streak = 0
            self.state_mode = "running"

        if not decision_logged:
            reachable = sum(1 for t in candidates if _probe_ms(results.get(t)) is not None)
            cur_desc = f"'{self.current_node}' ({cur_ms if cur_ms is not None else '?'} ms)"
            best_desc = f"'{best_tag}' ({best_ms} ms)" if best_tag else "none"
            self._log(
                "probe_summary",
                f"Pool check: {reachable}/{len(candidates)} reachable; current {cur_desc}, "
                f"best {best_desc} \u2014 {hold_reason}.",
                now,
            )
        return self._snapshot(now, eng, running, smart_cfg, pool_info)


def _empty_state() -> dict:
    return {
        "updated_at": 0.0,
        "engine": "",
        "running": False,
        "state_mode": "idle",
        "strategy": "latency_failover",
        "baseline_node": "",
        "current_node": "",
        "current_delay_ms": None,
        "bw_kbps": 0.0,
        "win_candidate": "",
        "win_streak": 0,
        "fail_streak": 0,
        "failback_streak": 0,
        "node_backoff": {},
        "candidates": [],
        "excluded": [],
        "node_delays": {},
        "probing": {"active": False, "mode": "live", "done": 0, "total": 0, "started_at": 0.0},
        "logs": [],
    }


def write_state_snapshot(snapshot: dict) -> None:
    """Atomically persist the latest decision snapshot to STATE_FILE (tmp write + os.replace, 0644)."""
    payload = json.dumps(snapshot if isinstance(snapshot, dict) else {}, ensure_ascii=False)
    tmp_path = Path(str(STATE_FILE) + ".tmp")
    try:
        with gw_common._config_lock():
            tmp_path.write_text(payload + "\n", encoding="utf-8")
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, STATE_FILE)
    except OSError as exc:
        log.warning("Failed to persist smart-select state: %s", exc)


def read_state_snapshot() -> dict:
    """Load the persisted snapshot; safe defaults when missing/corrupt."""
    try:
        raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _empty_state()
    return raw if isinstance(raw, dict) else _empty_state()


def _default_probe_snapshot() -> dict:
    """Empty Smart Select preview-probe snapshot (all keys always present)."""
    return {
        "active": False,
        "mode": "preview",
        "done": 0,
        "total": 0,
        "started_at": 0.0,
        "finished_at": 0.0,
        "proxy_running": False,
        "candidates": [],
        "excluded": [],
        "node_delays": {},
        "reachable_count": 0,
        "best_node": "",
        "best_delay_ms": None,
        "median_delay_ms": None,
        "summary": "",
        "reason": "",
    }


def write_probe_snapshot(data: dict) -> None:
    """Atomically persist the latest probe/preview snapshot to PROBE_FILE (tmp + os.replace, 0644).

    Serialized through _PROBE_WRITE_LOCK so concurrent probe workers (thread-pool
    TCPing / ephemeral sub-probes) can never race on the shared tmp path.
    """
    payload = json.dumps(data if isinstance(data, dict) else {}, ensure_ascii=False)
    try:
        PROBE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = PROBE_FILE.with_name(PROBE_FILE.name + ".tmp")
        with _PROBE_WRITE_LOCK:
            tmp_path.write_text(payload + "\n", encoding="utf-8")
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, PROBE_FILE)
    except OSError as exc:
        log.warning("Failed to persist smart-select probe snapshot: %s", exc)


def read_probe_snapshot() -> dict:
    """Load the persisted probe snapshot; safe defaults merged when missing/corrupt."""
    try:
        raw = json.loads(PROBE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _default_probe_snapshot()
    if not isinstance(raw, dict):
        return _default_probe_snapshot()
    out = _default_probe_snapshot()
    out.update(raw)
    return out


def _merge_node_delays(*sources) -> dict:
    """Merge per-tag node-delay records keeping the newest ``ts`` entry per tag."""
    merged = {}
    for src in sources:
        if not isinstance(src, dict):
            continue
        for tag, rec in src.items():
            if not isinstance(rec, dict):
                continue
            cur = merged.get(tag)
            if cur is None or _safe_float(rec.get("ts")) >= _safe_float(cur.get("ts")):
                merged[tag] = dict(rec)
    return merged


def _probe_progress_view(src: dict, active: bool) -> dict:
    src = src if isinstance(src, dict) else {}
    return {
        "active": bool(active),
        "mode": str(src.get("mode") or "live"),
        "done": _safe_int(src.get("done")),
        "total": _safe_int(src.get("total")),
        "started_at": _safe_float(src.get("started_at")),
        "finished_at": _safe_float(src.get("finished_at")),
        "summary": str(src.get("summary") or ""),
        "best_node": str(src.get("best_node") or ""),
        "best_delay_ms": src.get("best_delay_ms"),
        "reachable_count": _safe_int(src.get("reachable_count")),
        "median_delay_ms": src.get("median_delay_ms"),
        "proxy_running": bool(src.get("proxy_running")),
    }


def get_smart_select_status(engine: str = "") -> dict:
    """Aggregate profile pool + persisted state + probe snapshot + daemon PID health for the Web UI."""
    eng = gw_profile.resolve_active_engine(engine)
    prof_eng = "mirage-rs" if eng == "mirage-rs" else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    raw_ss = prof.get("smart_select")
    smart_cfg = raw_ss if isinstance(raw_ss, dict) and raw_ss else sb_profile.default_smart_select()
    compat = _compat_nodes_for_engine(prof, eng)
    pool_info = sb_profile.filter_smart_select_candidates(smart_cfg, compat)
    state = read_state_snapshot()
    probe = read_probe_snapshot()

    # Merge controller state + preview-probe node delays, newest ts wins per tag.
    merged_node_delays = _merge_node_delays(state.get("node_delays"), probe.get("node_delays"))

    # Progress: prefer whichever probe is running right now, else the most recently finished one.
    probing_state = state.get("probing") if isinstance(state.get("probing"), dict) else {}
    if probe.get("active") or probing_state.get("active"):
        probe_progress = _probe_progress_view(probe if probe.get("active") else probing_state, True)
    elif _safe_float(probe.get("finished_at")) > 0.0:
        probe_progress = _probe_progress_view(probe, False)
    else:
        probe_progress = _probe_progress_view(probing_state, False)

    daemon_pid = 0
    try:
        daemon_pid = int(str(PID_FILE.read_text(encoding="utf-8")).strip())
    except (OSError, ValueError):
        daemon_pid = 0
    daemon_alive = False
    if daemon_pid > 0:
        try:
            os.kill(daemon_pid, 0)
            daemon_alive = True
        except OSError:
            daemon_alive = False

    st = metrics_logs_mgr.read_proxy_status()
    return {
        "engine": eng,
        "profile_engine": prof_eng,
        "enabled": bool(smart_cfg.get("enabled")),
        "strategy": str(smart_cfg.get("strategy") or "latency_failover"),
        "takeover_default": bool(smart_cfg.get("takeover_default", True)),
        "smart_select": dict(smart_cfg),
        "managed_entry": ("simple_routing" if (prof.get("simple_routing") or {}).get("enabled") else "global"),
        "takeover_active": bool(smart_cfg.get("enabled") and smart_cfg.get("takeover_default", True)
                                and bool(pool_info.get("candidates"))),
        "proxy_running": bool(st.get("running")),
        "active_engine": str(st.get("active_engine") or ""),
        "daemon_pid": daemon_pid,
        "daemon_alive": daemon_alive,
        "pool": pool_info,
        "state": state,
        "probe": probe,
        "merged_node_delays": merged_node_delays,
        "probe_progress": probe_progress,
        "managed_target": {
            "group_tag": sb_profile.SMART_SELECT_TAG,
            "baseline": pool_info.get("baseline", ""),
            "candidates": list(pool_info.get("candidates") or []),
            "excluded_count": len(pool_info.get("excluded") or []),
            "total_compat": pool_info.get("total_compat", 0),
        },
    }


SMART_SELECT_PROC_ROOT = Path("/proc")

def _pid_is_smart_select(pid: int) -> bool:
    """Audit B-08: PID-reuse guard — only signal the PID when
    /proc/<pid>/cmdline still belongs to the smart-select daemon (a stale pid
    file after a crash/restart must never HUP/USR1 an unrelated process)."""
    try:
        cmdline = (SMART_SELECT_PROC_ROOT / str(int(pid)) / "cmdline").read_bytes()
    except (OSError, ValueError):
        return False
    return b"appliance-smart-select" in cmdline


def notify_daemon(signal_name: str = "HUP", ensure_started: bool = False) -> bool:
    """Signal the running smart-select daemon; never raise.

    ``HUP`` reloads profile & runs a normal step, ``USR1`` triggers an immediate
    force-optimize probe. When ``ensure_started`` is set and no daemon is alive,
    tries a one-shot ``systemctl start`` (best effort, bounded by a 5 s timeout).
    """
    sig = signal.SIGUSR1 if str(signal_name).upper().lstrip("SIG") == "USR1" else signal.SIGHUP
    try:
        pid = int(str(PID_FILE.read_text(encoding="utf-8")).strip())
    except (OSError, ValueError):
        pid = 0
    if pid > 0:
        if _pid_is_smart_select(pid):
            try:
                os.kill(pid, sig)
                return True
            except OSError:
                pass
        else:
            log.warning(
                "PID %d from %s is no longer appliance-smart-select; skipping signal (stale pid file / PID reuse)",
                pid, PID_FILE,
            )
    if ensure_started:
        try:
            rc = gw_common._run(
                ["systemctl", "start", "appliance-smart-select.service"], timeout=5,
            ).returncode
            return rc == 0
        except Exception:
            return False
    return False


def apply_smart_select(payload: dict, engine: str = "", activate: bool = True,
                       expected_revision: str = "") -> dict:
    """Merge the ``smart_select`` block into the gateway profile, recompile/apply it
    (honk If-Match revision semantics) and ping the daemon so it picks up the new
    configuration immediately. Returns the apply result enriched with the fresh
    ``smart_select_status``."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    eng = gw_profile.resolve_active_engine(engine or str(payload.get("engine") or "").strip())
    prof = gw_profile.load_gateway_profile(eng)
    ss_in = payload.get("smart_select")
    if "smart_select" in payload and not isinstance(ss_in, dict):
        raise ValueError("smart_select must be an object")
    if isinstance(ss_in, dict):
        prof["smart_select"] = {**(prof.get("smart_select") or {}), **ss_in}
    res = gw_profile.apply_gateway_profile(prof, engine=eng, activate=activate,
                                           expected_revision=expected_revision)
    res_prof = res.get("profile") if isinstance(res.get("profile"), dict) else {}
    ss_block = res_prof.get("smart_select") if isinstance(res_prof.get("smart_select"), dict) else {}
    ss_enabled = bool(ss_block.get("enabled", False))
    notify_daemon("HUP", ensure_started=ss_enabled)
    res["smart_select_status"] = get_smart_select_status(engine=eng)
    return res


def trigger_probe_now(engine: str = "", mode: str = "auto", draft: dict = None, sync: bool = False) -> dict:
    """Smart Select "Probe Now" — dual-mode: preview (dry-run) vs live.

    Preview mode NEVER touches active traffic or profile.json: it probes the
    candidate pool (live Clash API for running-engine nodes, ephemeral sing-box /
    mirage-rs, or TCPing otherwise) and streams progress to PROBE_FILE. It is
    selected when ``mode == "preview"``, an unsaved ``draft`` config is supplied,
    smart select is disabled in the saved profile, or the proxy engine is stopped.

    Live mode wakes the daemon (SIGUSR1, near-zero latency, in-memory state kept)
    and falls back to an inline force-optimize cycle when no daemon is running.
    """
    global _PREVIEW_ACTIVE
    eng = gw_profile.resolve_active_engine(engine)
    prof_eng = "mirage-rs" if eng == "mirage-rs" else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    st = metrics_logs_mgr.read_proxy_status()
    proxy_running = bool(st.get("running"))
    saved_ss = prof.get("smart_select") if isinstance(prof.get("smart_select"), dict) else sb_profile.default_smart_select()
    has_draft = isinstance(draft, dict)
    req_mode = str(mode or "auto").strip().lower()
    effective_mode = "preview" if (req_mode == "preview" or has_draft
                                   or not bool(saved_ss.get("enabled")) or not proxy_running) else "live"

    if effective_mode == "preview":
        eff_ss = sb_profile._normalize_smart_select({**saved_ss, **(draft if has_draft else {})})
        compat = _compat_nodes_for_engine(prof, eng)
        pool_info = sb_profile.filter_smart_select_candidates(eff_ss, compat)
        candidates = list(pool_info.get("candidates") or [])
        excluded = list(pool_info.get("excluded") or [])
        probe_url = str(eff_ss.get("probe_url") or DEFAULT_PROBE_URL)
        probe_timeout_ms = _safe_int(eff_ss.get("probe_timeout_ms"), 4000)
        now = time.time()

        if not candidates:
            write_probe_snapshot({
                **_default_probe_snapshot(),
                "active": False,
                "mode": "preview",
                "finished_at": now,
                "proxy_running": proxy_running,
                "excluded": excluded,
                "summary": "Preview probe: no candidate nodes matched the current pool filter.",
                "reason": "no_candidates",
            })
            return {"ok": True, "probed": False, "mode": "preview", "reason": "no_candidates",
                    "status": get_smart_select_status(engine=eng)}

        with _PREVIEW_LOCK:
            if _PREVIEW_ACTIVE:
                return {"ok": True, "probed": True, "mode": "preview", "already_running": True,
                        "status": get_smart_select_status(engine=eng)}
            _PREVIEW_ACTIVE = True

        snap_data = {
            **_default_probe_snapshot(),
            "active": True,
            "mode": "preview",
            "done": 0,
            "total": len(candidates),
            "started_at": now,
            "proxy_running": proxy_running,
            "candidates": candidates,
            "excluded": excluded,
            "node_delays": {},
        }
        write_probe_snapshot(dict(snap_data))

        def _run_preview():
            global _PREVIEW_ACTIVE
            try:
                def _on_progress(done, _total, tag, ms, method):
                    snap_data["done"] = _safe_int(done)
                    if tag:
                        snap_data["node_delays"][tag] = {"delay_ms": ms, "method": method, "ts": time.time()}
                    write_probe_snapshot(dict(snap_data))

                adapter = SmartSelectAdapter()
                res = adapter.probe_preview_pool(prof_eng, prof, candidates, probe_url,
                                                 probe_timeout_ms, proxy_running,
                                                 on_progress=_on_progress)
                delays_ok = []
                best_node = ""
                best_ms = None
                for tag, tup in (res or {}).items():
                    ms = _probe_ms(tup)
                    if ms is not None:
                        delays_ok.append(ms)
                        if best_ms is None or ms < best_ms:
                            best_node, best_ms = tag, ms
                reachable_count = len(delays_ok)
                median_ms = None
                if delays_ok:
                    ordered = sorted(delays_ok)
                    mid = len(ordered) // 2
                    median_ms = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) // 2
                total_n = len(candidates)
                if reachable_count:
                    summary = (f"Preview probe complete ({reachable_count}/{total_n} reachable, "
                               f"fastest '{best_node}' {best_ms} ms, median {median_ms} ms; "
                               f"active traffic untouched).")
                else:
                    summary = (f"Preview probe complete (0/{total_n} reachable; "
                               f"active traffic untouched).")
                snap_data.update({
                    "active": False,
                    "done": total_n,
                    "finished_at": time.time(),
                    "reachable_count": reachable_count,
                    "best_node": best_node,
                    "best_delay_ms": best_ms,
                    "median_delay_ms": median_ms,
                    "summary": summary,
                })
                write_probe_snapshot(dict(snap_data))
            except Exception as exc:
                log.warning("Smart Select preview probe failed: %s", exc)
                try:
                    snap_data.update({
                        "active": False,
                        "finished_at": time.time(),
                        "reason": f"error: {str(exc)[:200]}",
                        "summary": "Preview probe failed; see reason.",
                    })
                    write_probe_snapshot(dict(snap_data))
                except Exception:
                    pass
            finally:
                with _PREVIEW_LOCK:
                    _PREVIEW_ACTIVE = False

        if sync:
            _run_preview()
        else:
            threading.Thread(target=_run_preview, daemon=True).start()
        return {"ok": True, "probed": True, "mode": "preview", "proxy_running": proxy_running,
                "status": get_smart_select_status(engine=eng)}

    # ---- live mode ---------------------------------------------------------------
    try:
        pid = int(str(PID_FILE.read_text(encoding="utf-8")).strip())
    except (OSError, ValueError):
        pid = 0
    daemon_alive = False
    if pid > 0:
        try:
            os.kill(pid, 0)
            daemon_alive = True
        except OSError:
            daemon_alive = False
    if daemon_alive and notify_daemon("USR1"):
        return {"ok": True, "probed": True, "mode": "live", "triggered": "daemon",
                "status": get_smart_select_status(engine=eng)}

    # Inline fallback: no daemon alive -> run one force-optimize cycle here.
    init_state = read_state_snapshot()
    init_state["probing"] = {"active": True, "mode": "live", "done": 0, "total": 0,
                             "started_at": time.time()}
    write_state_snapshot(init_state)

    def _run_live():
        try:
            snap = SmartSelectController().step(prof, engine=eng, running=proxy_running,
                                                force_optimize=True,
                                                on_progress=write_state_snapshot)
            write_state_snapshot(snap)
        except Exception as exc:
            log.warning("Smart Select inline probe failed: %s", exc)

    if sync:
        _run_live()
    else:
        threading.Thread(target=_run_live, daemon=True).start()
    return {"ok": True, "probed": True, "mode": "live", "triggered": "inline",
            "status": get_smart_select_status(engine=eng)}