"""
BIRD 2 eBGP control plane: nchnroutes generation, RouterOS BGP script, non-China route computation and scheduled route sync.
"""

import datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import alerts_mgr
import applog
import gw_common
import gw_profile
import gw_ssshare
import appinfo
import metrics_logs_mgr
import pm_boot




log = applog.get_logger(__name__)

BIRD_CONF = Path("/etc/bird/bird.conf")

NCHNROUTES_CONF = Path("/etc/bird/nchnroutes.conf")

BIRD_ROUTES_CONF = Path("/etc/appliance/bird-routes.json")

BIRD_ROUTES_LAST_FILE = Path("/run/appliance-bird-routes-last.json")

BIRD_TIMER_DROPIN = Path("/run/systemd/system/appliance-bird-routes.timer.d/override.conf")

BIRD_TIMER_UNIT = "appliance-bird-routes.timer"

# M3: periodic BIRD dataplane health gate (appliance-bird-health.timer).
# Volatile /run state only — the USB stick stays fully detached at runtime.
BIRD_HEALTH_STATE_FILE = Path("/run/appliance-bird-health.json")

BIRD_HEALTH_FAIL_THRESHOLD = 3

BIRD_HEALTH_PROBE_TIMEOUT_SEC = 2

# Audit B-02: sing-box-ebpf dataplane attach verification inputs (module-level
# paths so unit tests can point them at fakes).
SB_EBPF_TC_PIN = Path("/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress")
SB_EBPF_STATE = Path("/run/appliance-sb-ebpf.json")

# Audit A-10: live engine config directories — the JSON the service actually
# runs with (direct Web UI edits land here, unlike the compiled profile).
PROXY_CONF_DIR = Path("/etc/appliance/proxy")

ROUTE_LINE_RE = re.compile(
    r'^route\s+\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\s+'
    r'(?:unreachable|blackhole|prohibit|via\s+\d{1,3}(?:\.\d{1,3}){3}|via\s+"[a-zA-Z0-9_.:-]{1,32}");$'
)

def count_nchnroutes_prefixes(text: str) -> tuple:
    count = 0
    invalid = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if ROUTE_LINE_RE.match(s):
            count += 1
        else:
            invalid.append(f"line {idx}: {s[:80]}")
            if len(invalid) >= 5:
                break
    return count, invalid

ROUTE_VIA_IP_RE = re.compile(r"^route\s+\S+\s+via\s+(\d{1,3}(?:\.\d{1,3}){3});$")

def _detect_bird_next_hop() -> str:
    """Return the gateway IPv4 currently used in nchnroutes.conf, falling back to primary LAN IP."""
    if NCHNROUTES_CONF.is_file():
        checked = 0
        for raw in NCHNROUTES_CONF.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            m = ROUTE_VIA_IP_RE.match(s)
            if m:
                try:
                    return str(ipaddress.IPv4Address(m.group(1)))
                except ValueError:
                    pass
            checked += 1
            if checked >= 32:
                break
    return gw_ssshare._detect_primary_lan_ip()

def _ensure_bird_readable(path: Path) -> None:
    """Ensure /etc/bird directory and route config are readable by the unprivileged bird user."""
    try:
        import grp
        bird_gid = grp.getgrnam("bird").gr_gid
    except Exception:
        bird_gid = None
    try:
        if bird_gid is not None and path.parent.exists():
            os.chown(path.parent, -1, bird_gid)
            os.chmod(path.parent, 0o750)
        if path.is_file():
            if bird_gid is not None:
                os.chown(path, -1, bird_gid)
                os.chmod(path, 0o640)
            else:
                os.chmod(path, 0o644)
    except OSError:
        pass

def generate_routeros_bgp_script(
    mode: str = "lan-direct",
    lan_ip: str = "",
    transit_ros_cidr: str = "10.254.0.1/30",
    transit_host_ip: str = "10.254.0.2",
    ros_as: int = 65001,
    host_as: int = 65002,
    transit_iface: str = "ether3",
    wan_iface: str = "ether1",
    wan_gw: str = "",
) -> dict:
    """
    Generate a parameterized RouterOS v7 `.rsc` companion configuration for eBGP peering with BIRD 2.
    - mode="lan-direct" (default): BGP control plane over br-transit (10.254.0.1/30 <-> 10.254.0.2/30),
      foreign prefixes routed via Debian host LAN IP (br-lan), with anti-loop `direct-wan` table and
      FastTrack exemption so transparent proxy return traffic is never bypassed.
    - mode="transit-symmetric": BGP control + data plane both over br-transit (next-hop 10.254.0.2).
    """
    m = str(mode or "lan-direct").strip().lower()
    if m not in ("lan-direct", "transit-symmetric"):
        raise ValueError("mode must be 'lan-direct' or 'transit-symmetric'")

    gw_ip = str(lan_ip or "").strip() or _detect_bird_next_hop() or gw_ssshare._detect_primary_lan_ip() or "172.16.0.2"
    try:
        gw_ip = str(ipaddress.IPv4Address(gw_ip))
    except ValueError as exc:
        raise ValueError(f"Invalid appliance LAN IP: {gw_ip}") from exc

    try:
        tr_ros_if = ipaddress.IPv4Interface(str(transit_ros_cidr or "10.254.0.1/30").strip())
    except ValueError as exc:
        raise ValueError(f"Invalid RouterOS transit CIDR: {transit_ros_cidr}") from exc
    tr_ros_ip = str(tr_ros_if.ip)
    tr_net = str(tr_ros_if.network)

    try:
        tr_host_ip = str(ipaddress.IPv4Address(str(transit_host_ip or "10.254.0.2").strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid appliance transit IP: {transit_host_ip}") from exc

    r_as = int(ros_as or 65001)
    h_as = int(host_as or 65002)
    if not (1 <= r_as <= 4294967295 and 1 <= h_as <= 4294967295):
        raise ValueError("BGP AS numbers must be 1..4294967295")

    tr_if = re.sub(r"[^a-zA-Z0-9._-]", "", str(transit_iface or "ether3").strip()) or "ether3"
    w_if = re.sub(r"[^a-zA-Z0-9._-]", "", str(wan_iface or "ether1").strip()) or "ether1"
    w_gw = str(wan_gw or "").strip()
    if w_gw:
        try:
            w_gw = str(ipaddress.IPv4Address(w_gw))
        except ValueError as exc:
            raise ValueError(f"Invalid WAN gateway IP: {w_gw}") from exc

    bypass_src = f"{gw_ip}/32" if m == "lan-direct" else f"{tr_host_ip}/32"
    next_hop_desc = f"{gw_ip} (br-lan transparent gateway)" if m == "lan-direct" else f"{tr_host_ip} (br-transit symmetric)"
    direct_gw = w_gw or w_if

    lines = [
        "# ============================================================================",
        f"# Debian KVM Live Appliance {appinfo.get_raw_version()} — RouterOS v7 eBGP Companion Script ({m})",
        f"# Control Plane : br-transit ({tr_ros_if} <-> {tr_host_ip}, AS {r_as} <-> AS {h_as})",
        f"# Data Next-Hop : {next_hop_desc}",
        "# Fail-Open     : When sing-box/mirage-rs stops, BIRD withdraws routes and",
        "#                 RouterOS falls back directly to your default WAN route.",
        "# ============================================================================",
        "",
        "# 1. Assign transit IP on RouterOS interface connected to Linux br-transit",
        f'/ip address add address={tr_ros_if} interface="{tr_if}" comment="debian-kvm-br-transit"',
        "",
        "# 2. Dedicated anti-loop WAN routing table for the Appliance's own outbound traffic",
        '/routing table add name=direct-wan fib comment="appliance-egress-bypass-bgp"',
        f'/ip route add dst-address=0.0.0.0/0 gateway="{direct_gw}" routing-table=direct-wan comment="direct-wan-default"',
        f'/routing rule add src-address={bypass_src} action=lookup-only-in-table table=direct-wan comment="appliance-anti-loop"',
    ]
    if m == "transit-symmetric":
        lines.append(f'/routing rule add dst-address={tr_net} action=lookup-only-in-table table=main comment="keep-transit-local"')
    lines.extend([
        "",
        "# 3. RouterOS v7 BGP input filter (accept foreign prefixes from BIRD, never overwrite default)",
        "/routing filter rule add chain=bird-in rule=\"if (dst == 0.0.0.0/0) { reject; }\"",
    ])
    if m == "lan-direct":
        lines.append(
            f"/routing filter rule add chain=bird-in rule=\"set gw {gw_ip}; set scope 30; set target-scope 10; accept;\""
        )
    else:
        lines.append(
            f"/routing filter rule add chain=bird-in rule=\"set gw {tr_host_ip}; accept;\""
        )

    lines.extend([
        "",
        "# 4. RouterOS v7 eBGP connection to Debian BIRD 2",
        "/routing bgp connection add \\",
        "    name=debian-appliance \\",
        f"    as={r_as} \\",
        f"    router-id={tr_ros_ip} \\",
        f"    local.address={tr_ros_ip} \\",
        "    local.role=ebgp \\",
        f"    remote.address={tr_host_ip} \\",
        f"    remote.as={h_as} \\",
        "    hold-time=15s \\",
        "    keepalive-time=5s \\",
        "    input.filter=bird-in \\",
        "    output.filter-chain=none \\",
        '    comment="debian-kvm-bird2-ebgp"',
        "",
        "# 5. IMPORTANT: FastTrack exemption (prevents RouterOS FastTrack from bypassing proxy traffic)",
        "# Inspect your existing fasttrack-connection rule and exclude appliance traffic, e.g.:",
        f'#   /ip firewall filter set [find action=fasttrack-connection] src-address=!{gw_ip} dst-address=!{gw_ip}',
        "# Or disable FastTrack on forwarded LAN traffic routed via BGP:",
        '#   /ip firewall filter disable [find action=fasttrack-connection]',
        "",
        "# 6. Verification commands on RouterOS v7:",
        "#   /routing bgp session print",
        "#   /ip route print count-only where bgp",
    ])
    script = "\n".join(lines) + "\n"
    return {
        "ok": True,
        "mode": m,
        "filename": f"routeros-v7-bird-{m}.rsc",
        "params": {
            "mode": m,
            "lan_ip": gw_ip,
            "transit_ros_cidr": str(tr_ros_if),
            "transit_host_ip": tr_host_ip,
            "ros_as": r_as,
            "host_as": h_as,
            "transit_iface": tr_if,
            "wan_iface": w_if,
            "wan_gw": w_gw,
        },
        "script": script,
    }

def get_bird_overview() -> dict:
    st = metrics_logs_mgr.read_bird_status()
    prefix_count = 0
    if NCHNROUTES_CONF.is_file():
        prefix_count, _ = count_nchnroutes_prefixes(NCHNROUTES_CONF.read_text(encoding="utf-8", errors="ignore"))
    bird_conf_text = BIRD_CONF.read_text(encoding="utf-8", errors="ignore") if BIRD_CONF.is_file() else ""
    default_gw = gw_ssshare._detect_primary_lan_ip()
    current_gw = _detect_bird_next_hop()
    route_cfg = load_bird_route_config()
    sched_st = get_bird_schedule_status()
    return {
        "status": st,
        "nchnroutes_prefixes": prefix_count,
        "bird_conf": bird_conf_text,
        "default_next_hop": default_gw,
        "current_next_hop": current_gw or default_gw,
        "route_config": route_cfg,
        "schedule_status": sched_st,
        "health_gate": get_bird_health_gate_status(),
    }


def _proxy_engine_unit(engine: str) -> str:
    return "mirage-rs.service" if engine == "mirage-rs" else "sing-box.service"


def _active_tproxy_port(engine: str) -> int:
    """TPROXY listen port of the active engine.

    Audit A-10/B-01: prefer the engine's LIVE config.json (the service runs
    exactly this file and direct Web UI edits land here), then fall back to the
    last-saved gateway profile, then the per-engine default.
    """
    fallback = 12345 if engine == "mirage-rs" else 7893
    conf_path = PROXY_CONF_DIR / ("mirage-rs" if engine == "mirage-rs" else "sing-box") / "config.json"
    try:
        doc = json.loads(conf_path.read_text(encoding="utf-8", errors="ignore"))
        for ib in doc.get("inbounds") or []:
            if not isinstance(ib, dict):
                continue
            if str(ib.get("type") or "").lower() not in ("tproxy", "transparent"):
                continue
            port = int(ib.get("listen_port") or ib.get("port") or 0)
            if 1 <= port <= 65535:
                return port
    except Exception:
        pass
    try:
        prof = gw_profile.load_gateway_profile(engine)
        for ib in prof.get("inbounds") or []:
            if str(ib.get("kind") or "").lower() in ("tproxy", "transparent") and ib.get("enabled", True):
                port = int(ib.get("port") or ib.get("listen_port") or fallback)
                if 1 <= port <= 65535:
                    return port
    except Exception:
        pass
    return fallback


def _probe_ebpf_tc_attached() -> tuple:
    """Verify the sing-box-ebpf dataplane attachment (Audit B-02).

    Requires BOTH the bpffs program pin and every interface recorded in
    /run/appliance-sb-ebpf.json to still carry the TC ingress filter — a
    detached classifier silently blackholes all redirected LAN traffic while
    the TCP port probe alone would still succeed. Fail-closed.

    Returns (attached: bool, reason: str).
    """
    if not SB_EBPF_TC_PIN.exists():
        return False, "eBPF TC program pin missing (/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress)"
    recorded = []
    try:
        raw = json.loads(SB_EBPF_STATE.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            recorded = [str(d).strip() for d in (raw.get("ifaces") or []) if str(d or "").strip()]
    except Exception:
        recorded = []
    if not recorded:
        return False, "eBPF attach record missing (/run/appliance-sb-ebpf.json has no ifaces)"
    for dev in recorded:
        r = gw_common._run(["tc", "filter", "show", "dev", dev, "ingress"], timeout=5)
        if r.returncode != 0 or "bpf" not in (r.stdout or "").lower():
            return False, f"TC ingress filter detached on {dev}"
    return True, ""


def _probe_proxy_dataplane() -> dict:
    """Probe the active proxy engine dataplane: systemd unit active + short-timeout (2 s) local TCP connect on its TPROXY port."""
    st = metrics_logs_mgr.read_proxy_status()
    active_engine = str(st.get("active_engine") or "none")
    if active_engine == "mirage-rs":
        engine = "mirage-rs"
    elif active_engine in ("sing-box", "sing-box-ebpf"):
        engine = "sing-box"
    else:
        return {"healthy": False, "engine": "none", "target": "", "reason": "no proxy engine running"}
    unit = _proxy_engine_unit(engine)
    if gw_common._run(["systemctl", "is-active", "--quiet", unit], timeout=5).returncode != 0:
        return {"healthy": False, "engine": engine, "target": "", "reason": f"{unit} not active"}
    # Audit B-02: sing-box-ebpf additionally requires the pinned TC classifier
    # to still be attached to every recorded interface.
    if active_engine == "sing-box-ebpf":
        attached, reason = _probe_ebpf_tc_attached()
        if not attached:
            return {"healthy": False, "engine": engine, "target": "", "reason": reason}
    port = _active_tproxy_port(engine)
    target = f"127.0.0.1:{port}"
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=BIRD_HEALTH_PROBE_TIMEOUT_SEC):
            return {"healthy": True, "engine": engine, "target": target, "reason": "tproxy port reachable"}
    except OSError as exc:
        return {"healthy": False, "engine": engine, "target": target, "reason": f"dataplane probe failed: {exc}"}


def _birdc_bin() -> str:
    return shutil.which("birdc") or ("/usr/sbin/birdc" if Path("/usr/sbin/birdc").is_file() else "")


def _read_bird_health_state() -> dict:
    try:
        if BIRD_HEALTH_STATE_FILE.is_file():
            raw = json.loads(BIRD_HEALTH_STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
    except Exception:
        pass
    return {}


def _write_bird_health_state(payload: dict) -> None:
    try:
        BIRD_HEALTH_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = BIRD_HEALTH_STATE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, BIRD_HEALTH_STATE_FILE)
    except OSError as exc:
        log.warning("Could not write BIRD health state: %s", exc)


def run_bird_dataplane_health_check(threshold: int = BIRD_HEALTH_FAIL_THRESHOLD) -> dict:
    """M3: one round of the periodic BIRD dataplane fail-open gate (appliance-bird-health.timer).

    When the transparent proxy engine is unreachable for `threshold` consecutive
    probes, BIRD disables the `ros_chr` export filter — withdrawing the non-China
    BGP routes so RouterOS falls back to the direct WAN path (data-plane
    fail-open). Once the dataplane recovers, `ros_chr` is re-enabled automatically.
    State is atomic-write to the volatile /run health file; bird.service being
    down simply records `skipped: bird_inactive`.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    state = _read_bird_health_state()
    try:
        failures = int(state.get("failures") or 0)
    except (TypeError, ValueError):
        failures = 0
    tripped = bool(state.get("tripped"))

    if gw_common._run(["systemctl", "is-active", "--quiet", "bird.service"], timeout=5).returncode != 0:
        payload = {
            "skipped": "bird_inactive",
            "healthy": None,
            "engine": "",
            "target": "",
            "reason": "bird.service not running",
            "failures": failures,
            "tripped": tripped,
            "threshold": int(threshold),
            "action": "",
            "updated_at": now_iso,
        }
        _write_bird_health_state(payload)
        return payload

    probe = _probe_proxy_dataplane()
    action = ""
    if probe.get("healthy"):
        if tripped:
            # B-01: only clear `tripped` when `birdc enable ros_chr` actually
            # succeeded — otherwise keep the previous state and retry next round.
            birdc_bin = _birdc_bin()
            r = gw_common._run([birdc_bin, "enable", "ros_chr"], timeout=10) if birdc_bin else None
            if r is not None and r.returncode == 0:
                tripped = False
                failures = 0
                action = "ros_chr re-enabled (fail-closed restored)"
            else:
                action = f"birdc failed (rc={r.returncode})" if r is not None else "birdc unavailable; tripped state kept"
                log.warning("BIRD health gate: cannot re-enable ros_chr (%s).", action)
        else:
            failures = 0
    else:
        failures += 1
        if failures >= int(threshold) and not tripped:
            # B-01: only set `tripped` when `birdc disable ros_chr` actually
            # succeeded — a failed withdrawal must not fake fail-open state.
            birdc_bin = _birdc_bin()
            r = gw_common._run([birdc_bin, "disable", "ros_chr"], timeout=10) if birdc_bin else None
            if r is not None and r.returncode == 0:
                tripped = True
                action = "ros_chr disabled (dataplane fail-open)"
                try:
                    alerts_mgr.emit_alert_best_effort(
                        "bird_failopen",
                        "BIRD dataplane fail-open triggered",
                        f"Transparent proxy dataplane unreachable after {failures} consecutive probes ({probe.get('reason', '')}); BIRD withdrew non-China routes (ros_chr disabled).",
                        severity="warning",
                        extra={"engine": str(probe.get("engine") or ""), "target": str(probe.get("target") or "")},
                    )
                except Exception as exc:
                    log.warning("bird_failopen alert dispatch failed: %s", exc)
            else:
                action = f"birdc failed (rc={r.returncode})" if r is not None else "birdc unavailable; tripped state kept"
                log.warning("BIRD health gate: cannot disable ros_chr (%s).", action)

    payload = {
        "skipped": "",
        "healthy": bool(probe.get("healthy")),
        "engine": str(probe.get("engine") or ""),
        "target": str(probe.get("target") or ""),
        "reason": str(probe.get("reason") or ""),
        "failures": failures,
        "tripped": tripped,
        "threshold": int(threshold),
        "action": action,
        "updated_at": now_iso,
    }
    _write_bird_health_state(payload)
    return payload


def get_bird_health_gate_status() -> dict:
    """Read the volatile BIRD dataplane health gate state (never mounts anything)."""
    state = _read_bird_health_state()
    if not state:
        return {
            "skipped": "",
            "healthy": None,
            "engine": "",
            "target": "",
            "reason": "",
            "failures": 0,
            "tripped": False,
            "threshold": BIRD_HEALTH_FAIL_THRESHOLD,
            "action": "",
            "updated_at": "",
        }
    try:
        failures = int(state.get("failures") or 0)
    except (TypeError, ValueError):
        failures = 0
    try:
        threshold = int(state.get("threshold") or BIRD_HEALTH_FAIL_THRESHOLD)
    except (TypeError, ValueError):
        threshold = BIRD_HEALTH_FAIL_THRESHOLD
    return {
        "skipped": str(state.get("skipped") or ""),
        "healthy": state.get("healthy"),
        "engine": str(state.get("engine") or ""),
        "target": str(state.get("target") or ""),
        "reason": str(state.get("reason") or ""),
        "failures": failures,
        "tripped": bool(state.get("tripped")),
        "threshold": threshold,
        "action": str(state.get("action") or ""),
        "updated_at": str(state.get("updated_at") or ""),
    }

def update_nchnroutes(content: str, min_prefixes: int = 100, max_prefixes: int = 50000) -> dict:
    prefix_count, invalid = count_nchnroutes_prefixes(content)
    if invalid:
        raise ValueError("Invalid nchnroutes.conf syntax: " + "; ".join(invalid))
    if prefix_count != 0 and not (min_prefixes <= prefix_count <= max_prefixes):
        raise ValueError(
            f"Prefix count {prefix_count} outside safe bounds ({min_prefixes}..{max_prefixes}, or 0 to clear)."
        )

    NCHNROUTES_CONF.parent.mkdir(parents=True, exist_ok=True)
    old_content = NCHNROUTES_CONF.read_text(encoding="utf-8", errors="ignore") if NCHNROUTES_CONF.is_file() else None
    tmp = NCHNROUTES_CONF.with_suffix(".conf.tmp")
    tmp.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, NCHNROUTES_CONF)
    _ensure_bird_readable(NCHNROUTES_CONF)
    if BIRD_CONF.is_file():
        _ensure_bird_readable(BIRD_CONF)

    bird_bin = shutil.which("bird") or ("/usr/sbin/bird" if Path("/usr/sbin/bird").is_file() else "")
    if bird_bin and BIRD_CONF.is_file():
        chk = gw_common._run([bird_bin, "-p", "-c", str(BIRD_CONF)], timeout=15)
        if chk.returncode != 0:
            if old_content is not None:
                # Audit DF-04③: crash-safe rollback (tmp + fsync + os.replace)
                # — the previous non-atomic write_text() could leave a torn
                # nchnroutes.conf if power died mid-restore.
                rb_tmp = NCHNROUTES_CONF.with_name(f".{NCHNROUTES_CONF.name}.rollback.tmp")
                with open(rb_tmp, "w", encoding="utf-8") as f:
                    f.write(old_content)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(rb_tmp, 0o644)
                os.replace(rb_tmp, NCHNROUTES_CONF)
            else:
                NCHNROUTES_CONF.unlink(missing_ok=True)
            raise ValueError(f"bird -p validation failed: {(chk.stderr or chk.stdout).strip()}")

    reloaded = False
    birdc_bin = shutil.which("birdc") or ("/usr/sbin/birdc" if Path("/usr/sbin/birdc").is_file() else "")
    if birdc_bin:
        rl = gw_common._run([birdc_bin, "configure"], timeout=15)
        reloaded = rl.returncode == 0
        # bird.conf marks ros_chr disabled by default for fail-open safety; re-enable it if proxy is active
        if reloaded and (
            gw_common._run(["systemctl", "is-active", "--quiet", "sing-box.service"], timeout=5).returncode == 0
            or gw_common._run(["systemctl", "is-active", "--quiet", "mirage-rs.service"], timeout=5).returncode == 0
        ):
            # Audit B-09: never re-arm ros_chr while the M3 dataplane health
            # gate is tripped — that would drag traffic back into the blackhole
            # the gate just withdrew routes for (fail-open must stay fail-open).
            if get_bird_health_gate_status().get("tripped"):
                log.warning("Skipping `birdc enable ros_chr`: BIRD dataplane health gate is tripped (fail-open kept).")
            else:
                gw_common._run([birdc_bin, "enable", "ros_chr"], timeout=10)

    return {
        "ok": True,
        "prefix_count": prefix_count,
        "reloaded": reloaded,
        "message": f"Updated nchnroutes.conf ({prefix_count} prefixes){' and reloaded BIRD 2' if reloaded else ''}.",
    }

BIRD_CN_SOURCES = {
    "china-operator-ip": {
        "label": "gaoyifan/china-operator-ip (BGP RIB)",
        "url": "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
    },
    "chnroutes2": {
        "label": "misakaio/chnroutes2",
        "url": "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt",
    },
    "loyalsoldier-cn": {
        "label": "Loyalsoldier/geoip (cn.txt)",
        "url": "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt",
    },
}

BIRD_RESERVED_V4_CIDRS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

def compute_non_china_cidrs(cn_cidrs: list, include_fakeip_cidr: str = "", extra_exclude_cidrs: list = None) -> list:
    """Compute minimal collapsed non-China IPv4 CIDRs via O(N log N) integer interval subtraction."""
    intervals = []

    def _add_cidr(raw_c: str):
        txt = str(raw_c or "").strip()
        if not txt:
            return
        try:
            net = ipaddress.IPv4Network(txt, strict=False)
            intervals.append((int(net.network_address), int(net.broadcast_address)))
        except ValueError:
            pass

    for c in BIRD_RESERVED_V4_CIDRS:
        _add_cidr(c)
    for c in (cn_cidrs or []):
        _add_cidr(c)
    for c in (extra_exclude_cidrs or []):
        _add_cidr(c)

    # Sort and merge overlapping/adjacent excluded intervals
    intervals.sort()
    merged = []
    for s, e in intervals:
        if not merged or s > merged[-1][1] + 1:
            merged.append([s, e])
        elif e > merged[-1][1]:
            merged[-1][1] = e

    # Collect complement gaps across [0, 0xFFFFFFFF]
    out_nets = []
    cursor = 0
    max_ip = 0xFFFFFFFF
    for s, e in merged:
        if s > cursor:
            out_nets.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(s - 1)))
        cursor = e + 1
        if cursor > max_ip:
            break
    if cursor <= max_ip:
        out_nets.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(max_ip)))

    # Optionally include active FakeIP pool (e.g. 198.18.0.0/15) so RouterOS routes FakeIP straight to side-router
    fk_txt = str(include_fakeip_cidr or "").strip()
    if fk_txt:
        try:
            out_nets.append(ipaddress.IPv4Network(fk_txt, strict=False))
        except ValueError:
            pass

    collapsed = list(ipaddress.collapse_addresses(out_nets))
    return [f"{n.network_address}/{n.prefixlen}" for n in collapsed]

BIRD_SCHEDULE_PRESETS = {
    "daily": "*-*-* 04:00:00",
    "every3d": "*-*-01,04,07,10,13,16,19,22,25,28 04:00:00",
    "weekly": "Mon *-*-* 04:00:00",
    "monthly": "*-*-01 04:00:00",
}

BIRD_SCHEDULE_DOWS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

ON_CALENDAR_RE = re.compile(r"^[A-Za-z0-9\s*:.,/~+-]{3,120}$")

def _compose_bird_on_calendar(preset: str, dow: str = "Mon", dom: int = 1, hour: int = 4, minute: int = 0) -> str:
    d = dow if dow in BIRD_SCHEDULE_DOWS else "Mon"
    dm = max(1, min(28, int(dom)))
    hh = max(0, min(23, int(hour)))
    mm = max(0, min(59, int(minute)))
    if preset == "daily":
        return f"*-*-* {hh:02d}:{mm:02d}:00"
    if preset == "every3d":
        return f"*-*-01,04,07,10,13,16,19,22,25,28 {hh:02d}:{mm:02d}:00"
    if preset == "monthly":
        return f"*-*-{dm:02d} {hh:02d}:{mm:02d}:00"
    return f"{d} *-*-* {hh:02d}:{mm:02d}:00"

def _parse_bird_on_calendar(cal: str) -> dict:
    out = {"schedule_dow": "Mon", "schedule_dom": 1, "schedule_hour": 4, "schedule_minute": 0}
    s = str(cal or "").strip()
    m_dow = re.match(r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\b", s)
    if m_dow:
        out["schedule_dow"] = m_dow.group(1)
    m_dom = re.search(r"\*-\*-(\d{1,2})\b", s)
    if m_dom:
        val = int(m_dom.group(1))
        if 1 <= val <= 28:
            out["schedule_dom"] = val
    m_hm = re.search(r"\b(\d{1,2}):(\d{1,2})(?::\d{1,2})?\b", s)
    if m_hm:
        h, m = int(m_hm.group(1)), int(m_hm.group(2))
        if 0 <= h <= 23:
            out["schedule_hour"] = h
        if 0 <= m <= 59:
            out["schedule_minute"] = m
    return out

def _default_bird_route_config() -> dict:
    return {
        "source": "china-operator-ip",
        "custom_url": "",
        "next_hop": "",
        "mirror": "",
        "include_fakeip": True,
        "extra_exclude": "",
        "schedule_enabled": False,
        "schedule_preset": "weekly",
        "schedule_dow": "Mon",
        "schedule_dom": 1,
        "schedule_hour": 4,
        "schedule_minute": 0,
        "on_calendar": BIRD_SCHEDULE_PRESETS["weekly"],
        "sync_tier2_after": False,
    }

def load_bird_route_config() -> dict:
    cfg = _default_bird_route_config()
    raw = {}
    if BIRD_ROUTES_CONF.is_file():
        try:
            loaded = json.loads(BIRD_ROUTES_CONF.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded
                cfg.update(loaded)
        except Exception as exc:
            log.warning("Corrupt %s, falling back to defaults: %s", BIRD_ROUTES_CONF, exc)
    preset = str(cfg.get("schedule_preset") or "weekly").strip()
    if preset not in (*BIRD_SCHEDULE_PRESETS.keys(), "custom"):
        preset = "weekly"
    cfg["schedule_preset"] = preset

    parsed = _parse_bird_on_calendar(str(cfg.get("on_calendar") or ""))
    dow = str(raw.get("schedule_dow") if "schedule_dow" in raw else parsed["schedule_dow"]).strip()
    cfg["schedule_dow"] = dow if dow in BIRD_SCHEDULE_DOWS else "Mon"
    try:
        dom = int(raw.get("schedule_dom") if "schedule_dom" in raw else parsed["schedule_dom"])
    except (TypeError, ValueError):
        dom = 1
    cfg["schedule_dom"] = max(1, min(28, dom))
    try:
        hh = int(raw.get("schedule_hour") if "schedule_hour" in raw else parsed["schedule_hour"])
    except (TypeError, ValueError):
        hh = 4
    cfg["schedule_hour"] = max(0, min(23, hh))
    try:
        mm = int(raw.get("schedule_minute") if "schedule_minute" in raw else parsed["schedule_minute"])
    except (TypeError, ValueError):
        mm = 0
    cfg["schedule_minute"] = max(0, min(59, mm))

    if preset != "custom":
        cfg["on_calendar"] = _compose_bird_on_calendar(
            preset, cfg["schedule_dow"], cfg["schedule_dom"], cfg["schedule_hour"], cfg["schedule_minute"]
        )
    cfg["schedule_enabled"] = bool(cfg.get("schedule_enabled", False))
    cfg["include_fakeip"] = bool(cfg.get("include_fakeip", True))
    cfg["sync_tier2_after"] = bool(cfg.get("sync_tier2_after", False))
    for k in ("source", "custom_url", "next_hop", "mirror", "extra_exclude", "on_calendar"):
        cfg[k] = str(cfg.get(k) or "").strip()
    if cfg["source"] not in (*BIRD_CN_SOURCES.keys(), "custom"):
        cfg["source"] = "china-operator-ip"
    return cfg

def _validate_on_calendar(expr: str) -> str:
    cal = " ".join(str(expr or "").strip().split())
    if not cal or not ON_CALENDAR_RE.match(cal):
        raise ValueError("Invalid systemd OnCalendar expression (e.g. 'Mon *-*-* 04:00:00' or '*-*-* 04:00:00').")
    if Path("/usr/bin/systemd-analyze").is_file():
        r = gw_common._run(["systemd-analyze", "calendar", cal], timeout=5)
        if r.returncode != 0:
            err = (r.stderr or r.stdout or "syntax error").strip().splitlines()[0]
            raise ValueError(f"Invalid OnCalendar schedule '{cal}': {err}")
    return cal

def save_bird_route_config(patch: dict) -> dict:
    with gw_common._config_lock():
        cfg = load_bird_route_config()
        if isinstance(patch, dict):
            for k in (
                "source",
                "custom_url",
                "next_hop",
                "mirror",
                "include_fakeip",
                "extra_exclude",
                "schedule_enabled",
                "schedule_preset",
                "schedule_dow",
                "schedule_dom",
                "schedule_hour",
                "schedule_minute",
                "on_calendar",
                "sync_tier2_after",
            ):
                if k in patch:
                    cfg[k] = patch[k]

        src = str(cfg.get("source") or "china-operator-ip").strip()
        if src not in (*BIRD_CN_SOURCES.keys(), "custom"):
            raise ValueError(f"Unsupported route source '{src}'.")
        cfg["source"] = src
        cfg["custom_url"] = str(cfg.get("custom_url") or "").strip()
        if src == "custom" and cfg["custom_url"] and not cfg["custom_url"].startswith(("http://", "https://")):
            raise ValueError("Custom source URL must start with http:// or https://.")

        nh = str(cfg.get("next_hop") or "").strip()
        if nh:
            try:
                addr = ipaddress.IPv4Address(nh)
                if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
                    raise ValueError("reserved")
                nh = str(addr)
            except ValueError as exc:
                raise ValueError(f"Invalid transparent gateway next-hop IPv4 '{nh}'.") from exc
        cfg["next_hop"] = nh
        cfg["mirror"] = str(cfg.get("mirror") or "").strip()
        cfg["extra_exclude"] = str(cfg.get("extra_exclude") or "").strip()
        cfg["include_fakeip"] = bool(cfg.get("include_fakeip", True))
        cfg["schedule_enabled"] = bool(cfg.get("schedule_enabled", False))
        cfg["sync_tier2_after"] = bool(cfg.get("sync_tier2_after", False))

        preset = str(cfg.get("schedule_preset") or "weekly").strip()
        if preset not in (*BIRD_SCHEDULE_PRESETS.keys(), "custom"):
            raise ValueError(f"Unsupported schedule preset '{preset}'.")
        cfg["schedule_preset"] = preset

        dow = str(cfg.get("schedule_dow") or "Mon").strip()
        if dow not in BIRD_SCHEDULE_DOWS:
            raise ValueError(f"Unsupported weekday '{dow}'.")
        cfg["schedule_dow"] = dow
        try:
            dom = int(cfg.get("schedule_dom", 1))
            hh = int(cfg.get("schedule_hour", 4))
            mm = int(cfg.get("schedule_minute", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid schedule day/hour/minute selector value.") from exc
        if not (1 <= dom <= 28) or not (0 <= hh <= 23) or not (0 <= mm <= 59):
            raise ValueError("Schedule day (1-28), hour (0-23), or minute (0-59) out of range.")
        cfg["schedule_dom"] = dom
        cfg["schedule_hour"] = hh
        cfg["schedule_minute"] = mm

        cal = (
            _compose_bird_on_calendar(preset, dow, dom, hh, mm)
            if preset != "custom"
            else str(cfg.get("on_calendar") or "").strip()
        )
        cfg["on_calendar"] = _validate_on_calendar(cal) if (cfg["schedule_enabled"] or preset == "custom") else (cal or BIRD_SCHEDULE_PRESETS["weekly"])

        BIRD_ROUTES_CONF.parent.mkdir(parents=True, exist_ok=True)
        tmp = BIRD_ROUTES_CONF.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, BIRD_ROUTES_CONF)
        return cfg

def _write_bird_routes_last(payload: dict) -> None:
    try:
        BIRD_ROUTES_LAST_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = BIRD_ROUTES_LAST_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, BIRD_ROUTES_LAST_FILE)
    except OSError:
        pass

def get_bird_schedule_status() -> dict:
    active = False
    state = "inactive"
    next_trigger = ""
    last_trigger = ""
    if Path("/run/systemd/system").is_dir():
        r = gw_common._run(
            [
                "systemctl",
                "show",
                BIRD_TIMER_UNIT,
                "--property=ActiveState,NextElapseUSecRealtime,LastTriggerUSec",
            ],
            timeout=5,
        )
        if r.returncode == 0:
            kv = {}
            for ln in r.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    kv[k.strip()] = v.strip()
            state = kv.get("ActiveState") or "inactive"
            active = state == "active"
            nt = kv.get("NextElapseUSecRealtime") or ""
            lt = kv.get("LastTriggerUSec") or ""
            next_trigger = "" if nt in ("", "n/a", "0") else nt
            last_trigger = "" if lt in ("", "n/a", "0") else lt

    last_run = None
    if BIRD_ROUTES_LAST_FILE.is_file():
        try:
            raw = json.loads(BIRD_ROUTES_LAST_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                last_run = raw
        except Exception:
            last_run = None

    return {
        "active": active,
        "state": state,
        "next_trigger": next_trigger,
        "last_trigger": last_trigger,
        "last_run": last_run,
    }

def apply_bird_route_schedule(cfg: dict) -> dict:
    """Apply declarative BIRD route schedule to RAM-only /run/systemd/system drop-in (zero disk writes)."""
    enabled = bool(cfg.get("schedule_enabled", False))
    has_systemd = Path("/run/systemd/system").is_dir()

    if enabled:
        cal = _validate_on_calendar(str(cfg.get("on_calendar") or BIRD_SCHEDULE_PRESETS["weekly"]))
        dropin_text = (
            "# Managed in RAM by appliance-web from /etc/appliance/bird-routes.json\n"
            "[Timer]\n"
            "OnCalendar=\n"
            f"OnCalendar={cal}\n"
            "RandomizedDelaySec=15m\n"
            "Persistent=false\n"
        )
        prev_dropin = BIRD_TIMER_DROPIN.read_text(encoding="utf-8") if BIRD_TIMER_DROPIN.is_file() else ""
        dropin_changed = prev_dropin != dropin_text
        if dropin_changed:
            BIRD_TIMER_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            tmp = BIRD_TIMER_DROPIN.with_suffix(".conf.tmp")
            tmp.write_text(dropin_text, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, BIRD_TIMER_DROPIN)
        if has_systemd:
            is_act = gw_common._run(["systemctl", "is-active", "--quiet", BIRD_TIMER_UNIT], timeout=5).returncode == 0
            if dropin_changed:
                gw_common._run(["systemctl", "daemon-reload"], timeout=15)
            if dropin_changed or not is_act:
                rs = gw_common._run(["systemctl", "restart", BIRD_TIMER_UNIT], timeout=15)
                if rs.returncode != 0:
                    raise RuntimeError(f"Failed to start {BIRD_TIMER_UNIT}: {(rs.stderr or rs.stdout).strip()}")
    else:
        if has_systemd and gw_common._run(["systemctl", "is-active", "--quiet", BIRD_TIMER_UNIT], timeout=5).returncode == 0:
            gw_common._run(["systemctl", "stop", BIRD_TIMER_UNIT], timeout=15)
        removed = False
        try:
            if BIRD_TIMER_DROPIN.is_file():
                BIRD_TIMER_DROPIN.unlink()
                removed = True
            if BIRD_TIMER_DROPIN.parent.is_dir() and not any(BIRD_TIMER_DROPIN.parent.iterdir()):
                BIRD_TIMER_DROPIN.parent.rmdir()
        except OSError:
            pass
        if has_systemd and removed:
            gw_common._run(["systemctl", "daemon-reload"], timeout=15)

    return get_bird_schedule_status()

def save_and_apply_bird_schedule(data: dict) -> dict:
    cfg = save_bird_route_config(data or {})
    st = apply_bird_route_schedule(cfg)
    if cfg["schedule_enabled"]:
        nxt = f" (next: {st['next_trigger']})" if st.get("next_trigger") else ""
        msg = f"Saved BIRD route timer ({cfg['on_calendar']}){nxt}."
    else:
        msg = "Disabled BIRD route auto-update timer."
    return {
        "ok": True,
        "route_config": cfg,
        "schedule_status": st,
        "message": msg,
    }

def run_scheduled_bird_route_sync() -> dict:
    """Execute one scheduled BIRD route sync using /etc/appliance/bird-routes.json (never dirties Tier 1)."""
    cfg = load_bird_route_config()
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        res = generate_and_apply_bird_routes(
            source=cfg.get("source", "china-operator-ip"),
            custom_url=cfg.get("custom_url", ""),
            mirror_prefix=cfg.get("mirror", ""),
            include_fakeip=bool(cfg.get("include_fakeip", True)),
            extra_exclude=cfg.get("extra_exclude", ""),
            next_hop=cfg.get("next_hop", ""),
            persist_params=False,
        )
        synced_tier2 = False
        if cfg.get("sync_tier2_after"):
            sync_res = pm_boot.sync_cache(force=False)
            synced_tier2 = bool(sync_res.get("ok"))
        res["synced_tier2"] = synced_tier2
        _write_bird_routes_last(
            {
                "ok": True,
                "ran_at": now_iso,
                "trigger": "timer",
                "prefix_count": res.get("prefix_count", 0),
                "next_hop": res.get("next_hop", ""),
                "source": res.get("source", ""),
                "reloaded": bool(res.get("reloaded")),
                "synced_tier2": synced_tier2,
                "message": res.get("message", ""),
            }
        )
        return res
    except Exception as exc:
        _write_bird_routes_last(
            {
                "ok": False,
                "ran_at": now_iso,
                "trigger": "timer",
                "error": str(exc),
            }
        )
        raise

def generate_and_apply_bird_routes(
    source: str = "china-operator-ip",
    custom_url: str = "",
    mirror_prefix: str = "",
    include_fakeip: bool = True,
    extra_exclude: str = "",
    next_hop: str = "",
    persist_params: bool = True,
) -> dict:
    """Fetch a live BGP China IP list, compute collapsed non-China routes via transparent gateway, validate & reload BIRD 2."""
    gw_raw = str(next_hop or "").strip() or gw_ssshare._detect_primary_lan_ip()
    try:
        gw_addr = ipaddress.IPv4Address(gw_raw)
        if gw_addr.is_unspecified or gw_addr.is_loopback or gw_addr.is_multicast:
            raise ValueError("reserved")
        gw_ip = str(gw_addr)
    except ValueError as exc:
        raise ValueError(
            f"Invalid transparent gateway next-hop IPv4 '{gw_raw}'. Please enter a valid LAN gateway IP (e.g. 172.16.0.148)."
        ) from exc

    src_key = str(source or "china-operator-ip").strip()
    if src_key == "custom":
        raw_url = str(custom_url or "").strip()
        if not raw_url.startswith(("http://", "https://")):
            raise ValueError("Custom source URL must start with http:// or https://.")
        src_label = raw_url
    else:
        meta = BIRD_CN_SOURCES.get(src_key)
        if not meta:
            raise ValueError(f"Unsupported route source '{src_key}'.")
        raw_url = meta["url"]
        src_label = meta["label"]

    dl_url = gw_common._apply_mirror_prefix(raw_url, mirror_prefix) if mirror_prefix else raw_url
    req = urllib.request.Request(dl_url, headers={"User-Agent": "Debian-KVM-Appliance-v4"})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = resp.read(8 * 1024 * 1024).decode("utf-8", errors="ignore")
    except Exception as exc:
        raise RuntimeError(f"Failed to download China IP list from {dl_url}: {exc}") from exc

    cn_cidrs = []
    for ln in body.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";", "//")):
            continue
        tok = s.split()[0].rstrip(",;")
        try:
            net = ipaddress.IPv4Network(tok, strict=False)
            cn_cidrs.append(f"{net.network_address}/{net.prefixlen}")
        except ValueError:
            continue

    if len(cn_cidrs) < 500:
        raise ValueError(f"Downloaded list has only {len(cn_cidrs)} valid IPv4 CIDRs (expected >= 500); aborted to protect BIRD routes.")

    fk_cidr = ""
    if include_fakeip:
        st = metrics_logs_mgr.read_proxy_status()
        prof_eng = "mirage-rs" if st.get("active_engine") == "mirage-rs" else "sing-box"
        prof = gw_profile.load_gateway_profile(prof_eng)
        fk_cidr = str((prof.get("dns") or {}).get("fakeip_range") or "198.18.0.0/15").strip()

    extra_list = [x.strip() for x in re.split(r"[\r\n,;\s]+", str(extra_exclude or "")) if x.strip()]
    non_cn = compute_non_china_cidrs(cn_cidrs, include_fakeip_cidr=fk_cidr, extra_exclude_cidrs=extra_list)

    now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = [
        f"# Auto-generated non-China routes by appliance-web ({now_s})",
        f"# Source: {src_label} ({len(cn_cidrs)} CN CIDRs -> {len(non_cn)} aggregated overseas prefixes)",
        f"# Transparent Gateway Next-Hop: {gw_ip}",
    ]
    if fk_cidr:
        header.append(f"# Includes FakeIP CIDR: {fk_cidr}")
    content = "\n".join(header + [f"route {c} via {gw_ip};" for c in non_cn]) + "\n"

    res = update_nchnroutes(content)
    res["source"] = src_label
    res["cn_count"] = len(cn_cidrs)
    res["include_fakeip"] = fk_cidr
    res["next_hop"] = gw_ip
    res["message"] = (
        f"Generated {res['prefix_count']} overseas prefixes via {gw_ip} from {src_label} ({len(cn_cidrs)} CN CIDRs)"
        + (f" + FakeIP {fk_cidr}" if fk_cidr else "")
        + (" and reloaded BIRD 2." if res.get("reloaded") else ".")
    )
    if persist_params:
        try:
            save_bird_route_config(
                {
                    "source": src_key,
                    "custom_url": custom_url if src_key == "custom" else "",
                    "next_hop": gw_ip,
                    "mirror": mirror_prefix,
                    "include_fakeip": bool(include_fakeip),
                    "extra_exclude": extra_exclude,
                }
            )
        except Exception as exc:
            log.warning("Failed to persist bird route config: %s", exc)
    _write_bird_routes_last(
        {
            "ok": True,
            "ran_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "trigger": "manual" if persist_params else "timer",
            "prefix_count": res.get("prefix_count", 0),
            "next_hop": gw_ip,
            "source": src_label,
            "reloaded": bool(res.get("reloaded")),
            "message": res["message"],
        }
    )
    return res
