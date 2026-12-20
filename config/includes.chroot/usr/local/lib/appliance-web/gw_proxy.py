"""
Proxy engine configuration (sing-box / mirage-rs JSON), engine switching, subscription parsing and GitHub ruleset repository indexing.
"""

import grp
import gzip
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import applog
import gw_common
import gw_binaries
import gw_profile
import gw_telemetry
import gw_ssshare
import metrics_logs_mgr
import persistence_mgr
import sb_compile
import sb_nodes



log = applog.get_logger(__name__)

SINGBOX_CONF = Path("/etc/appliance/proxy/sing-box/config.json")

MIRAGE_CONF = Path("/etc/appliance/proxy/mirage-rs/config.json")

_RULESET_REPO_CACHE = {}  # (owner, repo, branch, subpath) -> {"ts": float, "branch": str, "items": list}

RULESET_CACHE_TTL = 1800  # 30 minutes in RAM

def _engine_paths(engine: str) -> tuple:
    if engine == "sing-box":
        return gw_binaries.resolve_engine_bin("sing-box"), SINGBOX_CONF
    if engine == "mirage-rs":
        return gw_binaries.MIRAGE_BIN, MIRAGE_CONF
    raise ValueError(f"Unsupported proxy engine: {engine}")

def get_proxy_overview(engine: str = "sing-box") -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        engine = "sing-box"
    _, conf_path = _engine_paths(engine)
    content = conf_path.read_text(encoding="utf-8", errors="ignore") if conf_path.is_file() else ""
    status = metrics_logs_mgr.read_proxy_status()
    autostart = persistence_mgr.load_autostart()
    bin_info = gw_binaries.get_binary_info(engine)
    return {
        "engine": engine,
        "config_path": str(conf_path),
        "content": content,
        "status": status,
        "binary": bin_info,
        "configured_autostart": autostart.get("proxy_engine", ""),
    }

def save_proxy_config(engine: str, content: str) -> dict:
    _, conf_path = _engine_paths(engine)
    try:
        json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid {engine} JSON: {exc}") from exc
    # Audit DF-04②: stage + fsync + replace under the shared config lock so a
    # concurrent profile apply / engine switch can never interleave a torn or
    # stale config.json.
    with gw_common._config_lock():
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = conf_path.with_suffix(conf_path.suffix + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content if content.endswith("\n") else content + "\n")
            f.flush()
            os.fsync(f.fileno())
        # DF-01: both engines may execute their config under the unprivileged
        # `proxy` service account, so keep it 0640 root:proxy (group-readable) —
        # mirage-rs previously got 0600, unreadable after a dropped-privilege probe.
        os.chmod(tmp, 0o640)
        try:
            proxy_gid = grp.getgrnam("proxy").gr_gid
            os.chown(tmp, 0, proxy_gid)
        except (KeyError, OSError):
            pass
        os.replace(tmp, conf_path)
    return {"ok": True, "engine": engine, "path": str(conf_path), "message": f"Saved {conf_path}."}

def check_proxy_config(engine: str) -> dict:
    bin_path, conf_path = _engine_paths(engine)
    if not bin_path.is_file():
        raise ValueError(f"Binary not installed ({bin_path}). Download or upload {engine} first.")
    if not conf_path.is_file():
        raise ValueError(f"Config file missing: {conf_path}")
    # A-18: run `check` through the dropped-privilege runner — never execute the
    # engine binary as root against a (possibly user-edited) config.
    r = gw_binaries._run_dropped([str(bin_path), "check", "-c", str(conf_path)], timeout=20)
    out = (r.stdout + "\n" + r.stderr).strip()
    if r.returncode != 0:
        raise ValueError(out or f"{engine} check failed (exit {r.returncode})")
    return {"ok": True, "engine": engine, "message": out or f"{engine} configuration is valid."}

def switch_proxy_engine(engine: str) -> dict:
    if engine == "mirage-singbox":
        engine = "sing-box-ebpf"
    if engine not in ("sing-box", "sing-box-ebpf", "mirage-rs", "none"):
        raise ValueError("Engine must be 'sing-box', 'sing-box-ebpf', 'mirage-rs', or 'none'.")

    with gw_common._config_lock():
        autostart = persistence_mgr.load_autostart()
        if engine == "none":
            gw_common._run(["systemctl", "stop", "mirage-rs.service", "sing-box.service"], timeout=30)
            if gw_common.SB_EBPF_HELPER.is_file():
                gw_common._run([str(gw_common.SB_EBPF_HELPER), "down"], timeout=10)
            if gw_common.TPROXY_HELPER.is_file():
                gw_common._run([str(gw_common.TPROXY_HELPER), "clean"], timeout=10)
            if gw_profile.EBPF_FW_HELPER.is_file():
                gw_common._run([str(gw_profile.EBPF_FW_HELPER), "restore"], timeout=10)
            autostart["proxy_engine"] = ""
            persistence_mgr.save_autostart(autostart)
            try:
                import gw_smartselect  # deferred: avoid circular import at module load time
                gw_smartselect.notify_daemon("HUP", ensure_started=False)
            except Exception:
                pass
            return {"ok": True, "active_engine": "none", "message": "Stopped proxy engine (BGP routes withdrawn fail-open; firewall rules restored)."}

        svc_eng = "sing-box" if engine in ("sing-box", "sing-box-ebpf") else "mirage-rs"
        other = "mirage-rs" if svc_eng == "sing-box" else "sing-box"

        # Keep sing-box profile.json and config.json tproxy-in listen address synced between sing-box and sing-box-ebpf
        if svc_eng == "sing-box":
            prof = gw_profile.load_gateway_profile("sing-box")
            engine_changed = prof.get("engine") != engine
            if engine_changed:
                prof["engine"] = engine
                gw_profile.save_gateway_profile(prof, engine="sing-box")
            if gw_profile.PROFILE_CONF.is_file() and (engine_changed or not SINGBOX_CONF.is_file()):
                comp = gw_profile.compile_gateway_profile(prof, engine=engine)
                save_proxy_config("sing-box", comp["content"])
            elif SINGBOX_CONF.is_file():
                try:
                    sb_doc = json.loads(SINGBOX_CONF.read_text(encoding="utf-8"))
                    desired_listen = "0.0.0.0" if engine == "sing-box-ebpf" else "::"
                    patched = False
                    for ib in sb_doc.get("inbounds") or []:
                        if isinstance(ib, dict) and str(ib.get("type") or "").lower() == "tproxy" and ib.get("listen") != desired_listen:
                            ib["listen"] = desired_listen
                            patched = True
                    if patched:
                        save_proxy_config("sing-box", json.dumps(sb_doc, indent=2, ensure_ascii=False) + "\n")
                except Exception as exc:
                    log.warning("Failed to patch sing-box TPROXY listen port during engine switch: %s", exc)

        check_proxy_config(svc_eng)
        gw_common._run(["systemctl", "stop", f"{other}.service"], timeout=20)
        if engine == "sing-box":
            if gw_common.SB_EBPF_HELPER.is_file():
                gw_common._run([str(gw_common.SB_EBPF_HELPER), "down"], timeout=10)
            if gw_profile.EBPF_FW_HELPER.is_file():
                gw_common._run([str(gw_profile.EBPF_FW_HELPER), "restore"], timeout=10)
        st = gw_common._run(["systemctl", "restart", f"{svc_eng}.service"], timeout=30)
        if st.returncode != 0:
            raise RuntimeError(f"Failed to start {svc_eng}.service: {(st.stderr or st.stdout).strip()}")

        gw_ssshare.sync_ss_blacklist_nft(gw_ssshare.load_ss_share_config())
        autostart["proxy_engine"] = engine
        persistence_mgr.save_autostart(autostart)
    fw = gw_profile._read_proxy_firewall_state()
    if engine == "sing-box":
        fw_txt = " Auto-created TPROXY nftables rules." if fw["tproxy_table_active"] else " TPROXY nftables auto-creation disabled (manual mode)."
    elif engine == "sing-box-ebpf":
        ifaces = ",".join(fw["sb_ebpf_ifaces"]) or "LAN"
        fk = f", FakeIP {fw['sb_ebpf_fakeip_range']}" if fw["sb_ebpf_fakeip_range"] else ""
        n_trim = len(fw["ebpf_removed_tables"]) + len(fw["ebpf_removed_chains"]) + len(fw["ebpf_removed_rules"])
        trim_s = f"; auto-disabled {n_trim} redundant FW items" if n_trim else ""
        fw_txt = f" Kernel eBPF active on {ifaces}{fk}{trim_s}."
    else:
        n_trim = len(fw["ebpf_removed_tables"]) + len(fw["ebpf_removed_chains"]) + len(fw["ebpf_removed_rules"])
        fw_txt = f" Auto-disabled {n_trim} redundant firewall items." if n_trim else " TPROXY firewall cleaned."
    try:
        import gw_smartselect  # deferred: avoid circular import at module load time
        gw_smartselect.notify_daemon("HUP", ensure_started=True)
    except Exception:
        pass
    return {
        "ok": True,
        "active_engine": engine,
        "message": f"Switched active proxy engine to {engine}.{fw_txt} Click Save to USB to persist.",
    }

def get_singbox_template(version_override: str = "") -> dict:
    ver = str(version_override or "").strip()
    if not ver:
        ver = gw_binaries.get_binary_info("sing-box").get("version", "")
    tpl = sb_compile.build_default_singbox_template(ver)
    return {
        "ok": True,
        "version": ver,
        "config": tpl,
        "content": json.dumps(tpl, indent=2, ensure_ascii=False) + "\n",
    }

def parse_proxy_nodes(text: str = "", url: str = "") -> dict:
    if str(url or "").strip():
        return sb_nodes.fetch_and_parse_subscription(url)
    return sb_nodes.parse_nodes_payload(text)

def parse_github_repo_spec(raw: str) -> dict:
    """
    Parse a GitHub project URL or shorthand into {owner, repo, branch, subpath}:
      - https://github.com/SagerNet/sing-geosite
      - https://github.com/SagerNet/sing-geosite/tree/rule-set
      - https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo/geosite
      - SagerNet/sing-geosite[@branch[/subpath]]
    """
    s = str(raw or "").strip().rstrip("/")
    if not s:
        raise ValueError("Repository URL or owner/repo is required.")
    if s.endswith(".git"):
        s = s[:-4]

    owner = repo = branch = subpath = ""
    if s.startswith(("http://", "https://")):
        u = urllib.parse.urlsplit(s)
        host = (u.hostname or "").lower()
        parts = [p for p in u.path.strip("/").split("/") if p]
        if host in ("github.com", "www.github.com"):
            if len(parts) < 2:
                raise ValueError("GitHub URL must include owner and repository name.")
            owner, repo = parts[0], parts[1]
            if len(parts) >= 4 and parts[2] in ("tree", "blob"):
                branch = parts[3]
                if len(parts) > 4:
                    subpath = "/".join(parts[4:])
        elif host == "raw.githubusercontent.com":
            if len(parts) < 3:
                raise ValueError("Invalid raw.githubusercontent.com URL.")
            owner, repo, branch = parts[0], parts[1], parts[2]
            if len(parts) > 3:
                subpath = "/".join(parts[3:])
        else:
            raise ValueError("Only GitHub repository URLs (github.com/owner/repo) or owner/repo shorthand are supported.")
    else:
        if "@" in s:
            left, right = s.split("@", 1)
            r_parts = [p for p in right.strip("/").split("/") if p]
            if r_parts:
                branch = r_parts[0]
                subpath = "/".join(r_parts[1:])
        else:
            left = s
        l_parts = [p for p in left.strip("/").split("/") if p]
        if len(l_parts) < 2:
            raise ValueError("Use 'owner/repo' or 'https://github.com/owner/repo'.")
        owner, repo = l_parts[0], l_parts[1]
        if len(l_parts) > 2 and not subpath:
            subpath = "/".join(l_parts[2:])

    ident_re = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
    if not ident_re.match(owner) or not ident_re.match(repo):
        raise ValueError("Invalid GitHub owner or repository name.")
    if branch and not re.match(r"^[A-Za-z0-9._/-]{1,120}$", branch):
        raise ValueError("Invalid branch name.")
    return {"owner": owner, "repo": repo, "branch": branch, "subpath": subpath.strip("/")}

def _github_api_get_json(api_url: str, mirror_prefix: str = "", timeout: int = 20):
    def _fetch(url: str):
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Accept-Encoding": "gzip",
                "User-Agent": "Debian-KVM-Appliance-v4",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            blob = resp.read(gw_binaries.MAX_RELEASES_JSON_BYTES + 1)
            if len(blob) > gw_binaries.MAX_RELEASES_JSON_BYTES:
                raise RuntimeError("GitHub API response exceeded 16 MiB limit.")
            if blob[:2] == b"\x1f\x8b":
                try:
                    blob = gzip.decompress(blob)
                except (gzip.BadGzipFile, EOFError, OSError) as exc:
                    raise RuntimeError(f"Corrupt gzip payload from GitHub API: {exc}") from exc
            try:
                return json.loads(blob.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid JSON returned by GitHub API: {exc}") from exc

    try:
        return _fetch(api_url)
    except urllib.error.URLError as exc:
        if mirror_prefix:
            try:
                return _fetch(gw_common._apply_mirror_prefix(api_url, mirror_prefix))
            except Exception:
                pass
        raise RuntimeError(f"GitHub API request failed ({api_url}): {exc}") from exc

def _detect_ruleset_branch(owner: str, repo: str, mirror_prefix: str = "") -> str:
    preferred = ("rule-set", "sing", "ruleset-geosite", "ruleset-geoip", "rule-set-geosite", "main", "master")
    try:
        branches = _github_api_get_json(
            f"https://api.github.com/repos/{owner}/{repo}/branches?per_page=30",
            mirror_prefix=mirror_prefix,
            timeout=15,
        )
        names = [str(b.get("name") or "") for b in (branches if isinstance(branches, list) else []) if b.get("name")]
        for cand in preferred:
            if cand in names:
                return cand
        if names:
            return names[0]
    except Exception:
        pass
    meta = _github_api_get_json(f"https://api.github.com/repos/{owner}/{repo}", mirror_prefix=mirror_prefix, timeout=15)
    return str((meta or {}).get("default_branch") or "main")

def _derive_ruleset_tag(rel_path: str) -> str:
    p = rel_path.strip("/")
    base = os.path.basename(p)
    stem = re.sub(r"\.(srs|json)$", "", base, flags=re.I)
    parent = os.path.basename(os.path.dirname(p)).lower()
    low_stem = stem.lower()
    if parent in ("geosite", "geoip") and not low_stem.startswith(f"{parent}-"):
        return f"{parent}-{stem}"
    return stem

def fetch_ruleset_repo_index(repo_url: str, mirror_prefix: str = "", force_refresh: bool = False) -> dict:
    """Fetch and index all .srs / .json sing-box rule-set files from a GitHub repository in one API call."""
    spec = parse_github_repo_spec(repo_url)
    owner, repo, branch, subpath = spec["owner"], spec["repo"], spec["branch"], spec["subpath"]
    if not branch:
        branch = _detect_ruleset_branch(owner, repo, mirror_prefix=mirror_prefix)

    cache_key = (owner.lower(), repo.lower(), branch, subpath)
    now = time.time()
    cached = None
    if not force_refresh:
        with gw_telemetry._TRAFFIC_LOCK:
            ent = _RULESET_REPO_CACHE.get(cache_key)
            if ent and (now - ent["ts"]) < RULESET_CACHE_TTL:
                cached = ent

    if cached:
        items = cached["items"]
    else:
        effective_subpath = subpath
        if not effective_subpath:
            # Peek shallow root tree (tiny 1KB response): if repo has `geo/` + `asn/` (e.g. MetaCubeX/meta-rules-dat
            # where `asn/` alone holds 90,000+ blobs that cause GitHub 100k tree truncation), scope automatically to `geo`.
            try:
                shallow = _github_api_get_json(
                    f"https://api.github.com/repos/{owner}/{repo}/git/trees/{urllib.parse.quote(branch, safe='')}",
                    mirror_prefix=mirror_prefix,
                    timeout=15,
                )
                top_dirs = {str(e.get("path") or "") for e in (shallow.get("tree") or []) if isinstance(e, dict) and e.get("type") == "tree"}
                if "geo" in top_dirs and "asn" in top_dirs:
                    effective_subpath = "geo"
            except Exception:
                pass

        tree_ref = f"{branch}:{effective_subpath}" if effective_subpath else branch
        tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{urllib.parse.quote(tree_ref, safe='/:')}?recursive=1"
        data = _github_api_get_json(tree_url, mirror_prefix=mirror_prefix, timeout=25)
        tree = data.get("tree") if isinstance(data, dict) else []
        if not isinstance(tree, list):
            raise RuntimeError("Unexpected GitHub Git Tree API response.")

        skip_names = {"package.json", "package-lock.json", "tsconfig.json", "composer.json", "manifest.json"}
        items = []
        for entry in tree:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            epath = str(entry.get("path") or "")
            if not epath or epath.startswith(".") or "/." in epath:
                continue
            rpath = f"{effective_subpath}/{epath}" if effective_subpath else epath
            low = rpath.lower()
            if not low.endswith((".srs", ".json")):
                continue
            if os.path.basename(low) in skip_names:
                continue
            fmt = "binary" if low.endswith(".srs") else "source"
            items.append({
                "tag": _derive_ruleset_tag(rpath),
                "path": rpath,
                "format": fmt,
                "size": int(entry.get("size") or 0),
                "raw_url": f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{rpath}",
            })
        # Prefer .srs binary over .json source, then alphabetical by tag
        items.sort(key=lambda x: (0 if x["format"] == "binary" else 1, x["tag"].lower(), x["path"].lower()))
        with gw_telemetry._TRAFFIC_LOCK:
            if len(_RULESET_REPO_CACHE) >= 16:
                oldest = min(_RULESET_REPO_CACHE.items(), key=lambda kv: kv[1]["ts"])[0]
                _RULESET_REPO_CACHE.pop(oldest, None)
            _RULESET_REPO_CACHE[cache_key] = {"ts": now, "branch": branch, "items": items}

    # Apply optional mirror prefix dynamically at response time so cached index stays mirror-agnostic
    out_items = []
    for it in items:
        rec = dict(it)
        rec["url"] = gw_common._apply_mirror_prefix(it["raw_url"], mirror_prefix) if mirror_prefix else it["raw_url"]
        out_items.append(rec)

    return {
        "ok": True,
        "owner": owner,
        "repo": repo,
        "branch": branch,
        "subpath": subpath,
        "count": len(out_items),
        "items": out_items,
    }
