"""
Subscription node parsing: share-URI parsers (VLESS/VMess/Trojan/SS/AnyTLS/ShadowTLS/Naive/WireGuard/Hy2/TUIC), Clash YAML proxies and subscription fetching.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request

import sb_common


MAX_SUB_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap for subscription fetch

def _clean_tag(raw_tag: str, fallback: str) -> str:
    t = urllib.parse.unquote(str(raw_tag or "")).strip()
    t = re.sub(r"[\r\n\t]+", " ", t)
    return t[:64] if t else fallback

def _build_transport(net: str, params: dict):
    net = (net or "tcp").lower()
    if net == "ws":
        tr = {"type": "ws"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["headers"] = {"Host": params["host"]}
        return tr
    if net == "grpc":
        tr = {"type": "grpc"}
        sn = params.get("serviceName") or params.get("path") or ""
        if sn:
            tr["service_name"] = sn
        return tr
    if net in ("h2", "http"):
        tr = {"type": "http"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["host"] = [h.strip() for h in params["host"].split(",") if h.strip()]
        return tr
    if net == "httpupgrade":
        tr = {"type": "httpupgrade"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["host"] = params["host"]
        return tr
    return None

def _parse_mirage_uri(uri: str) -> dict:
    """Parse Mirage-rs URI: mirage://<url-encoded-pwd>@<host>:<port>?sni=<sni>#<optional-tag>"""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid mirage:// URI (expected mirage://password@host:port?sni=...)")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    sni = qs.get("sni") or qs.get("camouflage_host") or "www.apple.com"
    tag = _clean_tag(u.fragment, f"mirage-{u.hostname}:{u.port}")
    out = {
        "type": "mirage",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": urllib.parse.unquote(u.username),
        "camouflage_host": sni,
        "pool_size": 50,
    }
    if qs.get("pfs") in ("1", "true"):
        out["pfs"] = True
    return out

def _apply_uri_tls(tls: dict, qs: dict) -> dict:
    """Populate SNI, insecure, ALPN, uTLS fingerprint, and Reality (pbk/sid) from URI query params (case-insensitive)."""
    qsl = {str(k).lower(): str(v) for k, v in (qs or {}).items()}
    sni = qsl.get("sni") or qsl.get("servername") or qsl.get("peer") or qsl.get("host") or ""
    if sni:
        tls["server_name"] = sni
    if any(qsl.get(k, "").lower() in ("1", "true", "yes") for k in ("insecure", "allowinsecure", "allow_insecure", "skip-cert-verify")):
        tls["insecure"] = True
    alpn = qsl.get("alpn") or ""
    if alpn:
        alpn_list = [a.strip() for a in alpn.split(",") if a.strip()]
        if alpn_list:
            tls["alpn"] = alpn_list
    fp = qsl.get("fp") or qsl.get("fingerprint") or qsl.get("client-fingerprint") or qsl.get("client_fingerprint") or ""
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    sec = (qsl.get("security") or "").lower()
    pbk = qsl.get("pbk") or qsl.get("publickey") or qsl.get("public_key") or qsl.get("public-key") or ""
    sid = qsl.get("sid") or qsl.get("shortid") or qsl.get("short_id") or qsl.get("short-id") or ""
    if sec == "reality" or pbk:
        r_obj = {"enabled": True}
        if pbk:
            r_obj["public_key"] = pbk
        if sid:
            r_obj["short_id"] = sid
        tls["reality"] = r_obj
        if "utls" not in tls:
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls

def _parse_vless_uri(uri: str) -> dict:
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid vless URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    qsl = {k.lower(): v for k, v in qs.items()}
    tag = _clean_tag(u.fragment, f"vless-{u.hostname}:{u.port}")
    out = {
        "type": "vless",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "uuid": urllib.parse.unquote(u.username),
    }
    if qs.get("flow"):
        out["flow"] = qs["flow"]
    if qs.get("packetEncoding"):
        out["packet_encoding"] = qs["packetEncoding"]

    sec = (qsl.get("security") or "").lower()
    has_pbk = bool(qsl.get("pbk") or qsl.get("publickey") or qsl.get("public_key") or qsl.get("public-key"))
    if sec in ("tls", "reality") or has_pbk:
        out["tls"] = _apply_uri_tls({"enabled": True}, qs)

    tr = _build_transport(qs.get("type") or "tcp", qs)
    if tr:
        out["transport"] = tr
    return out

def _parse_vmess_uri(uri: str) -> dict:
    body = uri[len("vmess://"):].strip()
    data = json.loads(sb_common._b64_decode_text(body))
    host = str(data.get("add") or "").strip()
    port = int(data.get("port") or 0)
    uid = str(data.get("id") or "").strip()
    if not host or not port or not uid:
        raise ValueError("Invalid vmess JSON payload")
    tag = _clean_tag(data.get("ps"), f"vmess-{host}:{port}")
    out = {
        "type": "vmess",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uid,
        "security": str(data.get("scy") or "auto"),
        "alter_id": int(data.get("aid") or 0),
    }
    if str(data.get("tls") or "").lower() in ("tls", "1", "true"):
        tls = {"enabled": True}
        sni = str(data.get("sni") or data.get("host") or "").strip()
        if sni:
            tls["server_name"] = sni
        if str(data.get("skip-cert-verify") or "").lower() in ("1", "true"):
            tls["insecure"] = True
        if data.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": str(data["fp"])}
        out["tls"] = tls
    tr = _build_transport(str(data.get("net") or "tcp"), {"path": str(data.get("path") or ""), "host": str(data.get("host") or "")})
    if tr:
        out["transport"] = tr
    return out

def _parse_trojan_uri(uri: str) -> dict:
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid trojan URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"trojan-{u.hostname}:{u.port}")
    tls = _apply_uri_tls({"enabled": True}, qs)
    out = {
        "type": "trojan",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": urllib.parse.unquote(u.username),
        "tls": tls,
    }
    tr = _build_transport(qs.get("type") or "tcp", qs)
    if tr:
        out["transport"] = tr
    return out

def _parse_ss_uri(uri: str):
    raw = uri[len("ss://"):].strip()
    frag = ""
    if "#" in raw:
        raw, frag = raw.split("#", 1)
    query_str = ""
    if "?" in raw:
        raw, query_str = raw.split("?", 1)
    if "@" in raw:
        userinfo, hostport = raw.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = sb_common._b64_decode_text(userinfo)
        else:
            userinfo = urllib.parse.unquote(userinfo)
        method, password = userinfo.split(":", 1)
    else:
        decoded = sb_common._b64_decode_text(raw)
        userinfo, hostport = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)
    u = urllib.parse.urlsplit(f"ss://{hostport}")
    if not u.hostname or not u.port:
        raise ValueError("Invalid ss host:port")
    tag = _clean_tag(frag, f"ss-{u.hostname}:{u.port}")
    ss_out = {
        "type": "shadowsocks",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "method": method.strip(),
        "password": password,
    }
    if query_str:
        qs = {k: v[-1] for k, v in urllib.parse.parse_qs(query_str, keep_blank_values=True).items()}
        plugin_raw = urllib.parse.unquote(qs.get("plugin") or "")
        if plugin_raw.startswith("shadow-tls"):
            parts = plugin_raw.split(";")
            popts = {}
            for p in parts[1:]:
                if "=" in p:
                    pk, pv = p.split("=", 1)
                    popts[pk.strip()] = pv.strip()
            stls_tag = f"{tag}-stls"
            stls_ver = int(popts.get("version") or 3)
            stls_tls = {
                "enabled": True,
                "server_name": popts.get("host") or popts.get("sni") or u.hostname,
            }
            if popts.get("insecure", "").lower() in ("1", "true", "yes") or popts.get("skip-cert-verify", "").lower() in ("1", "true", "yes"):
                stls_tls["insecure"] = True
            stls_fp = popts.get("fp") or popts.get("fingerprint") or ("chrome" if stls_ver >= 3 else "")
            if stls_fp:
                stls_tls["utls"] = {"enabled": True, "fingerprint": stls_fp}
            stls_out = {
                "type": "shadowtls",
                "tag": stls_tag,
                "server": u.hostname,
                "server_port": int(u.port),
                "version": stls_ver,
                "tls": stls_tls,
                "in_selector": False,
                "in_urltest": False,
            }
            if stls_ver >= 2 and popts.get("password"):
                stls_out["password"] = popts["password"]
            ss_out["detour"] = stls_tag
            return [ss_out, stls_out]
    return ss_out

def _parse_anytls_uri(uri: str) -> dict:
    """Parse anytls://password@host:port?sni=...&security=reality&pbk=...&sid=...&fp=chrome&insecure=1&alpn=...#tag"""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid anytls URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"anytls-{u.hostname}:{u.port}")
    pw = urllib.parse.unquote(u.username)
    if u.password:
        pw = f"{pw}:{urllib.parse.unquote(u.password)}"
    tls = _apply_uri_tls({"enabled": True}, qs)
    out = {
        "type": "anytls",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": pw,
        "tls": tls,
    }
    if qs.get("idle_session_check_interval"):
        out["idle_session_check_interval"] = qs["idle_session_check_interval"]
    if qs.get("idle_session_timeout"):
        out["idle_session_timeout"] = qs["idle_session_timeout"]
    if qs.get("min_idle_session") and qs["min_idle_session"].isdigit():
        out["min_idle_session"] = int(qs["min_idle_session"])
    return out

def _parse_shadowtls_uri(uri: str) -> dict:
    """Parse shadowtls://password@host:port?version=3&sni=...#tag or base64-json userinfo variant."""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port:
        raise ValueError("Invalid shadowtls URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"shadowtls-{u.hostname}:{u.port}")
    pw = urllib.parse.unquote(u.username or "")
    version = int(qs.get("version") or 3)
    sni = qs.get("sni") or qs.get("host") or ""
    if pw and not qs.get("version"):
        try:
            b64_obj = json.loads(sb_common._b64_decode_text(pw))
            if isinstance(b64_obj, dict):
                version = int(b64_obj.get("version") or version)
                pw = str(b64_obj.get("password") or "")
                sni = str(b64_obj.get("host") or b64_obj.get("sni") or sni)
        except Exception:
            pass
    tls = {"enabled": True}
    if sni:
        tls["server_name"] = sni
    stls_fp = qs.get("fp") or qs.get("fingerprint") or ("chrome" if version >= 3 else "")
    if stls_fp:
        tls["utls"] = {"enabled": True, "fingerprint": stls_fp}
    if qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    out = {
        "type": "shadowtls",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "version": version,
        "tls": tls,
        "in_selector": False,
        "in_urltest": False,
    }
    if version >= 2 and pw:
        out["password"] = pw
    return out

def _parse_naive_uri(uri: str) -> dict:
    """Parse naive+https://user:pass@host:port?sni=...#tag or naive://..."""
    scheme = uri.split("://", 1)[0].lower()
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port:
        raise ValueError("Invalid naive URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"naive-{u.hostname}:{u.port}")
    tls = {"enabled": True}
    if qs.get("sni"):
        tls["server_name"] = qs["sni"]
    if qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    if qs.get("certificate_path"):
        tls["certificate_path"] = qs["certificate_path"]
    out = {
        "type": "naive",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "username": urllib.parse.unquote(u.username or ""),
        "password": urllib.parse.unquote(u.password or ""),
        "tls": tls,
    }
    if "quic" in scheme:
        out["quic"] = True
    return out

def _parse_wireguard_uri(uri: str) -> dict:
    """Parse wireguard://private_key@host:port?publickey=...&address=10.0.0.2/32&mtu=1280#tag"""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid wireguard URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"wg-{u.hostname}:{u.port}")
    addrs = [a.strip() for a in (qs.get("address") or "10.0.0.2/32").split(",") if a.strip()]
    out = {
        "type": "wireguard",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "local_address": addrs,
        "private_key": urllib.parse.unquote(u.username),
        "peer_public_key": qs.get("publickey") or qs.get("public_key") or "",
    }
    if qs.get("mtu") and qs["mtu"].isdigit():
        out["mtu"] = int(qs["mtu"])
    if qs.get("reserved"):
        res = [int(x) for x in qs["reserved"].split(",") if x.strip().isdigit()]
        if res:
            out["reserved"] = res
    return out

def _parse_hy2_uri(uri: str) -> dict:
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port:
        raise ValueError("Invalid hysteria2 URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    pw = urllib.parse.unquote(u.username or "")
    if u.password:
        pw = f"{pw}:{urllib.parse.unquote(u.password)}"
    tag = _clean_tag(u.fragment, f"hy2-{u.hostname}:{u.port}")
    tls = {"enabled": True}
    if qs.get("sni"):
        tls["server_name"] = qs["sni"]
    if qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    out = {
        "type": "hysteria2",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": pw,
        "tls": tls,
    }
    if qs.get("obfs"):
        ob = {"type": qs["obfs"]}
        if qs.get("obfs-password"):
            ob["password"] = qs["obfs-password"]
        out["obfs"] = ob
    return out

def _parse_tuic_uri(uri: str) -> dict:
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid tuic URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"tuic-{u.hostname}:{u.port}")
    tls = {"enabled": True}
    if qs.get("sni"):
        tls["server_name"] = qs["sni"]
    if qs.get("alpn"):
        tls["alpn"] = [a.strip() for a in qs["alpn"].split(",") if a.strip()]
    if qs.get("allow_insecure") in ("1", "true") or qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    return {
        "type": "tuic",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "uuid": urllib.parse.unquote(u.username),
        "password": urllib.parse.unquote(u.password or ""),
        "congestion_control": qs.get("congestion_control") or "bbr",
        "tls": tls,
    }

def _dedup_tags(outbounds: list) -> list:
    seen = {}
    rename_map = {}
    for idx, ob in enumerate(outbounds):
        base = str(ob.get("tag") or ob.get("type") or "node").strip()
        if base not in seen:
            seen[base] = 1
            ob["tag"] = base
        else:
            seen[base] += 1
            new_tag = f"{base}-{seen[base]}"
            ob["tag"] = new_tag
            rename_map[base] = new_tag
            # Update adjacent preceding outbound if it points its detour to this underlay (e.g. ss + shadow-tls pair)
            if idx > 0 and outbounds[idx - 1].get("detour") == base:
                outbounds[idx - 1]["detour"] = new_tag
    if rename_map:
        for idx, ob in enumerate(outbounds):
            det = ob.get("detour")
            if det and det in rename_map:
                # Preserve exact adjacent pair already updated above
                if idx + 1 < len(outbounds) and outbounds[idx + 1].get("tag") == det:
                    continue
                ob["detour"] = rename_map[det]
    return outbounds

def _apply_clash_tls(tls: dict, d: dict) -> dict:
    """Populate SNI, insecure, ALPN, uTLS fingerprint, and Reality (reality-opts / flat keys) from Clash proxy dict."""
    sni = d.get("servername") or d.get("sni")
    if sni:
        tls["server_name"] = str(sni)
    if d.get("skip-cert-verify"):
        tls["insecure"] = True
    alpn = d.get("alpn")
    if isinstance(alpn, list):
        al = [str(a).strip() for a in alpn if str(a).strip()]
        if al:
            tls["alpn"] = al
    elif isinstance(alpn, str) and alpn.strip():
        al = [a.strip() for a in alpn.split(",") if a.strip()]
        if al:
            tls["alpn"] = al
    fp = d.get("client-fingerprint") or d.get("fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": str(fp)}
    ro = d.get("reality-opts") if isinstance(d.get("reality-opts"), dict) else {}
    pbk = ro.get("public-key") or ro.get("public_key") or ro.get("pbk") or d.get("public-key") or d.get("pbk") or ""
    sid = ro.get("short-id") if ro.get("short-id") is not None else (
        ro.get("short_id") if ro.get("short_id") is not None else (
            ro.get("sid") if ro.get("sid") is not None else (d.get("short-id") or d.get("sid") or "")
        )
    )
    if pbk:
        tls["reality"] = {
            "enabled": True,
            "public_key": str(pbk),
            "short_id": str(sid),
        }
        if "utls" not in tls:
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls

def _parse_clash_proxy_dict(d: dict):
    ptype = str(d.get("type") or "").strip().lower()
    name = _clean_tag(d.get("name"), f"{ptype}-{d.get('server')}:{d.get('port')}")
    server = str(d.get("server") or "").strip()
    port = int(d.get("port") or 0)
    if not server or not port:
        return None
    if ptype == "ss":
        ss_out = {
            "type": "shadowsocks",
            "tag": name,
            "server": server,
            "server_port": port,
            "method": str(d.get("cipher") or "aes-128-gcm"),
            "password": str(d.get("password") or ""),
        }
        if str(d.get("plugin") or "").lower() == "shadow-tls":
            popts = d.get("plugin-opts") if isinstance(d.get("plugin-opts"), dict) else {}
            stls_tag = f"{name}-stls"
            stls_ver = int(popts.get("version") or 3)
            stls_tls = {"enabled": True, "server_name": str(popts.get("host") or server)}
            if popts.get("skip-cert-verify") or d.get("skip-cert-verify"):
                stls_tls["insecure"] = True
            stls_fp = popts.get("client-fingerprint") or d.get("client-fingerprint") or ("chrome" if stls_ver >= 3 else "")
            if stls_fp:
                stls_tls["utls"] = {"enabled": True, "fingerprint": str(stls_fp)}
            stls_out = {
                "type": "shadowtls",
                "tag": stls_tag,
                "server": server,
                "server_port": port,
                "version": stls_ver,
                "tls": stls_tls,
                "in_selector": False,
                "in_urltest": False,
            }
            if stls_ver >= 2 and popts.get("password"):
                stls_out["password"] = str(popts["password"])
            ss_out["detour"] = stls_tag
            return [ss_out, stls_out]
        return ss_out
    if ptype == "anytls":
        tls = _apply_clash_tls({"enabled": True}, d)
        out = {
            "type": "anytls",
            "tag": name,
            "server": server,
            "server_port": port,
            "password": str(d.get("password") or ""),
            "tls": tls,
        }
        if d.get("idle-session-check-interval"):
            v = d["idle-session-check-interval"]
            out["idle_session_check_interval"] = f"{v}s" if isinstance(v, int) else str(v)
        if d.get("idle-session-timeout"):
            v = d["idle-session-timeout"]
            out["idle_session_timeout"] = f"{v}s" if isinstance(v, int) else str(v)
        if d.get("min-idle-session") is not None:
            out["min_idle_session"] = int(d["min-idle-session"])
        return out
    if ptype == "shadowtls":
        stls_ver = int(d.get("version") or 3)
        tls = {"enabled": True}
        if d.get("sni") or d.get("host"):
            tls["server_name"] = str(d.get("sni") or d.get("host"))
        if d.get("client-fingerprint"):
            tls["utls"] = {"enabled": True, "fingerprint": str(d["client-fingerprint"])}
        out = {
            "type": "shadowtls",
            "tag": name,
            "server": server,
            "server_port": port,
            "version": stls_ver,
            "tls": tls,
            "in_selector": False,
            "in_urltest": False,
        }
        if stls_ver >= 2 and d.get("password"):
            out["password"] = str(d["password"])
        return out
    if ptype in ("vmess", "vless"):
        out = {
            "type": ptype,
            "tag": name,
            "server": server,
            "server_port": port,
            "uuid": str(d.get("uuid") or ""),
        }
        if ptype == "vmess":
            out["security"] = str(d.get("cipher") or "auto")
            out["alter_id"] = int(d.get("alterId") or 0)
        elif d.get("flow"):
            out["flow"] = str(d["flow"])
        has_reality = isinstance(d.get("reality-opts"), dict) and bool(d["reality-opts"].get("public-key") or d["reality-opts"].get("pbk"))
        if d.get("tls") or has_reality:
            out["tls"] = _apply_clash_tls({"enabled": True}, d)
        net = str(d.get("network") or "tcp").lower()
        ws = d.get("ws-opts") if isinstance(d.get("ws-opts"), dict) else {}
        grpc = d.get("grpc-opts") if isinstance(d.get("grpc-opts"), dict) else {}
        tr = _build_transport(
            net,
            {
                "path": str(ws.get("path") or ""),
                "host": str((ws.get("headers") or {}).get("Host", "")) if isinstance(ws.get("headers"), dict) else "",
                "serviceName": str(grpc.get("grpc-service-name") or ""),
            },
        )
        if tr:
            out["transport"] = tr
        return out
    if ptype == "trojan":
        tls = _apply_clash_tls({"enabled": True}, d)
        return {
            "type": "trojan",
            "tag": name,
            "server": server,
            "server_port": port,
            "password": str(d.get("password") or ""),
            "tls": tls,
        }
    if ptype == "hysteria2":
        tls = {"enabled": True}
        if d.get("sni"):
            tls["server_name"] = str(d["sni"])
        if d.get("skip-cert-verify"):
            tls["insecure"] = True
        out = {
            "type": "hysteria2",
            "tag": name,
            "server": server,
            "server_port": port,
            "password": str(d.get("password") or ""),
            "tls": tls,
        }
        if d.get("obfs"):
            out["obfs"] = {"type": str(d["obfs"]), "password": str(d.get("obfs-password") or "")}
        return out
    if ptype == "tuic":
        tls = {"enabled": True}
        if d.get("sni"):
            tls["server_name"] = str(d["sni"])
        if d.get("skip-cert-verify"):
            tls["insecure"] = True
        return {
            "type": "tuic",
            "tag": name,
            "server": server,
            "server_port": port,
            "uuid": str(d.get("uuid") or ""),
            "password": str(d.get("password") or ""),
            "congestion_control": str(d.get("congestion-controller") or "bbr"),
            "tls": tls,
        }
    return None

def _parse_yaml_scalar(val: str, key: str = ""):
    s = val.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    # Preserve hex/ID strings (e.g. short-id: 01234567, password: 123456) as strings
    str_keys = {"short-id", "short_id", "sid", "public-key", "public_key", "pbk", "password", "uuid", "name", "server", "sni", "servername"}
    if key.lower() not in str_keys and s.isdigit() and (s == "0" or not s.startswith("0")):
        return int(s)
    return s

def _parse_yaml_flow_map(text: str) -> dict:
    """Parse a YAML flow mapping like {name: a, reality-opts: {public-key: x, short-id: 01ab}} without PyYAML."""
    s = text.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1]
    res = {}
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i] in " ,\t":
            i += 1
        if i >= n:
            break
        # Read key up to ':'
        k_start = i
        while i < n and s[i] != ":":
            i += 1
        if i >= n:
            break
        key = s[k_start:i].strip().strip('"').strip("'")
        i += 1
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            break
        if s[i] == "{":
            depth = 0
            v_start = i
            while i < n:
                if s[i] == "{":
                    depth += 1
                elif s[i] == "}":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            res[key] = _parse_yaml_flow_map(s[v_start:i])
        elif s[i] == "[":
            depth = 0
            v_start = i
            while i < n:
                if s[i] == "[":
                    depth += 1
                elif s[i] == "]":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            inner_arr = s[v_start + 1:i - 1]
            res[key] = [_parse_yaml_scalar(x) for x in inner_arr.split(",") if x.strip()]
        elif s[i] in ('"', "'"):
            q = s[i]
            i += 1
            v_start = i
            while i < n and s[i] != q:
                if s[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            res[key] = s[v_start:i]
            if i < n:
                i += 1
        else:
            v_start = i
            while i < n and s[i] != ",":
                i += 1
            res[key] = _parse_yaml_scalar(s[v_start:i], key)
    return res

def _parse_clash_yaml_proxies(text: str) -> list:
    out = []
    in_proxies = False
    cur = None
    stack = []  # [(indent_level, target_dict)]

    def _append_ob(ob):
        if isinstance(ob, list):
            out.extend(ob)
        elif ob:
            out.append(ob)

    for raw in text.splitlines():
        if re.match(r"^proxies\s*:", raw):
            in_proxies = True
            continue
        if in_proxies and raw and not raw[0].isspace() and not raw.startswith("-"):
            break
        if not in_proxies:
            continue
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))

        if s.startswith("- {") and s.endswith("}"):
            if cur:
                _append_ob(_parse_clash_proxy_dict(cur))
                cur = None
                stack = []
            inner = s[2:].strip()
            try:
                d = json.loads(inner)
                _append_ob(_parse_clash_proxy_dict(d))
                continue
            except Exception:
                pass
            _append_ob(_parse_clash_proxy_dict(_parse_yaml_flow_map(inner)))
            continue

        if s.startswith("- ") and (cur is None or indent <= stack[0][0]):
            if cur:
                _append_ob(_parse_clash_proxy_dict(cur))
            cur = {}
            stack = [(indent, cur)]
            rest = s[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                k = k.strip()
                v_str = v.strip()
                if v_str.startswith("{") and v_str.endswith("}"):
                    cur[k] = _parse_yaml_flow_map(v_str)
                elif v_str == "":
                    sub = {}
                    cur[k] = sub
                    stack.append((indent + 2, sub))
                else:
                    cur[k] = _parse_yaml_scalar(v_str, k)
            continue

        if cur is not None and s.startswith("- "):
            # YAML list item under a key (e.g. alpn:\n  - h2)
            while len(stack) > 1 and indent < stack[-1][0]:
                stack.pop()
            parent = stack[-1][1]
            if isinstance(parent, list):
                parent.append(_parse_yaml_scalar(s[2:].strip()))
            continue

        if cur is not None and ":" in s:
            while len(stack) > 1 and indent <= stack[-1][0]:
                stack.pop()
            target = stack[-1][1]
            if not isinstance(target, dict):
                if len(stack) > 1:
                    stack.pop()
                    target = stack[-1][1]
                else:
                    continue
            k, v = s.split(":", 1)
            k = k.strip()
            v_str = v.strip()
            if v_str == "":
                # Could be a nested dict (reality-opts:, ws-opts:, headers:) or list (alpn:)
                sub = [] if k.lower() == "alpn" else {}
                target[k] = sub
                stack.append((indent, sub))
            elif v_str.startswith("{") and v_str.endswith("}"):
                target[k] = _parse_yaml_flow_map(v_str)
            elif v_str.startswith("[") and v_str.endswith("]"):
                target[k] = [_parse_yaml_scalar(x) for x in v_str[1:-1].split(",") if x.strip()]
            else:
                target[k] = _parse_yaml_scalar(v_str, k)
    if cur:
        _append_ob(_parse_clash_proxy_dict(cur))
    return out

def parse_nodes_payload(text: str) -> dict:
    """
    Auto-detect and parse:
      1. sing-box / Mirage-rs JSON (config or outbounds array)
      2. Plain or Base64-encoded share-link URIs (mirage/vless/vmess/trojan/ss/hy2/tuic)
      3. Clash / Mihomo YAML `proxies:` section
    """
    raw = str(text or "").strip()
    if not raw:
        raise ValueError("Empty node/subscription input.")

    warnings = []
    if raw.startswith("{") or raw.startswith("["):
        try:
            obj = json.loads(raw)
            cand = obj.get("outbounds", []) if isinstance(obj, dict) else obj
            if isinstance(cand, list):
                skip_types = {"direct", "block", "dns", "selector", "urltest", "fallback", "load_balance"}
                nodes = [x for x in cand if isinstance(x, dict) and str(x.get("type", "")).lower() not in skip_types and (x.get("server") or x.get("endpoint"))]
                if nodes:
                    return {"ok": True, "format": "json", "count": len(nodes), "outbounds": _dedup_tags(nodes), "warnings": warnings}
        except json.JSONDecodeError:
            pass

    if re.search(r"^proxies\s*:", raw, re.M):
        nodes = _parse_clash_yaml_proxies(raw)
        if nodes:
            return {"ok": True, "format": "clash-yaml", "count": len(nodes), "outbounds": _dedup_tags(nodes), "warnings": warnings}

    uri_re = re.compile(r"^(mirage|vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|shadowtls|naive(?:\+https|\+quic)?|wireguard|wg)://", re.I)
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if not any(uri_re.match(ln) for ln in lines):
        try:
            decoded = sb_common._b64_decode_text("".join(lines))
            d_lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
            if any(uri_re.match(ln) for ln in d_lines):
                lines = d_lines
        except Exception:
            pass

    outbounds = []
    for ln in lines:
        low = ln.lower()
        try:
            parsed_item = None
            if low.startswith("mirage://"):
                parsed_item = _parse_mirage_uri(ln)
            elif low.startswith("vless://"):
                parsed_item = _parse_vless_uri(ln)
            elif low.startswith("vmess://"):
                parsed_item = _parse_vmess_uri(ln)
            elif low.startswith("trojan://"):
                parsed_item = _parse_trojan_uri(ln)
            elif low.startswith("ss://"):
                parsed_item = _parse_ss_uri(ln)
            elif low.startswith("hysteria2://") or low.startswith("hy2://"):
                parsed_item = _parse_hy2_uri(ln)
            elif low.startswith("tuic://"):
                parsed_item = _parse_tuic_uri(ln)
            elif low.startswith("anytls://"):
                parsed_item = _parse_anytls_uri(ln)
            elif low.startswith("shadowtls://"):
                parsed_item = _parse_shadowtls_uri(ln)
            elif low.startswith(("naive://", "naive+https://", "naive+quic://")):
                parsed_item = _parse_naive_uri(ln)
            elif low.startswith(("wireguard://", "wg://")):
                parsed_item = _parse_wireguard_uri(ln)
            if isinstance(parsed_item, list):
                outbounds.extend(parsed_item)
            elif parsed_item:
                outbounds.append(parsed_item)
        except Exception as exc:
            warnings.append(f"Skipped line ({ln[:36]}...): {exc}")

    if not outbounds:
        raise ValueError("No supported nodes found (supports mirage/vless/vmess/trojan/ss/hy2/tuic/anytls/shadowtls/naive/wireguard URIs, Base64, Clash YAML, or JSON).")

    return {
        "ok": True,
        "format": "share-uri",
        "count": len(outbounds),
        "outbounds": _dedup_tags(outbounds),
        "warnings": warnings[:10],
    }

def fetch_and_parse_subscription(url: str, timeout: int = 20) -> dict:
    target = str(url or "").strip()
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Subscription URL must start with http:// or https://")
    req = urllib.request.Request(
        target,
        headers={"User-Agent": "sing-box/1.12.0 (Debian-KVM-Appliance)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(MAX_SUB_BYTES + 1)
            if len(data) > MAX_SUB_BYTES:
                raise ValueError("Subscription response exceeds 4 MiB limit.")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to fetch subscription: {exc}") from exc

    res = parse_nodes_payload(data.decode("utf-8", errors="replace"))
    res["source_url"] = target
    return res
