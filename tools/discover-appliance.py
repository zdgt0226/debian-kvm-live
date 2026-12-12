#!/usr/bin/env python3
"""
Cross-platform LAN Discovery Tool for Debian KVM Live Appliance.
Zero external dependencies (Python 3 stdlib only, works on Windows / macOS / Linux).

Usage:
  python3 tools/discover-appliance.py
  python3 tools/discover-appliance.py --subnet 192.168.88.0/24 --open
  python3 tools/discover-appliance.py --bind 192.168.1.100
"""

import argparse
import ipaddress
import json
import socket
import sys
import time
import webbrowser

DISCOVER_MAGIC = b"DEBIAN-KVM-DISCOVER-V1"
DEFAULT_UDP_PORT = 18899


def collect_broadcast_targets(subnet_arg=None):
    targets = ["255.255.255.255"]
    if subnet_arg:
        net = ipaddress.IPv4Network(subnet_arg, strict=False)
        bcast = str(net.broadcast_address)
        if bcast not in targets:
            targets.append(bcast)
        return targets

    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("192.0.2.1", 80))
        local_ip = probe.getsockname()[0]
        probe.close()
        parts = local_ip.split(".")
        if len(parts) == 4:
            subnet_bcast = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
            if subnet_bcast not in targets:
                targets.append(subnet_bcast)
    except OSError:
        pass
    return targets


def discover(port=DEFAULT_UDP_PORT, timeout=3.0, retries=3, bind_ip="", subnet=None):
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, 0))
    sock.settimeout(0.3)

    targets = collect_broadcast_targets(subnet)
    deadline = time.monotonic() + timeout
    next_send = 0.0
    sent = 0
    interval = max(0.5, timeout / max(retries, 1))

    try:
        while time.monotonic() < deadline:
            now = time.monotonic()
            if sent < retries and now >= next_send:
                for dst in targets:
                    try:
                        sock.sendto(DISCOVER_MAGIC, (dst, port))
                    except OSError:
                        pass
                sent += 1
                next_send = now + interval

            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                info = json.loads(data.decode("utf-8"))
            except Exception:
                continue
            if info.get("magic") != "DEBIAN-KVM-APPLIANCE":
                continue

            sender_ip = addr[0]
            info["discovered_ip"] = sender_ip
            key = tuple(info.get("macs") or [sender_ip])
            found[key] = info
    finally:
        sock.close()

    return list(found.values())


def main():
    parser = argparse.ArgumentParser(description="Discover Debian KVM Live Appliances on the local LAN.")
    parser.add_argument("--port", type=int, default=DEFAULT_UDP_PORT, help="Discovery UDP port (default: 18899)")
    parser.add_argument("--timeout", type=float, default=3.0, help="Scan timeout in seconds (default: 3.0)")
    parser.add_argument("--bind", default="", help="Local IP to bind (useful on Windows with WSL2/VPN virtual NICs)")
    parser.add_argument("--subnet", default=None, help="Target subnet CIDR to broadcast, e.g. 192.168.88.0/24")
    parser.add_argument("--open", action="store_true", help="Automatically open first discovered device Web UI")
    parser.add_argument("--json", action="store_true", help="Print raw JSON output")
    args = parser.parse_args()

    print(f"Scanning LAN for Debian KVM Live Appliances (UDP/{args.port}, {args.timeout:.1f}s)...", file=sys.stderr)
    hosts = discover(port=args.port, timeout=args.timeout, bind_ip=args.bind, subnet=args.subnet)

    if args.json:
        print(json.dumps(hosts, ensure_ascii=False, indent=2))
        return

    if not hosts:
        print("未在局域网内发现 Debian KVM Live 宿主机。")
        print("排查建议：")
        print("  1. 若本机有 WSL2 / VMware / VPN 虚拟网卡，请尝试指定本机物理网卡 IP：")
        print("     python3 tools/discover-appliance.py --bind <本机局域网IP> --subnet <网段/24>")
        print("  2. 也可直接尝试访问 mDNS 地址：http://debian-kvm.local:8080")
        sys.exit(1)

    print(f"\n共发现 {len(hosts)} 台设备：\n")
    first_url = None
    for idx, h in enumerate(hosts, 1):
        ip = h.get("discovered_ip") or (h.get("ips") or ["-"])[0]
        hostname = h.get("hostname", "-")
        mdns = h.get("mdns_host", f"{hostname}.local")
        initialized = bool(h.get("initialized"))
        status_str = "已初始化" if initialized else "待首次初始化"
        web_port = h.get("web_port", 8080)
        web_url = f"http://{ip}:{web_port}"
        if not first_url:
            first_url = web_url
        # Audit E-07 (was P2-4/P3-5): print the HTTPS entry point when the
        # appliance advertises one (self-signed cert — expect a browser warning).
        tls_port = int(h.get("tls_port") or 0)
        https_url = h.get("https_url") or (f"https://{ip}:{tls_port}" if tls_port > 0 else "")

        nics_desc = ", ".join(
            f"{n.get('name')}({n.get('driver')}/{n.get('state')})"
            for n in h.get("nics", [])
        ) or "-"

        print(f"[{idx}] {hostname} ({mdns})")
        print(f"    状态   : {status_str}")
        print(f"    IP     : {ip}")
        print(f"    网卡   : {nics_desc}")
        print(f"    持久化 : {h.get('persistence_dev') or '未检测到 LABEL=persistence'}")
        print(f"    管理页 : {web_url}  (或 http://{mdns}:{web_port})")
        if https_url:
            print(f"    HTTPS  : {https_url}  (自签名证书)")
        print(f"    SSH    : ssh root@{ip}")
        print()

    if args.open and first_url:
        print(f"正在浏览器中打开管理面板: {first_url}")
        webbrowser.open(first_url)


if __name__ == "__main__":
    main()
