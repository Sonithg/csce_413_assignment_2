#!/usr/bin/env python3
"""
Port Scanner - Starter Template for Students
Assignment 2: Network Security

This scanner supports port ranges, CIDR targets, multithreading,
basic banner grabbing, and simple service identification.
"""

import socket
import sys
import argparse
import time
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed


def _parse_ports(s):
    # Converts a port string like "22,80,1000-2000" into a clean list of ports.
    ports = []
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start, end = int(a), int(b)
            if start > end:
                start, end = end, start
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))

    seen = set()
    out = []
    for p in ports:
        if 1 <= p <= 65535 and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _expand_targets(s):
    # Supports scanning single IPs, hostnames, comma-separated targets, or CIDR ranges.
    targets = []
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            for ip in net.hosts():
                targets.append(str(ip))
        else:
            targets.append(part)
    return targets


def _grab_banner(sock, host, port):
    # Tries to read a service banner, then sends a basic HTTP HEAD request for web ports.
    sock.settimeout(0.5)
    try:
        data = sock.recv(1024)
        if data:
            return data.decode(errors="replace").strip()
    except Exception:
        pass

    if port in (80, 443, 5000, 5001, 8080, 8888):
        try:
            req = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
            sock.sendall(req)
            data = sock.recv(1024)
            if data:
                return data.decode(errors="replace").strip()
        except Exception:
            pass

    return ""


def _guess_service(port, banner):
    # Uses the port number and banner text to make a simple service guess.
    b = (banner or "").lower()
    if "ssh" in b or port in (22, 2222):
        return "ssh"
    if "redis" in b or port == 6379:
        return "redis"
    if "mysql" in b or port == 3306:
        return "mysql"
    if "http" in b or port in (80, 443, 5000, 5001, 8080, 8888):
        return "http"
    return "unknown"


def scan_port(target, port, timeout=1.0):
    """
    Scan a single port on the target host.

    Returns True if the TCP connection succeeds, otherwise False.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        rc = s.connect_ex((target, port))
        s.close()
        return rc == 0
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def _scan_port_details(target, port, timeout=1.0):
    # Scans one port and returns timing, state, guessed service, and banner information.
    start = time.perf_counter()
    try:
        ip = socket.gethostbyname(target)
        with socket.create_connection((ip, port), timeout=timeout) as s:
            ms = (time.perf_counter() - start) * 1000
            banner = _grab_banner(s, target, port)
            return {
                "port": port,
                "state": "open",
                "ms": ms,
                "service": _guess_service(port, banner),
                "banner": banner,
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        ms = (time.perf_counter() - start) * 1000
        return {
            "port": port,
            "state": "closed",
            "ms": ms,
            "service": "unknown",
            "banner": "",
        }


def scan_range(target, start_port, end_port):
    """
    Scan a range of ports on the target host using the basic single-threaded scanner.
    """
    open_ports = []

    print(f"[*] Scanning {target} from port {start_port} to {end_port}")
    print(f"[*] This may take a while...")

    for port in range(start_port, end_port + 1):
        if scan_port(target, port):
            open_ports.append(port)

    return open_ports


def _scan_range_threaded(target, ports, threads, timeout):
    # Uses a thread pool to scan many ports concurrently.
    results = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(_scan_port_details, target, p, timeout) for p in ports]
        for f in as_completed(futs):
            r = f.result()
            if r["state"] == "open":
                results.append(r)

    results.sort(key=lambda x: x["port"])
    return results


def main():
    """Parse command-line arguments and run the scanner."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--ports", default="1-1024")
    parser.add_argument("--threads", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=0.3)
    parser.add_argument("--open-only", action="store_true")
    args = parser.parse_args()

    targets = _expand_targets(args.target)
    ports = _parse_ports(args.ports)

    # Scan each target and print only discovered open ports.
    for t in targets:
        print(f"[*] Starting port scan on {t}")
        results = _scan_range_threaded(t, ports, args.threads, args.timeout)
        print(f"\n[+] Scan complete!")
        print(f"[+] Found {len(results)} open ports:")

        for r in results:
            if args.open_only and r["state"] != "open":
                continue

            banner = r["banner"]
            if banner and len(banner) > 90:
                banner = banner[:90] + "..."

            if banner:
                print(f"    Port {r['port']}: {r['state']} ({r['ms']:.2f}ms) [{r['service']}] {banner}")
            else:
                print(f"    Port {r['port']}: {r['state']} ({r['ms']:.2f}ms) [{r['service']}]")

    if len(sys.argv) < 2:
        print("Usage: python3 port_scanner_template.py <target>")
        print("Example: python3 port_scanner_template.py 172.20.0.10")
        sys.exit(1)


if __name__ == "__main__":
    main()