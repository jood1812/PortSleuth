#!/usr/bin/env python3
"""Simple TCP port and network scanner (standard library only).

Scan only systems you own or have written permission to test.

Examples:
  python3 port_scanner.py 127.0.0.1
  python3 port_scanner.py 192.168.1.10 -p 1-1024
  python3 port_scanner.py 192.168.1.0/24 -p 22,80,443
"""
import argparse
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = "21,22,23,25,53,80,110,139,143,443,445,993,995,3306,3389,5432,6379,8080,8443"
MAX_HOSTS = 1024


def parse_ports(text):
    ports = set()
    for part in text.split(","):
        start, _, end = part.strip().partition("-")
        first, last = int(start), int(end or start)
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"invalid port range: {part}")
        ports.update(range(first, last + 1))
    return sorted(ports)


def parse_targets(text):
    if "/" in text:
        network = ipaddress.ip_network(text, strict=False)
        if network.num_addresses > MAX_HOSTS:
            raise ValueError(f"network too large (max {MAX_HOSTS} addresses)")
        return [str(host) for host in network.hosts()]
    return [socket.gethostbyname(text)]


def check_port(host, port, timeout):
    """Return (port, banner) if the port is open, otherwise None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            try:
                # Services such as SSH, FTP and SMTP announce themselves first.
                banner = sock.recv(100).decode(errors="replace").strip()
            except OSError:
                banner = ""
            # Keep printable characters only, so a server cannot
            # inject terminal control codes into the output.
            return port, "".join(c for c in banner if c.isprintable())
    except OSError:
        return None


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def main():
    parser = argparse.ArgumentParser(description="TCP port/network scanner")
    parser.add_argument("target", help="IP, hostname or subnet (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default=COMMON_PORTS, help="e.g. 22,80 or 1-1024")
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="seconds per port")
    parser.add_argument("-w", "--workers", type=int, default=100, help="parallel threads")
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
        hosts = parse_targets(args.target)
    except (ValueError, OSError) as error:
        sys.exit(f"Error: {error}")

    print(f"Scanning {len(hosts)} host(s), {len(ports)} port(s) each...")
    found = 0
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for host in hosts:
            results = pool.map(lambda p: check_port(host, p, args.timeout), ports)
            open_ports = [r for r in results if r]
            if not open_ports:
                continue
            found += 1
            print(f"\n{host}")
            for port, banner in open_ports:
                print(f"  {port:>5}/tcp  open  {service_name(port):<12} {banner}")

    print(f"\nDone. {found} host(s) with open ports.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nStopped.")
