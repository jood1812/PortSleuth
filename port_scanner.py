#!/usr/bin/env python3
"""Simple TCP port and network scanner (standard library only).

Scan only systems you own or have written permission to test.

Examples:
  python3 port_scanner.py 127.0.0.1
  python3 port_scanner.py 192.168.1.10 -p 1-1024
  python3 port_scanner.py 192.168.1.0/24 -p 22,80,443
  python3 port_scanner.py 127.0.0.1 --cve
"""
import argparse
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = "21,22,23,25,53,80,110,139,143,443,445,993,995,3306,3389,5432,6379,8080,8443"
MAX_HOSTS = 1024

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DELAY_SECONDS = 6  # public NVD API allows ~5 requests per 30 seconds
NVD_TIMEOUT = 10
MAX_CVES_SHOWN = 3

# Maps a recognizable chunk of a banner to a clean (product, version) pair.
# Add more patterns here as you run into other banner formats.
BANNER_PATTERNS = [
    # ".*?" skips over extra words like "_for_Windows_" before the version.
    (r"OpenSSH.*?(\d+\.\d+)", "openssh"),
    (r"Apache.*?(\d+\.\d+)", "apache http server"),
    (r"nginx.*?(\d+\.\d+)", "nginx"),
    (r"vsftpd.*?(\d+\.\d+)", "vsftpd"),
    (r"ProFTPD.*?(\d+\.\d+)", "proftpd"),
    (r"Microsoft-IIS.*?(\d+\.\d+)", "iis"),
    (r"MySQL.*?(\d+\.\d+)", "mysql"),
    (r"Postfix", "postfix"),
    (r"Exim.*?(\d+\.\d+)", "exim"),
]


def parse_banner(banner):
    """Best-effort (product, version) guess from a service banner.

    Returns None when nothing recognizable is found — most banners
    from a home network won't match, and that's fine.
    """
    for pattern, product in BANNER_PATTERNS:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            version = match.group(1) if match.groups() else ""
            return product, version
    return None


def lookup_cves(product, version):
    """Query the NVD's public API for CVEs matching a product/version.

    Returns a list of (cve_id, severity, summary) tuples, or raises
    OSError/ValueError on network or parsing failure.
    """
    keyword = f"{product} {version}".strip()
    query = urllib.parse.urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": MAX_CVES_SHOWN,
    })
    request = urllib.request.Request(
        f"{NVD_API_URL}?{query}",
        headers={"User-Agent": "PortSleuth-CVE-Lookup/1.0"},
    )
    with urllib.request.urlopen(request, timeout=NVD_TIMEOUT) as response:
        data = json.load(response)

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "unknown")
        descriptions = cve.get("descriptions", [])
        summary = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "(no description)",
        )
        metrics = cve.get("metrics", {})
        severity = "unknown"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                severity = metrics[key][0]["cvssData"].get(
                    "baseSeverity", metrics[key][0].get("baseSeverity", "unknown")
                )
                break
        results.append((cve_id, severity, summary[:150]))
    return results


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
    parser.add_argument(
        "--cve", action="store_true",
        help="look up known CVEs for recognized service banners (slow, uses the NVD API)",
    )
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
        hosts = parse_targets(args.target)
    except (ValueError, OSError) as error:
        sys.exit(f"Error: {error}")

    print(f"Scanning {len(hosts)} host(s), {len(ports)} port(s) each...")
    found = 0
    first_lookup = True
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

                if not args.cve:
                    continue
                guess = parse_banner(banner)
                if not guess:
                    continue
                product, version = guess
                if not first_lookup:
                    time.sleep(NVD_DELAY_SECONDS)  # stay under the NVD rate limit
                first_lookup = False
                print(f"         checking CVEs for {product} {version}...")
                try:
                    cves = lookup_cves(product, version)
                except (urllib.error.URLError, ValueError, OSError) as error:
                    print(f"         CVE lookup failed: {error}")
                    continue
                if not cves:
                    print("         no CVEs found for this exact version")
                for cve_id, severity, summary in cves:
                    print(f"         {cve_id} [{severity}] {summary}")

    print(f"\nDone. {found} host(s) with open ports.")
    if args.cve:
        print(
            "\nNote: CVE matches are keyword-based guesses from the banner text,\n"
            "not confirmed exploits. Always verify against the vendor's own advisories."
        )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nStopped.")
