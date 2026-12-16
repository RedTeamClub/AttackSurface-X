#!/usr/bin/env python3
"""AttackSurface-X: High-speed async attack surface mapper for authorized recon."""

import argparse
import asyncio
import json
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

DEFAULT_PORTS = [21, 22, 25, 53, 80, 443, 445, 3306, 5432, 6379, 8080, 8443]

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


@dataclass
class PortFinding:
    port: int
    state: str
    banner: str = ""


@dataclass
class HttpAudit:
    url: str
    status: int = 0
    server: str = ""
    missing_headers: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class ReconReport:
    target: str
    scanned_at: str
    subdomains: list[str]
    resolved_ips: list[str]
    open_ports: list[PortFinding]
    http_audits: list[HttpAudit]


def fetch_crtsh_subdomains(domain: str, timeout: float = 8.0) -> list[str]:
    """Query crt.sh certificate transparency logs for passive subdomain discovery."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "AttackSurface-X/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return []

    found: set[str] = set()
    for entry in data:
        for name in str(entry.get("name_value", "")).splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean.endswith(domain.lower()) and " " not in clean:
                found.add(clean)
    return sorted(found)


def resolve_host(host: str) -> list[str]:
    """Resolve A/AAAA records for a hostname."""
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({item[4][0] for item in infos})
    except socket.gaierror:
        return []


async def probe_port(host: str, port: int, timeout: float = 1.5) -> PortFinding | None:
    """Attempt async TCP connect and optional banner grab on a single port."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except (OSError, TimeoutError):
        return None

    banner = ""
    try:
        if port in (80, 8080):
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii"))
            await writer.drain()
        raw = await asyncio.wait_for(reader.read(256), timeout=0.8)
        banner = raw.decode("utf-8", errors="replace").splitlines()[0][:120] if raw else ""
    except (OSError, TimeoutError, IndexError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    return PortFinding(port=port, state="open", banner=banner.strip())


async def scan_ports(host: str, ports: list[int], concurrency: int = 50, timeout: float = 1.5) -> list[PortFinding]:
    """Scan a list of TCP ports concurrently with bounded semaphore."""
    sem = asyncio.Semaphore(concurrency)

    async def _bounded(p: int) -> PortFinding | None:
        async with sem:
            return await probe_port(host, p, timeout=timeout)

    results = await asyncio.gather(*(_bounded(p) for p in ports))
    return sorted((r for r in results if r is not None), key=lambda x: x.port)


def audit_http_headers(url: str, timeout: float = 5.0) -> HttpAudit:
    """Check HTTP response status, server banner, and missing security headers."""
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "AttackSurface-X/1.0"})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            missing = [h for h in SECURITY_HEADERS if h not in hdrs]
            return HttpAudit(url=url, status=resp.status, server=hdrs.get("server", ""), missing_headers=missing)
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        missing = [h for h in SECURITY_HEADERS if h not in hdrs]
        return HttpAudit(url=url, status=err.code, server=hdrs.get("server", ""), missing_headers=missing)
    except (urllib.error.URLError, TimeoutError, ssl.SSLError) as err:
        return HttpAudit(url=url, error=str(err))


def render_markdown(report: ReconReport) -> str:
    """Format a ReconReport into a clean Markdown summary."""
    lines = [
        f"# AttackSurface-X Report: `{report.target}`",
        f"- **Scanned (UTC):** {report.scanned_at}",
        f"- **Resolved IPs:** {', '.join(report.resolved_ips) or 'None'}",
        f"- **Subdomains Found:** {len(report.subdomains)}",
        "",
        "## Open Ports",
        "| Port | State | Banner |",
        "| ---: | :---: | :--- |",
    ]
    for p in report.open_ports:
        lines.append(f"| {p.port} | {p.state} | `{p.banner or '-'}` |")
    if not report.open_ports:
        lines.append("| - | none | - |")

    lines.extend(["", "## HTTP Security Header Audit"])
    for a in report.http_audits:
        if a.error:
            lines.append(f"- `{a.url}`: error `{a.error}`")
        else:
            missing = ", ".join(a.missing_headers) if a.missing_headers else "None"
            lines.append(f"- `{a.url}` (HTTP {a.status}, Server: `{a.server or 'hidden'}`) — Missing: {missing}")
    return "\n".join(lines) + "\n"


def parse_ports(spec: str) -> list[int]:
    """Parse comma-separated ports and ranges like '80,443,8000-8005'."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            for p in range(int(lo), int(hi) + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


async def run_scan(args: argparse.Namespace) -> ReconReport:
    subdomains = [] if args.no_subs else fetch_crtsh_subdomains(args.target)
    ips = resolve_host(args.target)
    ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS
    open_ports = await scan_ports(args.target, ports, concurrency=args.concurrency, timeout=args.timeout)

    http_urls = []
    open_set = {p.port for p in open_ports}
    if 80 in open_set or 8080 in open_set:
        http_urls.append(f"http://{args.target}" if 80 in open_set else f"http://{args.target}:8080")
    if 443 in open_set or 8443 in open_set:
        http_urls.append(f"https://{args.target}" if 443 in open_set else f"https://{args.target}:8443")

    audits = [audit_http_headers(u) for u in http_urls]
    return ReconReport(
        target=args.target,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        subdomains=subdomains,
        resolved_ips=ips,
        open_ports=open_ports,
        http_audits=audits,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="AttackSurface-X — Async Attack Surface Mapper")
    parser.add_argument("target", help="Target domain or IP (authorized scope only)")
    parser.add_argument("-p", "--ports", help="Port list/ranges (e.g. 22,80,443,8000-8010)")
    parser.add_argument("-c", "--concurrency", type=int, default=50, help="Async port concurrency")
    parser.add_argument("-t", "--timeout", type=float, default=1.5, help="TCP connect timeout (seconds)")
    parser.add_argument("--no-subs", action="store_true", help="Skip passive crt.sh subdomain lookup")
    parser.add_argument("--json", dest="json_out", help="Write JSON report to file")
    parser.add_argument("--md", dest="md_out", help="Write Markdown report to file")
    args = parser.parse_args()

    report = asyncio.run(run_scan(args))
    md = render_markdown(report)
    print(md)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(asdict(report), fh, indent=2)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(md)


if __name__ == "__main__":
    main()
