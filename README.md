# AttackSurface-X — Async Attack Surface Mapper

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3572A5.svg" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(Stdlib)-2ea44f.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" />
</p>

**AttackSurface-X** is a fast, zero-dependency asynchronous reconnaissance and attack-surface mapping CLI built for **Red Teamers, Penetration Testers, and Bug Bounty Hunters**.

---

## Features

- **Passive Subdomain Discovery** — Queries `crt.sh` Certificate Transparency logs without touching target DNS.
- **Async TCP Port & Banner Grabber** — High-concurrency `asyncio` scanner with custom port lists and ranges.
- **HTTP Security Header Audit** — Flags missing `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Structured Reporting** — Exports clean Markdown and JSON reports for engagement documentation.

---

## Quick Start

```bash
git clone https://github.com/RedTeamClub/AttackSurface-X.git
cd AttackSurface-X

# Scan default ports + passive subdomains + HTTP header audit
python3 attacksurface_x.py example.com --md report.md --json report.json

# Custom port range without passive subdomain lookup
python3 attacksurface_x.py 127.0.0.1 -p 22,80,443,8000-8080 --no-subs
```

### Run Tests

```bash
python3 -m unittest discover -v
```

---

## Ethical & Authorized Use

Use **AttackSurface-X** only against assets you own or have explicit written authorization to test.

---

Maintained by **Jeet Chaudhary**
