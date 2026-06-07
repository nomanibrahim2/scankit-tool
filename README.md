# Scankit

A lightweight, modular vulnerability scanner and pentest toolkit built for **authorized security testing and education only**. Designed around an async-first architecture and a plugin-based extension system for fast, safe, and extensible network reconnaissance.

**Tech Stack:** Python 3.11+, asyncio, aiohttp, Typer, Docker

---

## ⚠️ Legal & Ethics Warning

**This tool is for authorized security testing and education only.**

Always obtain explicit written permission before scanning systems you do not own. The authors are not responsible for misuse.

Built-in safety mechanisms:
- Explicit authorization confirmation required before any scan runs
- No exploit payloads defined anywhere in the codebase
- Rate-limiting enabled by default to prevent unintended disruption

---

## Architecture

Scankit is built around three core design principles:

**Async-first:** All scanning operations run concurrently using Python's `asyncio` and `aiohttp`, allowing Scankit to handle large target lists efficiently without blocking on individual host responses.

**Plugin-based extensibility:** Each scan module (port scanner, service enumerator, vulnerability fingerprinter) is implemented as an independent plugin. New checks can be added without modifying core scanner logic — drop a new plugin into the plugins directory and it is automatically discovered at runtime.

**Non-exploitative by design:** Scankit performs version fingerprinting and service detection only. No exploit payloads exist in the codebase. Findings are matched against known vulnerability signatures for reporting purposes, not for active exploitation.

---

## Features

- **Async TCP Port Scanner** — concurrent connect scanning across large target ranges
- **Service Enumeration** — HTTP header analysis, banner grabbing, and technology fingerprinting
- **Vulnerability Fingerprinting** — non-exploitative version matching against known CVE signatures
- **Structured Reporting** — JSON, HTML, and Markdown output for CI pipeline integration or manual review
- **Plugin System** — extend functionality by adding new scan modules without modifying core logic

---

## Installation

Requires Python 3.11+

```bash
pip install .
# or with Poetry
poetry install
```

---

## Usage

**Interactive scan:**
```bash
scankit scan --targets targets.txt
```

**Non-interactive (CI/automation):**
```bash
scankit scan --targets targets.txt --confirm-authorized
```

**Dry run (no network calls):**
```bash
scankit scan --targets targets.txt --dry-run
```

---

## Docker Test Environment

Spin up a local vulnerable target (OWASP Juice Shop) for safe, authorized testing:

```bash
docker-compose up --build
```

Then run Scankit against it:

```bash
python -m scankit scan --targets local_targets.txt --confirm-authorized
```

---

## Disclaimer

This tool is provided for educational purposes only. The authors assume no liability for misuse. Use responsibly and only against systems you are explicitly authorized to test.
