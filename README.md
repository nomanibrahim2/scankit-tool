# Scankit

A lightweight, modular Vulnerability Scanner / Pentest Toolkit designed for **authorized security testing and education only**.

## ⚠️ Legal & Ethics Warning

**This tool is for authorized security testing and education only.**

Always obtain explicit written permission before scanning systems you do not own. The authors are not responsible for misuse.

The tool includes safety mechanisms:
- Explicit authorization confirmation required to run.
- No exploit payloads defined.
- Rate-limiting enabled by default.

## Features

- **Safe Port Scanning**: Async TCP connect scanner.
- **Service Enumeration**: HTTP headers, banners, technology checks.
- **Vulnerability Fingerprinting**: Non-exploitative version matching.
- **Reporting**: JSON, HTML, and Markdown reports.
- **Extensible**: Plugin system for adding new checks.

## Installation

Requires Python 3.11+.

```bash
pip install .
# or with poetry
poetry install
```

## Usage

**Interactive Scan:**
```bash
scankit scan --targets targets.txt
```

**Non-interactive (CI/Automation):**
```bash
scankit scan --targets targets.txt --confirm-authorized
```

**Dry Run:**
```bash
scankit scan --targets targets.txt --dry-run
```

## Docker Environment

To run the local test environment with a vulnerable target (OWASP Juice Shop):

```bash
docker-compose up --build
```

Then run the scanner against it:
```bash
python -m scankit scan --targets local_targets.txt --confirm-authorized
```
