# Developer Guide

## Architecture

Scankit is built with a modular architecture:
- **CLI (`scankit.cli`)**: Entrypoint using `Typer`.
- **Core (`scankit.core`)**: Manages the scan lifecycle, target parsing, and result aggregation.
- **Modules (`scankit.modules`)**: Individual capability implementations (port scan, http enum).
- **Plugins**: A standard interface for adding checks.

## Adding a New Module

1. Create a new file in `scankit/modules/`.
2. Implement the module class complying with the `BaseModule` interface.
3. Register the module in `scankit/core/scanner.py`.

## Testing

Run unit tests:
```bash
pytest tests/unit
```

Run integration tests (requires Docker):
```bash
pytest tests/integration
```

## Safety Guidelines

- **No Exploits**: Do not add payloads that attempt to exploit vulnerabilities.
- **No Brute Force**: Do not implement password guessing.
- **Mocking**: Use `unittest.mock` or `aioresponses` for unit tests to avoid network I/O.
