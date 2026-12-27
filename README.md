# secret-sentry

[![CI](https://github.com/Senku-exe/secret-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/Senku-exe/secret-sentry/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=flat-square)](LICENSE)
[![Zero Dependency](https://img.shields.io/badge/Dependencies-Zero-34d399?style=flat-square)](pyproject.toml)

Shannon-entropy and context-aware secret scanner for files and unified git diffs with redaction and CI gating.

Part of the [**Senku.exe**](https://github.com/Senku-exe) open-source scientific & agentic software engineering lab.

## Features

- High-precision signatures for AWS access keys, GitHub tokens, OpenAI/Stripe keys, Slack tokens, JWTs, and PEM private keys.
- Computes exact Shannon entropy (bits/char) to catch high-entropy secret assignments while skipping low-entropy placeholders.
- Supports inline allowlist comments (`# secret-sentry: ignore`) and safe masked snippets (never prints raw secrets).
- Works on plain files, directories, or unified `git diff` patches with JSON output and exit-code gating.

## Quick Start

```bash
git clone https://github.com/Senku-exe/secret-sentry.git
cd secret-sentry
PYTHONPATH=src python -m secret_sentry --help
```

### Example

```bash
PYTHONPATH=src python -m secret_sentry scan path/to/file.py
```

## Run Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
