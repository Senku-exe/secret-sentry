# Usage Guide — `secret-sentry`

Shannon-entropy and context-aware secret scanner for files and unified git diffs with redaction and CI gating.

## Installation

```bash
pip install git+https://github.com/Senku-exe/secret-sentry.git
```

## CLI Quick Reference

```bash
secret-sentry --help
```

## Ecosystem Integration

Inspect `secret-sentry` alongside all 19 Senku.exe tools:

```bash
pip install git+https://github.com/Senku-exe/senku-kit.git
senku-kit info secret-sentry
senku-kit audit .
```

Portal: [https://senku-exe.github.io/#secret-sentry](https://senku-exe.github.io/#secret-sentry)
