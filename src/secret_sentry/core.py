from __future__ import annotations

import math
import re
from collections import Counter
from typing import List, Tuple

SIGNATURES: List[Tuple[str, str, re.Pattern[str]]] = [
    ("SS001", "AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SS002", "GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SS003", "PEM Private Key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SS004", "Stripe Live Key", re.compile(r"\bsk_live_[A-Za-z0-9]{24,}\b")),
    ("SS005", "Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{24,}\b")),
    ("SS006", "JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

ASSIGN_RE = re.compile(r"""(?i)\b(api[_-]?key|secret|token|password|passwd|auth)\s*[:=]\s*["']([A-Za-z0-9+/=_\-]{20,})["']""")

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "****"
    return f"{secret[:4]}...{secret[-4:]}"

def scan_text(text: str, source: str = "<input>", min_entropy: float = 3.7) -> List[dict]:
    findings: List[dict] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "secret-sentry: ignore" in line:
            continue
        for rid, label, pat in SIGNATURES:
            for m in pat.finditer(line):
                val = m.group(0)
                findings.append({
                    "rule_id": rid, "label": label, "source": source,
                    "line": lineno, "masked": _mask(val),
                    "entropy": round(shannon_entropy(val), 2),
                })
        for m in ASSIGN_RE.finditer(line):
            val = m.group(2)
            ent = shannon_entropy(val)
            if ent >= min_entropy:
                findings.append({
                    "rule_id": "SS100", "label": f"High-entropy {m.group(1)}",
                    "source": source, "line": lineno, "masked": _mask(val),
                    "entropy": round(ent, 2),
                })
    return findings
