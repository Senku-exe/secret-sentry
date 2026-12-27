from __future__ import annotations

import argparse
import json
from pathlib import Path
from .core import scan_text

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="secret-sentry", description="Shannon-entropy & signature secret scanner.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("path")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--min-entropy", type=float, default=3.7)
    args = p.parse_args(argv)
    target = Path(args.path)
    files = [target] if target.is_file() else [f for f in target.rglob("*") if f.is_file() and ".git" not in f.parts]
    all_f = []
    for f in files:
        try:
            all_f.extend(scan_text(f.read_text(encoding="utf-8"), str(f), args.min_entropy))
        except Exception:
            continue
    if args.json:
        print(json.dumps({"count": len(all_f), "findings": all_f}, indent=2))
    else:
        print(f"Findings: {len(all_f)}")
        for x in all_f:
            print(f"  [{x['rule_id']}] {x['source']}:{x['line']} — {x['label']} ({x['masked']}, H={x['entropy']})")
    return 1 if all_f else 0
