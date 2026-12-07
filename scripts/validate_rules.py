#!/usr/bin/env python3
"""Validate shared/rules/crypto-rules.json with Python's `re`, using the shared test vectors.

Keeps the browser (JS) and future Python backend in step: CI fails if a pattern is not
valid in both engines or behaves differently on the vectors.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "shared" / "rules"


def compile_rules():
    rules = json.loads((ROOT / "crypto-rules.json").read_text())["rules"]
    out = []
    for r in rules:
        flags = re.IGNORECASE if r["ignoreCase"] else 0
        out.append((r["id"], [re.compile(p, flags) for p in r["patterns"]]))
    return out


def scan_line(compiled, line):
    return {rid for rid, regexes in compiled if any(rx.search(line) for rx in regexes)}


def main() -> int:
    compiled = compile_rules()
    vectors = json.loads((ROOT / "test-vectors.json").read_text())["vectors"]
    failures = 0
    for v in vectors:
        ids = set().union(*(scan_line(compiled, ln) for ln in v["text"].splitlines() or [""]))
        missing = [e for e in v["expect"] if e not in ids]
        unwanted = [r for r in v["reject"] if r in ids]
        if missing or unwanted:
            failures += 1
            print(f"FAIL {v['text']!r}: missing={missing} unwanted={unwanted}")
    print(f"{len(compiled)} rules, {len(vectors)} vectors, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
