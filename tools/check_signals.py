#!/usr/bin/env python3
"""Check that every signal in each framework's signals.yml is used by its rules.

`frameworks/<fw>/signals.yml` is the one list of strings a framework leaves
behind that the detections rely on. This checks each string actually appears in
that framework's own rules, in whatever format carries it (Suricata, Sigma,
YARA, Zeek, Sentinel), so the list stays the single source of truth and a signal
can never drift out of the rules unnoticed. `tools/check_upstream.py` checks the
same list against the upstream source.

    python3 tools/check_signals.py

Documentation and tests are not rules: a string found only in README.md,
coverage.md, source-code-signals.md or under tests/ does not count. Exit status
is non-zero on any failure.
"""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SKIP_SUFFIX = {".md"}
SKIP_NAME = {"signals.yml"}


def manifests():
    return sorted(ROOT.glob("frameworks/*/signals.yml"))


def rule_text(framework_dir):
    """All of a framework's rule files joined, skipping docs, the manifest and tests/."""
    chunks = []
    for p in sorted(framework_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(framework_dir)
        if rel.parts[0] == "tests" or p.suffix in SKIP_SUFFIX or p.name in SKIP_NAME:
            continue
        try:
            chunks.append(p.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, OSError):
            continue
    return "\n".join(chunks)


def main():
    failures = []
    manifest_paths = manifests()
    total_signals = 0
    for mpath in manifest_paths:
        fw = mpath.parent.name
        data = yaml.safe_load(mpath.read_text(encoding="utf-8")) or {}
        signals = data.get("signals") or []
        if not signals:
            failures.append(f"{fw}: signals.yml has no signals")
            continue
        if not (data.get("upstream") or {}).get("repo"):
            failures.append(f"{fw}: signals.yml has no upstream.repo")
        text = rule_text(mpath.parent)
        for sig in signals:
            s = sig["string"] if isinstance(sig, dict) else sig
            total_signals += 1
            if s not in text:
                failures.append(f"{fw}: signal {s!r} is in signals.yml but not in any rule")

    print(f"check_signals: {total_signals} signals across {len(manifest_paths)} framework(s)")
    if failures:
        for f in failures:
            print("FAIL", f)
        sys.exit(f"{len(failures)} signal(s) not backed by a rule")
    print("Every signal is used by a rule.")


if __name__ == "__main__":
    main()
