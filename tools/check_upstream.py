#!/usr/bin/env python3
"""Check each framework still emits the signals the rules look for.

For every `frameworks/<fw>/signals.yml`, fetch the framework's upstream source
and confirm each signal marked for upstream checking is still present. A signal
that has disappeared means the upstream tool changed and a rule may now be dead;
the run reports it and exits non-zero so a weekly workflow surfaces the drift.

    python3 tools/check_upstream.py                     # clone each upstream repo (shallow) and check
    python3 tools/check_upstream.py --local hexstrike=/path/to/clone   # use a local checkout instead of cloning
    python3 tools/check_upstream.py --report drift.md   # also write a Markdown report

A signal with `upstream: false` is generated at runtime, not written in the
source, so it is not checked here. A repo that cannot be fetched is reported as
unfetched, not as drift.
"""
import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def manifests():
    return sorted(ROOT.glob("frameworks/*/signals.yml"))


def clone(repo, dest):
    """Shallow-clone repo into dest; return True on success. Never prompts for credentials."""
    r = subprocess.run(["git", "clone", "--depth", "1", repo, str(dest)],
                        capture_output=True, text=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def tree_text(path):
    """Every readable text file under path, joined."""
    chunks = []
    for p in sorted(path.rglob("*")):
        if p.is_file() and ".git/" not in p.as_posix():
            try:
                chunks.append(p.read_text(encoding="utf-8"))
            except (UnicodeDecodeError, OSError):
                continue
    return "\n".join(chunks)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", action="append", default=[], metavar="fw=path",
                    help="use a local checkout for a framework instead of cloning")
    ap.add_argument("--report", metavar="FILE", help="write a Markdown report")
    args = ap.parse_args()
    local = dict(pair.split("=", 1) for pair in args.local)

    lines = ["# Upstream signal drift", ""]
    missing, unfetched = [], []
    checked = 0
    work = Path(tempfile.mkdtemp(prefix="td-upstream-"))

    for mpath in manifests():
        fw = mpath.parent.name
        data = yaml.safe_load(mpath.read_text(encoding="utf-8")) or {}
        repo = (data.get("upstream") or {}).get("repo")
        signals = [s for s in (data.get("signals") or [])
                   if not (isinstance(s, dict) and s.get("upstream") is False)]
        if not repo or not signals:
            continue

        if fw in local:
            src = Path(local[fw])
            ok, err = src.exists(), f"{src} does not exist"
        else:
            src = work / fw
            ok, err = clone(repo, src)
        if not ok:
            unfetched.append(fw)
            lines.append(f"## {fw}\n\nCould not fetch {repo}: {err}\n")
            continue

        text = tree_text(src)
        gone = [(s["string"] if isinstance(s, dict) else s) for s in signals
                if (s["string"] if isinstance(s, dict) else s) not in text]
        checked += 1
        present = len(signals) - len(gone)
        if gone:
            missing.append((fw, gone))
            lines.append(f"## {fw}\n\n{present}/{len(signals)} signals present. **Missing from {repo}:**\n")
            lines += [f"- `{g}`" for g in gone]
            lines.append("")
        else:
            lines.append(f"## {fw}\n\nAll {len(signals)} signals still present in {repo}.\n")

    summary = f"check_upstream: {checked} framework(s) checked, {len(missing)} with drift, {len(unfetched)} unfetched"
    print(summary)
    report = summary + "\n\n" + "\n".join(lines) + "\n"
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")

    for fw, gone in missing:
        for g in gone:
            print("DRIFT", f"{fw}: {g!r} no longer in upstream source")
    for fw in unfetched:
        print("UNFETCHED", fw)
    if missing:
        sys.exit(f"{sum(len(g) for _, g in missing)} signal(s) have drifted")
    if not checked and not unfetched:
        print("No framework has a signals.yml with an upstream repo yet.")


if __name__ == "__main__":
    main()
