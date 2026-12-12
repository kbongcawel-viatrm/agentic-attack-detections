#!/usr/bin/env python3
"""Build the Sigma and YARA folders that Security Onion reads from this repository.

    python3 tools/build_securityonion.py           # write generated/securityonion/
    python3 tools/build_securityonion.py --check   # rebuild in memory; fail if the committed folder differs

Security Onion's Detections module loads every .yml file under the folder a Sigma repo entry names, and every .yar
file under the folder a YARA repo entry names. The rule folders sit next to Sentinel YAML and retired rules, so this
copies only the active rules into two folders of their own:

    generated/securityonion/sigma/<framework>/...   frameworks/*/sigma/, behaviors/sigma/, general/sigma/
    generated/securityonion/yara/<framework>/...    frameworks/*/yara/, behaviors/yara/, general/yara/

Files are copied byte for byte. Setup steps: deploy/securityonion/README.md.
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "generated" / "securityonion"
KINDS = {"sigma": (".yml", ".yaml"), "yara": (".yar",)}


def groups():
    for d in sorted((ROOT / "frameworks").iterdir()):
        if d.is_dir():
            yield d.name, d
    for name in ("behaviors", "general"):
        yield name, ROOT / name


def build():
    files = {}
    for name, base in groups():
        for kind, exts in KINDS.items():
            src = base / kind
            if not src.is_dir():
                continue
            for f in sorted(src.rglob("*")):
                if f.is_file() and f.suffix.lower() in exts:
                    files[Path(kind) / name / f.relative_to(src)] = f.read_bytes()
    return files


def committed():
    if not OUT.exists():
        return {}
    return {f.relative_to(OUT): f.read_bytes() for f in OUT.rglob("*") if f.is_file()}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="fail if generated/securityonion/ is out of date")
    args = ap.parse_args()
    files = build()
    counts = {k: sum(1 for p in files if p.parts[0] == k) for k in KINDS}
    if args.check:
        old = committed()
        if old != files:
            changed = sorted(set(old) ^ set(files) | {p for p in files if p in old and old[p] != files[p]})
            print("generated/securityonion/ is out of date; run tools/build_securityonion.py and commit:")
            for p in changed[:20]:
                print(f"  {p}")
            return 1
        print(f"generated/securityonion: up to date ({counts['sigma']} Sigma rules, {counts['yara']} YARA files)")
        return 0
    for p in committed():
        if p not in files:
            (OUT / p).unlink()
    for p, data in files.items():
        dst = OUT / p
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.exists() or dst.read_bytes() != data:
            dst.write_bytes(data)
    for d in sorted((x for x in OUT.rglob("*") if x.is_dir()), reverse=True):
        if not any(d.iterdir()):
            d.rmdir()
    print(f"wrote generated/securityonion: {counts['sigma']} Sigma rules, {counts['yara']} YARA files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
