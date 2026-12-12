#!/usr/bin/env python3
"""Copy the framework Zeek scripts into the Zeek package so that installing it loads them too.

    python3 tools/build_zeek_package.py            # write behaviors/zeek/agentic-behaviors/frameworks/
    python3 tools/build_zeek_package.py --check    # fail if that folder is out of date

zkg installs only the package's script_dir (behaviors/zeek/agentic-behaviors), so the scripts in
frameworks/<framework>/zeek/<framework>/ are copied into its frameworks/ folder, and frameworks/__load__.zeek loads
each one. The copies start with a line naming their source: edit the source and run this again.
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "behaviors" / "zeek" / "agentic-behaviors"
OUT = PACKAGE / "frameworks"
SUFFIXES = {".zeek", ".sig"}


def sources():
    """[(framework, script folder)] for every framework with a Zeek script, in name order."""
    return [(p.parent.parent.parent.name, p.parent) for p in sorted(ROOT.glob("frameworks/*/zeek/*/__load__.zeek"))
            if p.parent.name == p.parent.parent.parent.name]


def wanted():
    """{path under OUT: text} for the whole generated folder."""
    files = {}
    names = []
    for name, folder in sources():
        names.append(name)
        for src in sorted(folder.iterdir()):
            if src.suffix not in SUFFIXES:
                continue
            note = f"# Copied from {src.relative_to(ROOT).as_posix()} by tools/build_zeek_package.py. Edit that file, not this one.\n"
            files[Path(name) / src.name] = note + src.read_text(encoding="utf-8")
    loads = "".join(f"@load ./{n}\n" for n in names)
    files[Path("__load__.zeek")] = (
        "# Written by tools/build_zeek_package.py. Loads the script of every framework that has one.\n"
        "# To load only some, skip this file and load agentic-attack-detections/frameworks/<framework> for each.\n"
        + loads)
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if the generated folder is out of date")
    args = ap.parse_args()
    files = wanted()
    present = {p.relative_to(OUT) for p in OUT.rglob("*") if p.is_file()} if OUT.exists() else set()
    stale = sorted(str(p) for p in present - set(files))
    changed = sorted(str(p) for p, text in files.items()
                     if not (OUT / p).exists() or (OUT / p).read_text(encoding="utf-8") != text)
    if args.check:
        if stale or changed:
            for p in changed:
                print(f"out of date: {(OUT / p).relative_to(ROOT).as_posix()}")
            for p in stale:
                print(f"not generated: {(OUT / p).relative_to(ROOT).as_posix()}")
            print("Run tools/build_zeek_package.py and commit behaviors/zeek/agentic-behaviors/frameworks/")
            sys.exit(1)
        print(f"zeek package: {len(sources())} framework scripts up to date")
        return
    for p in stale:
        (OUT / p).unlink()
    for p, text in files.items():
        (OUT / p).parent.mkdir(parents=True, exist_ok=True)
        (OUT / p).write_text(text, encoding="utf-8")
    for d in sorted((d for d in OUT.rglob("*") if d.is_dir()), reverse=True):
        if not any(d.iterdir()):
            d.rmdir()
    print(f"zeek package: wrote {len(sources())} framework scripts to {OUT.relative_to(ROOT).as_posix()}/")


if __name__ == "__main__":
    main()
