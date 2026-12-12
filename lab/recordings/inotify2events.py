#!/usr/bin/env python3
"""Turn an inotifywait recording into file events with Sigma field names.

    inotifywait -m -r -q --timefmt %s --format '%T|%e|%w|%f' -e create -e moved_to -e delete <folders> > files.log
    python3 lab/recordings/inotify2events.py files.log --host attacker --start <epoch of the recording start> > file.jsonl

One JSON object per file created or renamed into place: UtcTime (seconds since the start), TargetFilename, EventType
and Computer. inotify does not say which program wrote a file, so there is no Image field. Folders are left out.
"""
import argparse
import json
import sys

KIND = {"CREATE": "created", "MOVED_TO": "renamed", "DELETE": "deleted"}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("log")
    ap.add_argument("--host", default="attacker")
    ap.add_argument("--start", type=float, default=None)
    ap.add_argument("--deleted", action="store_true", help="keep deletions too")
    args = ap.parse_args()
    rows = [l.split("|", 3) for l in open(args.log, encoding="utf-8", errors="replace").read().splitlines() if l.count("|") >= 3]
    rows = [r for r in rows if r[0].isdigit()]
    start = args.start if args.start is not None else (int(rows[0][0]) if rows else 0)
    for ts, kinds, folder, name in rows:
        kinds = kinds.split(",")
        kind = next((KIND[k] for k in kinds if k in KIND), None)
        if "ISDIR" in kinds or not kind or (kind == "deleted" and not args.deleted):
            continue
        sys.stdout.write(json.dumps({"UtcTime": round(int(ts) - start, 3), "Computer": args.host, "EventType": kind,
                                     "TargetFilename": folder + name}, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
