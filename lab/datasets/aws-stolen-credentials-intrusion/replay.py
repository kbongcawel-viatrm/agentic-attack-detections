#!/usr/bin/env python3
"""Replay the anonymised CloudTrail sample through every AWS CloudTrail Sigma rule in the repository.

    python3 lab/datasets/aws-stolen-credentials-intrusion/replay.py            # per-rule counts by label
    python3 lab/datasets/aws-stolen-credentials-intrusion/replay.py -v         # also list the first matches

Detection rules are evaluated with the CI evaluator in tests/sigma/run_tests.py, on events flattened to the
dotted field names the rules use. value_count and event_count correlations are evaluated here with a sliding
window per group. Each event carries a `label` (attacker, staff, aws_service, responder, attacker_resource),
so a hit on anything but attacker is a false positive candidate.
"""
import collections, datetime, gzip, json, sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tests" / "sigma"))
import run_tests as S  # noqa: E402  the repository's evaluator


def flatten(obj, prefix="", out=None):
    out = {} if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(v, f"{prefix}{k}.", out)
    elif isinstance(obj, list):
        for v in obj:
            flatten(v, prefix, out)
    else:
        key = prefix[:-1]
        if key in out:
            prev = out[key]
            out[key] = (prev if isinstance(prev, list) else [prev]) + [obj]
        else:
            out[key] = obj
    return out


def ts(e):
    return datetime.datetime.strptime(e["eventTime"], "%Y-%m-%dT%H:%M:%SZ")


def main():
    verbose = "-v" in sys.argv
    with gzip.open(HERE / "cloudtrail.jsonl.gz", "rt", encoding="utf-8") as f:
        raw = [json.loads(line) for line in f if line.strip()]
    events = [(e, flatten(e)) for e in raw]
    labels = collections.Counter(e["label"] for e in raw)
    print(f"{len(raw)} events: {dict(labels)}\n")

    by_id, docs = {}, []
    for path in S.rule_files():
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not doc:
                continue
            doc["_path"] = path.relative_to(ROOT).as_posix()
            docs.append(doc)
    hits = {}
    print(f"{'rule':<78} {'hits':>5}  by label")
    for doc in docs:
        ls = doc.get("logsource") or {}
        if "correlation" in doc or ls.get("product") != "aws" or ls.get("service") != "cloudtrail":
            continue
        rule = S.SigmaRule.from_dict({k: v for k, v in doc.items() if k != "_path"})
        matched = [e for e, flat in events if S.rule_matches(rule, flat)]
        hits[str(doc["id"])] = matched
        if matched:
            print(f"{doc['_path']:<78} {len(matched):>5}  {dict(collections.Counter(e['label'] for e in matched))}")
            if verbose:
                for e in matched[:5]:
                    print("     ", e["eventTime"], e["label"], e["eventName"], e["userIdentity"].get("arn", e["userIdentity"].get("type")))
    print(f"\n{'correlation':<78} {'groups':>6}  labels in firing windows")
    for doc in docs:
        c = doc.get("correlation")
        if not c:
            continue
        evs = [e for r in c["rules"] for e in hits.get(str(r), [])]
        if not evs and not any(str(r) in hits for r in c["rules"]):
            continue
        span = c["timespan"]
        secs = int(span[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[span[-1]]
        groups = collections.defaultdict(list)
        for e in evs:
            flat = flatten(e)
            groups[tuple(str(flat.get(g)) for g in c.get("group-by", []))].append(e)
        cond = c["condition"]
        fired, labels_in = 0, collections.Counter()
        for es in groups.values():
            es.sort(key=ts)
            j = 0
            for i, e in enumerate(es):
                while (ts(e) - ts(es[j])).total_seconds() > secs:
                    j += 1
                win = es[j:i + 1]
                n = len(win) if c["type"] == "event_count" else len({json.dumps(flatten(x).get(cond["field"])) for x in win})
                if all({"gte": n >= v, "gt": n > v, "lte": n <= v, "lt": n < v, "eq": n == v}[op] for op, v in cond.items() if op != "field"):
                    fired += 1
                    labels_in.update(x["label"] for x in win)
                    break
        print(f"{doc['_path']:<78} {fired:>6}  {dict(labels_in)}")


if __name__ == "__main__":
    main()
