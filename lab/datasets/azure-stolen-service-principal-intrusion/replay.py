#!/usr/bin/env python3
"""Replay the anonymised Azure sample through the Azure Key Vault, Activity log and web server Sigma rules.

    python3 lab/datasets/azure-stolen-service-principal-intrusion/replay.py        # per-rule counts by label
    python3 lab/datasets/azure-stolen-service-principal-intrusion/replay.py -v     # also list the first matches

Events keep the field names of Azure diagnostic logs. Key Vault AuditEvent rows are checked against rules with
logsource azure/keyvault, Administrative rows against azure/activitylogs, and App Service HTTP log rows against
webserver rules, with their fields renamed to the W3C names those rules use (CsUriStem to cs-uri-stem and so on).
Detection rules are evaluated with the CI evaluator in tests/sigma/run_tests.py; value_count and event_count
correlations are evaluated here with a sliding window per group. Each event carries a `label` (attacker, responder,
staff), so a hit on anything but attacker is a false positive candidate.
"""
import collections, datetime, gzip, json, sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tests" / "sigma"))
import run_tests as S  # noqa: E402  the repository's evaluator

W3C = {"CIp": "c-ip", "CsHost": "cs-host", "CsMethod": "cs-method", "CsUriStem": "cs-uri-stem",
       "CsUriQuery": "cs-uri-query", "ScStatus": "sc-status", "UserAgent": "cs-user-agent"}
LOGSOURCE = {"AuditEvent": ("azure", "keyvault", None), "Administrative": ("azure", "activitylogs", None),
             "AppServiceHTTPLogs": (None, None, "webserver")}


def flatten(obj, prefix="", out=None):
    out = {} if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(v, f"{prefix}{k}.", out)
    else:
        out[prefix[:-1]] = obj
    return out


def view(e):
    flat = flatten(e)
    if e["category"] == "AppServiceHTTPLogs":
        for k, v in W3C.items():
            flat[v] = str(e["properties"][k]).replace("+", " ") if k == "UserAgent" else e["properties"][k]
    return flat


def ts(e):
    return datetime.datetime.strptime(e["time"][:19], "%Y-%m-%dT%H:%M:%S")


def applies(doc, category):
    ls = doc.get("logsource") or {}
    product, service, cat = LOGSOURCE[category]
    if cat:
        return ls.get("category") == cat
    return ls.get("product") == product and ls.get("service") == service


def main():
    verbose = "-v" in sys.argv
    with gzip.open(HERE / "events.jsonl.gz", "rt", encoding="utf-8") as f:
        raw = [json.loads(line) for line in f if line.strip()]
    events = [(e, view(e)) for e in raw]
    print(f"{len(raw)} events: {dict(collections.Counter((e['category'], e['label']) for e in raw))}\n")

    docs = []
    for path in S.rule_files():
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if doc:
                doc["_path"] = path.relative_to(ROOT).as_posix()
                docs.append(doc)
    hits = {}
    print(f"{'rule':<78} {'hits':>5}  by label")
    for doc in docs:
        if "correlation" in doc:
            continue
        cands = [(e, flat) for e, flat in events if applies(doc, e["category"])]
        if not cands:
            continue
        rule = S.SigmaRule.from_dict({k: v for k, v in doc.items() if k != "_path"})
        matched = [(e, flat) for e, flat in cands if S.rule_matches(rule, flat)]
        hits[str(doc["id"])] = matched
        if matched:
            print(f"{doc['_path']:<78} {len(matched):>5}  {dict(collections.Counter(e['label'] for e, _ in matched))}")
            if verbose:
                for e, flat in matched[:5]:
                    what = flat.get("operationName") or f"{flat.get('cs-method')} {flat.get('cs-uri-stem')}"
                    print("     ", e["time"], e["label"], what)
    print(f"\n{'correlation':<78} {'groups':>6}  labels in firing windows")
    for doc in docs:
        c = doc.get("correlation")
        if not c or not any(str(r) in hits for r in c["rules"]):
            continue
        evs = [x for r in c["rules"] for x in hits.get(str(r), [])]
        span = c["timespan"]
        secs = int(span[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[span[-1]]
        groups = collections.defaultdict(list)
        for e, flat in evs:
            groups[tuple(str(flat.get(g)) for g in c.get("group-by", []))].append((e, flat))
        cond = c["condition"]
        fired, labels_in = 0, collections.Counter()
        for es in groups.values():
            es.sort(key=lambda x: ts(x[0]))
            j = 0
            for i, (e, _) in enumerate(es):
                while (ts(e) - ts(es[j][0])).total_seconds() > secs:
                    j += 1
                win = es[j:i + 1]
                n = len(win) if c["type"] == "event_count" else len({json.dumps(f.get(cond["field"])) for _, f in win})
                if all({"gte": n >= v, "gt": n > v, "lte": n <= v, "lt": n < v, "eq": n == v}[op] for op, v in cond.items() if op != "field"):
                    fired += 1
                    labels_in.update(x["label"] for x, _ in win)
                    break
        print(f"{doc['_path']:<78} {fired:>6}  {dict(labels_in)}")


if __name__ == "__main__":
    main()
