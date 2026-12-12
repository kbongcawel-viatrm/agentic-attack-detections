#!/usr/bin/env python3
"""Run the Elastic decoy rules in a real Elasticsearch and Kibana and check what they find.

    python3 decoys/tests/run_elastic.py --es http://localhost:9200 --kibana http://localhost:5601

Needs Elasticsearch and Kibana 9.x (lab/lab.sh up elastic starts both) and the elastic user's password in
ELASTIC_PASSWORD. The test:

1. Installs the Azure, AWS and Microsoft 365 integrations' assets through Fleet (index templates and ingest pipelines;
   no agent), so the test records are parsed by the same pipelines as real data.
2. Fills the decoy-assets lookup index with the test decoys, in the form `decoy.py export --elastic` writes.
3. Sends the raw records of decoys/tests/siem_events.py into the integrations' data streams (namespace decoystest).
4. Runs each ES|QL query and checks it returns exactly the expected decoys: hits found, near misses left out.
5. Imports decoys/deploy/elastic-rules.ndjson into Kibana Security, waits for each rule's first run, checks it
   succeeded and raised an alert, then disables the rules again.

Exit status is non-zero on any failure.
"""
import argparse
import base64
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "decoys"))
import siem_events as S  # noqa: E402
import decoy  # noqa: E402

DATASET = {"signin": "azure.signinlogs", "audit": "azure.auditlogs", "activity": "azure.activitylogs",
           "resource": "azure.platformlogs", "cloudtrail": "aws.cloudtrail", "o365": "o365.audit"}
NAMESPACE = "decoystest"
failures = []


def fail(msg):
    failures.append(msg)
    print("FAIL", msg)


class Api:
    def __init__(self, url, password, kibana=False):
        self.url, self.kibana = url.rstrip("/"), kibana
        self.auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()

    def call(self, method, path, body=None, raw=None, ctype="application/json", ok=(200, 201)):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        headers = {"Authorization": self.auth, "Content-Type": ctype}
        if self.kibana:
            headers["kbn-xsrf"] = "true"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            if e.code in ok:
                return json.loads(text or "{}")
            return {"_error": e.code, "_body": text[:1500]}


def esql(es, query):
    res = es.call("POST", "/_query", {"query": query})
    if "_error" in res:
        return None, res["_body"]
    cols = [c["name"] for c in res["columns"]]
    return [dict(zip(cols, v)) for v in res["values"]], None


def install_integrations(kb):
    for pkg in ("azure", "aws", "o365"):
        res = kb.call("POST", f"/api/fleet/epm/packages/{pkg}", {"force": True})
        if "_error" in res:
            fail(f"installing the {pkg} integration: {res['_body'][:300]}")
        else:
            print(f"integration {pkg}: installed")


def load_decoys(es, rows):
    es.call("DELETE", f"/{decoy.ELASTIC_INDEX}")
    mapping = json.loads((ROOT / "decoys" / "elastic" / "decoy-assets-index.json").read_text(encoding="utf-8"))
    res = es.call("PUT", f"/{decoy.ELASTIC_INDEX}", mapping)
    if "_error" in res:
        fail(f"creating {decoy.ELASTIC_INDEX}: {res['_body']}")
    lines = []
    for row in rows:
        lines.append(json.dumps({"index": {"_index": decoy.ELASTIC_INDEX, "_id": f"{row[1]}:{row[0]}"}}))
        lines.append(json.dumps(dict(zip(decoy.LOOKUP_FIELDS, row))))
    res = es.call("POST", "/_bulk?refresh=true", raw=("\n".join(lines) + "\n").encode(), ctype="application/x-ndjson")
    if res.get("errors"):
        fail(f"loading the lookup index: {json.dumps(res)[:500]}")
    print(f"lookup index {decoy.ELASTIC_INDEX}: {len(rows)} decoys")


def send(es, records):
    for ds in DATASET.values():
        es.call("DELETE", f"/_data_stream/logs-{ds}-{NAMESPACE}")
    lines = []
    for src, r in records:
        body = {"o365audit": r} if src == "o365" else {"message": json.dumps(r)}  # what each input hands its pipeline
        lines.append(json.dumps({"create": {"_index": f"logs-{DATASET[src]}-{NAMESPACE}"}}))
        lines.append(json.dumps(body))
    res = es.call("POST", "/_bulk?refresh=true", raw=("\n".join(lines) + "\n").encode(), ctype="application/x-ndjson")
    bad = [i for i in res.get("items", []) if i["create"].get("status", 500) >= 300 or "failure_store" in i["create"]]
    if res.get("errors") or bad:
        fail(f"sending the records: {json.dumps(bad or res)[:800]}")
    for ds in DATASET.values():
        hits = es.call("POST", f"/logs-{ds}-{NAMESPACE}/_search?size=50", {"query": {"exists": {"field": "error.message"}}})
        for h in hits.get("hits", {}).get("hits", []):
            fail(f"{ds} pipeline error: {h['_source'].get('error', {}).get('message')}")
    print(f"records: {len(records)} sent through the integration pipelines")


def check_queries(es, expected):
    for path in sorted((ROOT / "decoys" / "elastic" / "esql").glob("*.esql")):
        rows, err = esql(es, path.read_text(encoding="utf-8"))
        if err:
            fail(f"{path.stem}: {err}")
            continue
        got = sorted(r.get("decoy.id") for r in rows)
        want = sorted(expected[path.stem])
        if got != want:
            fail(f"{path.stem}: returned decoys {got}, expected {want}: {json.dumps(rows, default=str)[:1200]}")
        else:
            print(f"ok   {path.stem}: {len(rows)} rows, decoys {got}")


def check_rules(es, kb, expected):
    ndjson = (ROOT / "decoys" / "deploy" / "elastic-rules.ndjson").read_bytes()
    rules = [json.loads(l) for l in ndjson.splitlines() if l.strip()]
    boundary = uuid.uuid4().hex
    form = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"decoys.ndjson\"\r\n"
            f"Content-Type: application/ndjson\r\n\r\n").encode() + ndjson + f"\r\n--{boundary}--\r\n".encode()
    res = kb.call("POST", "/api/detection_engine/rules/_import?overwrite=true", raw=form,
                  ctype=f"multipart/form-data; boundary={boundary}")
    if res.get("errors") or not res.get("success"):
        fail(f"rule import: {json.dumps(res)[:1500]}")
        return
    print(f"kibana: imported {res.get('success_count')} rules")
    ids = [r["rule_id"] for r in rules]
    started = time.time()
    # Imported rules keep enabled: true and run at once; re-enable to be sure each run starts after the data is in.
    kb.call("POST", "/api/detection_engine/rules/_bulk_action", {"action": "disable", "ids": [], "query": "alert.attributes.tags: \"Decoys\""})
    kb.call("POST", "/api/detection_engine/rules/_bulk_action", {"action": "enable", "query": "alert.attributes.tags: \"Decoys\""})
    status = {}
    for _ in range(60):
        time.sleep(10)
        for rid in ids:
            r = kb.call("GET", f"/api/detection_engine/rules?rule_id={rid}")
            ex = r.get("execution_summary", {}).get("last_execution", {})
            if ex.get("date") and dt.datetime.fromisoformat(ex["date"].replace("Z", "+00:00")).timestamp() > started:
                status[rid] = (r["name"], ex.get("status"), ex.get("message", ""))
        if len(status) == len(ids):
            break
    for rid in ids:
        name, st, msg = status.get(rid, (rid, "never ran", ""))
        if st != "succeeded":
            fail(f"rule {name}: {st} {msg[:600]}")
    es.call("POST", "/.alerts-security.alerts-default/_refresh")
    alerts = es.call("POST", "/.alerts-security.alerts-default/_search?ignore_unavailable=true", {
        "size": 0, "query": {"range": {"@timestamp": {"gte": dt.datetime.fromtimestamp(started, dt.timezone.utc).isoformat()}}},
        "aggs": {"r": {"terms": {"field": "kibana.alert.rule.rule_id", "size": 100}}}})
    fired = {b["key"]: b["doc_count"] for b in alerts.get("aggregations", {}).get("r", {}).get("buckets", [])}
    for r in rules:
        stem = next(s for s in expected if r["rule_id"] == str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://github.com/ThreatDefence/agentic-attack-detections/decoys/elastic/{s}")))
        if fired.get(r["rule_id"], 0) != len(expected[stem]):
            fail(f"rule {r['name']}: {fired.get(r['rule_id'], 0)} alerts, expected {len(expected[stem])}")
        else:
            print(f"ok   rule {r['name']}: succeeded, {fired[r['rule_id']]} alerts")
    kb.call("POST", "/api/detection_engine/rules/_bulk_action", {"action": "disable", "query": "alert.attributes.tags: \"Decoys\""})
    print("kibana: decoy rules disabled again")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--es", default="http://localhost:9200")
    ap.add_argument("--kibana", default="http://localhost:5601")
    ap.add_argument("--no-kibana", action="store_true", help="run the queries only: skip installing the integrations and importing the rules")
    args = ap.parse_args()
    pw = os.environ.get("ELASTIC_PASSWORD") or sys.exit("set ELASTIC_PASSWORD")
    es, kb = Api(args.es, pw), Api(args.kibana, pw, kibana=True)
    now = dt.datetime.now(dt.timezone.utc)
    rows, records, expected = S.cases(now)
    if not args.no_kibana:  # with --no-kibana the integrations must be installed already
        install_integrations(kb)
    load_decoys(es, rows)
    send(es, records)
    check_queries(es, expected)
    if not args.no_kibana:
        check_rules(es, kb, expected)
    print(f"\n{len(failures)} failures" if failures else "\nall decoy checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
