#!/usr/bin/env python3
"""Run the ElastAlert decoy rules against a real OpenSearch and check what they find.

    python3 decoys/tests/run_elastalert.py --opensearch http://localhost:9200

Needs OpenSearch 2.x with the security plugin off (as in CI) and Docker, to run ElastAlert 2 from its published image.
The test:

1. Sends the raw records of decoys/tests/siem_events.py to OpenSearch, one index per source, with dynamic mapping and
   the record's own time as @timestamp: the records as the sources write them, which is what the default settings in
   decoys/elastalert/settings.json read. Only the index names are changed, through a settings file, so the
   --elastalert-settings path is tested too.
2. Writes the rules with `decoy.py export --elastalert` for the test decoys, the same rows the Splunk and Elastic tests
   load into their lookups.
3. Runs ElastAlert's elastalert-test-rule on every rule, which checks it against ElastAlert's schema and runs its query,
   and checks that the rules of the expected decoys match and no other rule does: hits found, near misses left out.
4. Runs the ElastAlert daemon over the same hour with every rule loaded and the debug alerter, and checks that it
   writes one alert to its writeback index for each expected decoy and rule.

Exit status is non-zero on any failure.
"""
import argparse
import collections
import datetime as dt
import json
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "decoys"))
import siem_events as S  # noqa: E402
import decoy  # noqa: E402

PREFIX = "decoystest-"
SOURCES = ("signin", "audit", "resource", "activity", "cloudtrail", "o365")
WRITEBACK = "decoystest-elastalert"
failures = []


def fail(msg):
    failures.append(msg)
    print("FAIL", msg)


def call(url, method="GET", body=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return {"_error": e.code, "_body": e.read().decode(errors="replace")[:1500]}


def record_time(r):
    """The record's own time, to the second: Azure's time, CloudTrail's eventTime or Microsoft 365's CreationTime."""
    return (r.get("time") or r.get("eventTime") or r["CreationTime"])[:19] + "Z"


def send(url, records):
    for src in SOURCES:
        call(f"{url}/{PREFIX}{src}", "DELETE")
    for name in ("", "_status", "_silence", "_error", "_past"):
        call(f"{url}/{WRITEBACK}{name}", "DELETE")
    lines = []
    for src, r in records:
        lines.append(json.dumps({"index": {"_index": PREFIX + src}}))
        lines.append(json.dumps({**r, "@timestamp": record_time(r)}))
    res = call(f"{url}/_bulk?refresh=true", "POST", raw=("\n".join(lines) + "\n").encode(), ctype="application/x-ndjson")
    bad = [i for i in res.get("items", []) if i["index"].get("status", 500) >= 300]
    if res.get("_error") or res.get("errors") or bad:
        fail(f"sending the records: {json.dumps(bad or res)[:1500]}")
    print(f"records: {len(records)} sent to {PREFIX}* with dynamic mapping")


def elastalert(image, url, folder, script):
    """Run a shell script in the ElastAlert image, with the rules and config at /work."""
    return subprocess.run(["docker", "run", "--rm", "--network", "host", "-v", f"{folder}:/work", "--entrypoint", "sh", image, "-c", script],
                          capture_output=True, text=True, timeout=1800)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--opensearch", default="http://localhost:9200")
    ap.add_argument("--image", default="jertel/elastalert2:2.32.0", help="ElastAlert 2 image")
    args = ap.parse_args()
    url = args.opensearch.rstrip("/")
    info = call(url)
    if "_error" in info or info.get("version", {}).get("distribution") != "opensearch":
        sys.exit(f"no OpenSearch at {url}: {json.dumps(info)[:300]}")
    print(f"opensearch {info['version']['number']}")

    now = dt.datetime.now(dt.timezone.utc)
    rows, records, expected = S.cases(now)
    send(url, records)

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        work.chmod(0o777)
        settings = work / "settings.json"
        settings.write_text(json.dumps({"indexes": {s: PREFIX + s for s in SOURCES}}), encoding="utf-8")
        rules, _ = decoy.write_elastalert(work / "rules", rows, decoy.elastalert_settings(settings))
        print(f"rules: {len(rules)} written by export --elastalert")
        want = {f"{stem}|{d}" for stem, ids in expected.items() for d in ids}
        parsed = urllib.parse.urlparse(url)
        host, port = parsed.hostname, parsed.port or 9200
        (work / "config.yaml").write_text(
            f"rules_folder: /work/rules\nrun_every:\n  minutes: 1\nbuffer_time:\n  hours: 2\nes_host: {host}\nes_port: {port}\n"
            f"writeback_index: {WRITEBACK}\nalert_time_limit:\n  days: 1\n", encoding="utf-8")
        for p in (work / "rules").iterdir():
            p.chmod(0o644)

        # 1. every rule through elastalert-test-rule: schema and query
        script = "cd /work; for f in rules/*.yaml; do echo \"=== $f\"; elastalert-test-rule --config config.yaml --days 1 --formatted-output \"$f\" 2>&1; done"
        out = elastalert(args.image, url, work, script)
        got = set()
        for chunk in out.stdout.split("=== ")[1:]:
            name, _, text = chunk.partition("\n")
            stem_id = Path(name).stem[len("decoys-"):]
            rule = rules[Path(name).name]
            key = f"{stem_id[:-len(rule['decoy_id']) - 1]}|{rule['decoy_id']}"
            res = next((json.loads(l) for l in reversed(text.splitlines()) if l.startswith("{")), None)
            # With no hits the result holds only the status ElastAlert would write back.
            hits = (res or {}).get("hits", (res or {}).get("writeback", {}).get("elastalert_status", {}).get("hits"))
            if hits is None:
                fail(f"{name}: elastalert-test-rule gave no result: {text[-1500:]}")
                continue
            if hits:
                got.add(key)
            print(f"{'ok  ' if (hits > 0) == (key in want) else 'FAIL'} {name}: {hits} hits")
        if out.returncode != 0 and not got:
            fail(f"elastalert-test-rule: {out.stderr[-1500:]}")
        for key in sorted(set(want) | got):
            if (key in want) != (key in got):
                fail(f"{key}: {'no hits, expected an alert' if key in want else 'hits, expected none'}")

        # 2. the daemon over the same window, every rule loaded, alerts to the writeback index
        start = (now - dt.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S")
        end = (now + dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S")
        daemon = elastalert(args.image, url, work, f"cd /work && elastalert-create-index --config config.yaml >/dev/null 2>&1; "
                                                  f"timeout 180 elastalert --config config.yaml --start {start} --end {end} --verbose 2>&1 | tail -60")
        call(f"{url}/{WRITEBACK}/_refresh", "POST")
        res = call(f"{url}/{WRITEBACK}/_search?size=200", "POST", {"query": {"exists": {"field": "alert_info"}}})
        sent = collections.Counter()
        for h in res.get("hits", {}).get("hits", []):
            src = h["_source"]
            m = src.get("match_body", {})
            sent[f"{src['rule_name']}"] += 1
            # include_rule_params_in_matches puts each rule parameter in the match as rule_param_<name>.
            if not m.get("rule_param_decoy_id") or not m.get("rule_param_chain_id"):
                fail(f"alert of {src['rule_name']} lacks decoy_id or chain_id: {json.dumps(m)[:400]}")
        want_names = {rules[n]["name"] for n in rules if f"{Path(n).stem[len('decoys-'):-len(rules[n]['decoy_id']) - 1]}|{rules[n]['decoy_id']}" in want}
        for name in sorted(want_names | set(sent)):
            if name in want_names and not sent[name]:
                fail(f"daemon: no alert from {name}")
            elif name not in want_names:
                fail(f"daemon: {sent[name]} alerts from {name}, expected none")
            else:
                print(f"ok   daemon: {sent[name]} alert(s) from {name}")
        if not sent:
            print(daemon.stdout[-3000:])

    print(f"\n{len(failures)} failures" if failures else "\nall ElastAlert decoy checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
