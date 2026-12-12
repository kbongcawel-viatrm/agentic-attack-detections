#!/usr/bin/env python3
"""Run the Splunk decoy searches in a real Splunk and check what they find.

    python3 decoys/tests/run_splunk.py --url https://localhost:8089 --hec https://localhost:8088

Needs a Splunk with TA-decoys installed (python3 decoys/build.py --package DIR writes DIR/TA-decoys.tgz), the admin
password in SPLUNK_PASSWORD and a HTTP Event Collector token in SPLUNK_HEC_TOKEN. The test:

1. Creates index decoys_test and points the decoys_indexes macro at it, so nothing else in the Splunk is read.
2. Fills the decoy_assets lookup with the test decoys, in the columns `decoy.py export --splunk` writes.
3. Sends the raw records of decoys/tests/siem_events.py under the sourcetypes the Microsoft Cloud Services, AWS and
   Microsoft 365 add-ons give them.
4. Runs every saved search of the app, with decoys_window widened to the test's own events, and checks each returns
   exactly the expected decoys: hits found, near misses left out. The macros are put back afterwards.

Exit status is non-zero on any failure.
"""
import argparse
import base64
import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "decoys"))
sys.path.insert(0, str(ROOT / "tools"))
import siem_events as S  # noqa: E402
import decoy  # noqa: E402
import build  # noqa: E402

APP = build.APP
INDEX = "decoys_test"
SOURCETYPE = {"signin": "mscs:azure:eventhub", "audit": "mscs:azure:eventhub", "activity": "mscs:azure:eventhub",
              "resource": "mscs:azure:eventhub", "cloudtrail": "aws:cloudtrail", "o365": "o365:management:activity"}
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
failures = []


def fail(msg):
    failures.append(msg)
    print("FAIL", msg)


class Splunk:
    def __init__(self, url, hec, password, token):
        self.url, self.hec, self.token = url.rstrip("/"), hec.rstrip("/"), token
        self.auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()

    def rest(self, path, data=None, method=None):
        body = urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
        req = urllib.request.Request(self.url + path + ("&" if "?" in path else "?") + "output_mode=json", data=body,
                                     headers={"Authorization": self.auth}, method=method)
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=300) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return {"_error": e.code, "_body": e.read().decode(errors="replace")[:800]}

    def send(self, events):
        payload = "".join(json.dumps(e) for e in events).encode()
        req = urllib.request.Request(self.hec + "/services/collector/event", data=payload,
                                     headers={"Authorization": f"Splunk {self.token}"})
        with urllib.request.urlopen(req, context=CTX, timeout=120) as r:
            r.read()

    def search(self, spl):
        """(results, errors). Runs in the app, so its macros and lookup apply."""
        if not spl.lstrip().startswith("|"):
            spl = "search " + spl
        job = self.rest(f"/servicesNS/admin/{APP}/search/jobs", {"search": spl, "earliest_time": "-24h", "latest_time": "+1h",
                                                                "exec_mode": "blocking", "max_count": 50000})
        if "_error" in job:
            return [], [job["_body"]]
        sid = job["sid"]
        info = self.rest(f"/servicesNS/admin/{APP}/search/jobs/{sid}")["entry"][0]["content"]
        msgs = [f"{m['type']}: {m['text']}" for m in info.get("messages", []) if m.get("type") in ("FATAL", "ERROR")]
        return self.rest(f"/servicesNS/admin/{APP}/search/jobs/{sid}/results?count=0").get("results", []), msgs


def saved_searches(conf):
    """{stanza: search} from a savedsearches.conf, with continued lines joined."""
    out, name, lines, cont = {}, None, [], False
    for line in conf.splitlines():
        if cont:
            lines.append(line.rstrip("\\").rstrip())
            cont = line.endswith("\\")
            if not cont:
                out[name] = "\n".join(lines)
        elif line.startswith("["):
            name = line[1:-1]
        elif line.startswith("search = "):
            lines, cont = [line[len("search = "):].rstrip("\\").rstrip()], line.endswith("\\")
            if not cont:
                out[name] = lines[0]
    return out


def set_macro(sp, name, definition):
    res = sp.rest(f"/servicesNS/nobody/{APP}/admin/macros/{name}", {"definition": definition})
    if "_error" in res:
        fail(f"setting macro {name}: {res['_body']}")


def macro(sp, name):
    return sp.rest(f"/servicesNS/nobody/{APP}/admin/macros/{name}")["entry"][0]["content"]["definition"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--url", default="https://localhost:8089")
    ap.add_argument("--hec", default="https://localhost:8088")
    args = ap.parse_args()
    sp = Splunk(args.url, args.hec, os.environ.get("SPLUNK_PASSWORD") or sys.exit("set SPLUNK_PASSWORD"),
                os.environ.get("SPLUNK_HEC_TOKEN") or sys.exit("set SPLUNK_HEC_TOKEN"))
    if "_error" in sp.rest(f"/services/apps/local/{APP}"):
        sys.exit(f"{APP} is not installed in this Splunk")
    now = dt.datetime.now(dt.timezone.utc)
    rows, records, expected = S.cases(now)

    # 1. A clean index of our own.
    if "_error" not in sp.rest(f"/services/data/indexes/{INDEX}"):
        sp.rest(f"/services/data/indexes/{INDEX}", method="DELETE")
        time.sleep(5)
    res = sp.rest("/services/data/indexes", {"name": INDEX})
    if "_error" in res:
        fail(f"creating index {INDEX}: {res['_body']}")
    saved = {m: macro(sp, m) for m in ("decoys_indexes", "decoys_window")}
    set_macro(sp, "decoys_indexes", f"index={INDEX}")
    set_macro(sp, "decoys_window", "_index_earliest=-24h")
    try:
        # 2. The lookup, written by a search so the test needs no file access to the Splunk host.
        csv = "\n".join([",".join(decoy.LOOKUP_FIELDS)] + [",".join(f'"{c}"' for c in r) for r in rows])
        _, err = sp.search(f'| makeresults format=csv data="{csv.replace(chr(34), chr(92) + chr(34))}" '
                           f'| table {" ".join(decoy.LOOKUP_FIELDS)} | outputlookup decoy_assets')
        if err:
            fail(f"filling decoy_assets: {err}")
        n, _ = sp.search("| inputlookup decoy_assets | stats count")
        print(f"lookup decoy_assets: {n[0]['count'] if n else 0} decoys")
        # 3. The records, stamped with their own time.
        events = []
        stamp = (now - dt.timedelta(minutes=5)).timestamp()  # siem_events.cases stamps every record five minutes ago
        for src, r in records:
            events.append({"time": stamp, "index": INDEX, "sourcetype": SOURCETYPE[src], "source": f"decoys-test:{src}", "event": r})
        sp.send(events)
        for _ in range(30):
            got, _ = sp.search(f"search index={INDEX} | stats count")
            if got and int(got[0]["count"]) >= len(events):
                break
            time.sleep(2)
        print(f"records: {len(events)} sent, {got[0]['count'] if got else 0} searchable")
        # 4. Every saved search.
        conf = (ROOT / "decoys" / "splunk" / APP / "default" / "savedsearches.conf").read_text(encoding="utf-8")
        names = [l[1:-1] for l in conf.splitlines() if l.startswith("[")]
        searches = saved_searches(conf)
        stems = {build.yaml.safe_load(p.read_text(encoding="utf-8"))["name"]: p.stem
                 for p in sorted((ROOT / "decoys" / "sentinel" / "analytics").glob("*.yaml"))}
        for name in names:
            stem = stems[name.removeprefix("Decoys - ")]
            res, err = sp.search(searches[name])  # the stanza's own text: | savedsearch refuses a disabled search
            if err:
                fail(f"{stem}: {err}")
                continue
            got = sorted(r.get("decoy_id") for r in res)
            want = sorted(expected[stem])
            if got != want:
                fail(f"{stem}: returned decoys {got}, expected {want}: {json.dumps(res)[:1200]}")
            else:
                print(f"ok   {stem}: {len(res)} rows, decoys {got}")
    finally:
        for m, d in saved.items():
            set_macro(sp, m, d)
    print(f"\n{len(failures)} failures" if failures else "\nall decoy checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
