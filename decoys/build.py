#!/usr/bin/env python3
"""Build the decoy rules for Microsoft Sentinel, Splunk, Elastic and OpenSearch with ElastAlert.

    python3 decoys/build.py                     # write the files below
    python3 decoys/build.py --check             # fail if any of them is not what this script writes
    python3 decoys/build.py --package DIR       # also write DIR/TA-decoys.tgz, the Splunk app ready to install

decoys/deploy/sentinel.json is the analytics rules and hunting queries for the decoys, as one ARM template.
decoys/splunk/TA-decoys/default/savedsearches.conf and app.conf make the Splunk app, from decoys/splunk/searches/*.spl.
decoys/deploy/elastic-rules.ndjson is the Kibana Security rules, from decoys/elastic/esql/*.esql, for one import.
The ElastAlert rule templates in decoys/elastalert/rules/*.json and the default settings in decoys/elastalert/settings.json
go into decoys/decoy.py itself, between its ELASTALERT TEMPLATES markers, because ElastAlert has no lookup join:
`decoy.py export --elastalert` writes each tenant's decoys into the rules, and decoy.py must stay one file.
Each Splunk search, ES|QL query and ElastAlert template has the stem of its Sentinel rule, and takes its name,
description, severity and ATT&CK techniques from it, so the four stay one set. A Sentinel rule without all three
fails the build, and so the --check in CI.

Reads decoys/sentinel/analytics/*.yaml and decoys/sentinel/hunting/*.kql and uses the same conversion as
tools/build_sentinel.py. The template carries no watchlist: decoys/decoy.py fills DECOY_ASSETS in each tenant with that
tenant's own decoys, and a redeployment must not overwrite it. The rules read the watchlist with column_ifexists, so they
deploy before the first row exists. They start enabled, because a touch on a decoy needs no baseline.
"""
import argparse
import json
import re
import sys
import uuid
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import attack  # noqa: E402
import build_sentinel as bs  # noqa: E402

SOURCE = bs.ROOT / "decoys" / "sentinel"
OUT = bs.ROOT / "decoys" / "deploy" / "sentinel.json"
SPLUNK = bs.ROOT / "decoys" / "splunk"
APP = "TA-decoys"
ELASTIC = bs.ROOT / "decoys" / "elastic"
ELASTIC_OUT = bs.ROOT / "decoys" / "deploy" / "elastic-rules.ndjson"
ELASTALERT = bs.ROOT / "decoys" / "elastalert"
DECOY_PY = bs.ROOT / "decoys" / "decoy.py"
BEGIN = "# BEGIN ELASTALERT TEMPLATES."
END = "# END ELASTALERT TEMPLATES"
SPLUNK_SEVERITY = {"Informational": 2, "Low": 3, "Medium": 4, "High": 5}
KIBANA_SEVERITY = {"Informational": ("low", 21), "Low": ("low", 21), "Medium": ("medium", 47), "High": ("high", 73)}
HEADER = (f"# Decoy searches for Splunk. Built by decoys/build.py from {bs.REPO} (decoys/).\n"
          "# Do not edit here: change decoys/splunk/searches/ or the Sentinel rule it is named after, and rebuild.\n")


def build():
    rules = [bs.analytics_rule(p, "decoys") for p in sorted((SOURCE / "analytics").glob("*.yaml"))]
    hunts = [h for p in sorted((SOURCE / "hunting").glob("*.kql")) for h in bs.hunting_queries(p, "decoys")]
    for rule in rules:
        d = rule["properties"]
        missing = [t for t in d["techniques"] if not bs.TECHNIQUE_TACTICS.get(t, set()) & set(d["tactics"])]
        if missing:
            raise SystemExit(f"{rule['_source']}: no tactic listed for {', '.join(missing)}")
    clean = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rules + hunts]
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "metadata": {
            "title": "Decoy rules",
            "description": f"Analytics rules ({len(rules)}) and hunting queries ({len(hunts)}) that match the DECOY_ASSETS "
                           f"watchlist filled by decoys/decoy.py. Built by decoys/build.py from {bs.REPO}",
        },
        "parameters": {
            "workspace": {"type": "string", "metadata": {
                "description": "Name of the Log Analytics workspace with Microsoft Sentinel on. It must be in the resource group you deploy to."}},
            "enableRules": {"type": "bool", "defaultValue": True, "metadata": {
                "description": "Start the analytics rules enabled. On by default: a touch on a decoy needs no baseline."}},
        },
        "resources": clean,
        "outputs": {
            "analyticsRules": {"type": "int", "value": len(rules)},
            "huntingQueries": {"type": "int", "value": len(hunts)},
        },
    }


def sentinel_rules():
    """[(stem, rule)] for every decoy analytics rule."""
    return [(p.stem, yaml.safe_load(p.read_text(encoding="utf-8"))) for p in sorted((SOURCE / "analytics").glob("*.yaml"))]


def port(folder, suffix, stems):
    found = {p.stem: p.read_text(encoding="utf-8").strip() for p in sorted(folder.glob(f"*{suffix}"))}
    if set(found) != set(stems):
        raise SystemExit(f"{folder.relative_to(bs.ROOT)}: missing {sorted(set(stems) - set(found))}, "
                         f"no Sentinel rule for {sorted(set(found) - set(stems))}")
    return found


def version():
    return re.search(r"^## (\d+\.\d+\.\d+)", (bs.ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M).group(1)


def conf_value(text):
    """A multi-line conf value: each line but the last ends in a backslash."""
    return " \\\n".join(line.rstrip() for line in text.splitlines() if line.strip())


def splunk_files():
    """{path inside the app: text} for the built files."""
    rules = sentinel_rules()
    searches = port(SPLUNK / "searches", ".spl", [s for s, _ in rules])
    out = [HEADER, "# Every search runs every 15 minutes over the events indexed in the 15 minutes before (see decoys_window),\n"
           "# whenever they happened. They ship enabled, because a touch on a decoy needs no baseline: an empty\n"
           "# decoy_assets lookup keeps them silent. Results go to Triggered Alerts and to the summary index, and in\n"
           "# Splunk Enterprise Security every search is a correlation search that raises a notable.\n"]
    for stem, d in rules:
        name = f"Decoys - {d['name']}"
        techniques = list(d.get("relevantTechniques", []))
        out.append(f"""
[{name}]
description = {" ".join(d["description"].split())}
search = {conf_value(searches[stem])} \\
| eval decoy_rule="{d["name"]}", aad_framework="decoys", aad_rule="{name}"
dispatch.earliest_time = -{"6h" if d.get("queryPeriod") == "6h" else "2h"}
dispatch.latest_time = now
cron_schedule = */15 * * * *
enableSched = 1
disabled = 0
alert.digest_mode = 0
alert.severity = {SPLUNK_SEVERITY[d["severity"]]}
counttype = number of events
relation = greater than
quantity = 0
alert.track = 1
action.logevent = 1
action.logevent.param.index = summary
action.logevent.param.sourcetype = decoys:result
action.logevent.param.source = {name}
action.logevent.param.event = search_name="$name$" aad_framework="decoys" aad_rule="{name}" decoy_id="$result.decoy_id$" chain_id="$result.chain_id$"
action.correlationsearch.annotations = {json.dumps({"mitre_attack": techniques})}
action.correlationsearch.enabled = 1
action.correlationsearch.label = {name}
action.correlationsearch.detection_type = ebd
""")
    ver = version()
    major, minor, patch = (int(x) for x in ver.split("."))
    app = f"""{HEADER}
[install]
is_configured = 0
build = {major * 1000 + minor * 10 + patch}

[ui]
is_visible = 0
label = Decoys

[launcher]
author = Agentic Attack Detections contributors
description = Searches that alert on any touch of the honey users, applications, documents, AWS keys and decoy Azure resources planted by decoy.py.
version = {ver}

[package]
id = {APP}
check_for_updates = 0

[id]
name = {APP}
version = {ver}
"""
    return {"default/savedsearches.conf": "".join(out), "default/app.conf": app}


def elastic_rules():
    """The Kibana rule objects, one per decoy rule."""
    out = []
    rules = sentinel_rules()
    queries = port(ELASTIC / "esql", ".esql", [s for s, _ in rules])
    for stem, d in rules:
        severity, risk = KIBANA_SEVERITY[d["severity"]]
        preferred = [re.sub(r"(?<!^)(?=[A-Z])", "-", t).lower() for t in d.get("tactics", [])]
        out.append({
            "rule_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{bs.REPO}/decoys/elastic/{stem}")),
            "name": f"Decoys - {d['name']}", "description": " ".join(d["description"].split()),
            "type": "esql", "language": "esql", "query": queries[stem],
            "from": "now-6h", "interval": "15m", "max_signals": 100, "enabled": True,
            "severity": severity, "risk_score": risk, "author": ["Agentic Attack Detections contributors"], "license": "MIT",
            "tags": ["Decoys", "Use Case: Threat Detection", "Data Source: Azure" if "aws" not in stem else "Data Source: AWS"],
            "references": [f"{bs.REPO}/tree/main/decoys"],
            "threat": attack.elastic_threat(d.get("relevantTechniques", []), preferred),
            "note": "Matches the decoy-assets lookup index that `decoy.py export --elastic` fills. See decoys/README.md.",
            "version": 1,
        })
    return out


def public(d):
    """The keys of a template or settings file without its notes (keys that start with an underscore)."""
    return {k: v for k, v in d.items() if not k.startswith("_")}


def elastalert_templates():
    """The ElastAlert templates with each Sentinel rule's name, description, severity and techniques, and the default
    settings: what decoy.py's ELASTALERT holds."""
    rules = sentinel_rules()
    found = port(ELASTALERT / "rules", ".json", [s for s, _ in rules])
    settings = public(json.loads((ELASTALERT / "settings.json").read_text(encoding="utf-8")))
    out = {}
    for stem, d in rules:
        t = public(json.loads(found[stem]))
        for source in t["sources"]:
            if source not in settings["indexes"]:
                raise SystemExit(f"decoys/elastalert/rules/{stem}.json: no index for source {source} in settings.json")
        names = [c[0] for c in walk(t["where"])] + [x["field"] for x in t["decoys"]] + [t["query_key"]]
        if t.get("planter") == "not_planter":
            names.append("caller")
        missing = sorted(set(names) - set(settings["fields"]))
        if missing:
            raise SystemExit(f"decoys/elastalert/rules/{stem}.json: settings.json names no field for {', '.join(missing)}")
        out[stem] = {**t, "name": d["name"], "description": " ".join(d["description"].split()), "severity": d["severity"],
                     "techniques": list(d.get("relevantTechniques", []))}
    return {"settings": settings, "rules": out}


def walk(conditions):
    """The field-and-values lists of every is, starts and contains condition."""
    for c in conditions:
        (op, arg), = c.items()
        if op in ("is", "starts", "contains"):
            yield arg
        elif op == "not":
            yield from walk([arg])
        elif op in ("or", "and"):
            yield from walk(arg)
        elif op == "exists":
            yield [arg]


def decoy_py():
    """decoys/decoy.py with the ElastAlert templates written in."""
    text = DECOY_PY.read_text(encoding="utf-8")
    start, end = text.index(BEGIN), text.index(END)
    line_end = text.index("\n", start) + 1
    body = json.dumps(elastalert_templates(), indent=1, ensure_ascii=False, sort_keys=True)
    if '"""' in body:
        raise SystemExit("an ElastAlert template holds three double quotes, which cannot go in decoy.py")
    return text[:line_end] + f'ELASTALERT = json.loads(r"""\n{body}\n""")\n' + text[end:]


def outputs():
    """{path: text} of every file this script writes."""
    files = {OUT: json.dumps(build(), indent=2, ensure_ascii=False) + "\n",
             ELASTIC_OUT: "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in elastic_rules()),
             DECOY_PY: decoy_py()}
    for name, text in splunk_files().items():
        files[SPLUNK / APP / name] = text
    return files


def app_files():
    """{path inside the app: text} for the whole Splunk app, built and hand-written files together."""
    root = SPLUNK / APP
    files = {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8") for p in sorted(root.rglob("*")) if p.is_file()}
    files.update(splunk_files())
    return files


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if a built file is not what this script writes")
    ap.add_argument("--package", metavar="DIR", help="also write DIR/TA-decoys.tgz")
    args = ap.parse_args()
    stale = []
    for path, text in outputs().items():
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(path.relative_to(bs.ROOT).as_posix())
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.relative_to(bs.ROOT)}")
    if stale:
        raise SystemExit(f"out of date, run python3 decoys/build.py: {', '.join(stale)}")
    if args.package:
        from build_release import write_splunk_tgz
        out = Path(args.package)
        out.mkdir(parents=True, exist_ok=True)
        write_splunk_tgz(out / f"{APP}.tgz", app_files(), APP)
        print(f"wrote {out / (APP + '.tgz')}")


if __name__ == "__main__":
    main()
