#!/usr/bin/env python3
"""Measure how much each rule fires on benign traffic and logs: the noise figure.

Every hand-written Suricata rule is replayed over the benign network captures in
`tests/benign/network/`, and every Sigma rule is run over the benign event logs
in `tests/benign/events/`. The result is, per rule, how many benign hits it
produced. A rule that fires on benign traffic is noise; the expected figure is
zero for every rule. `tests/benign/allow.yml` lists the few rules that are
allowed to fire, each with a ceiling and a reason, so a deliberate broad rule
does not fail the run and any new noise is caught.

    python3 tools/noise_check.py          # run the check, rewrite the report, fail on unexpected noise
    python3 tools/noise_check.py --check   # also fail unless lab/noise/noise-figure.md is the committed, regenerated report

Each capture is judged under a realistic HOME_NET so direction-sensitive rules
are not confused: a `<capture>.home-net` file next to the pcap gives the value
(for example `172.17.0.3/32` when the capture is a visitor browsing a home web
server), and a capture with no sidecar runs with HOME_NET=any. `suricata` must
be on PATH.
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENIGN = ROOT / "tests" / "benign"
REPORT = ROOT / "lab" / "noise" / "noise-figure.md"

sys.path.insert(0, str(ROOT / "tests" / "sigma"))
import run_tests as S  # noqa: E402  (the Sigma evaluator, reused)

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


def load_allow():
    """{'suricata': {sid: {'max': n, 'reason': str}}, 'sigma': {stem: {...}}}."""
    path = BENIGN / "allow.yml"
    if not path.exists():
        return {"suricata": {}, "sigma": {}}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = {"suricata": {}, "sigma": {}}
    for kind in out:
        for key, spec in (data.get(kind) or {}).items():
            out[kind][str(key)] = {"max": int(spec.get("max", 0)), "reason": spec.get("reason", "")}
    return out


def sigma_rules():
    """The shipped detection rules (frameworks, behaviors, general), by stem; retired rules are left out."""
    folders = sorted(ROOT.glob("frameworks/*/sigma")) + [ROOT / "behaviors" / "sigma", ROOT / "general" / "sigma"]
    rules = {}
    for d in folders:
        for path in sorted(d.rglob("*.yml")):
            rule = S.load_rule(path)
            if rule is not None:
                rules[path.relative_to(ROOT).as_posix()] = rule
    return rules


def benign_events():
    events = []
    for f in sorted((BENIGN / "events").glob("*.jsonl")):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                events.append((f.name, n, json.loads(line)))
    return events


def run_sigma():
    """rel_path -> (count, [where]) for every rule that matched a benign event."""
    rules, events = sigma_rules(), benign_events()
    hits = {}
    for rel, rule in rules.items():
        where = [f"{fn}:{n}" for fn, n, ev in events if S.rule_matches(rule, ev)]
        if where:
            hits[rel] = where
    return len(rules), len(events), hits


def run_suricata():
    """sid -> (count, signature) for every SID that fired on the benign captures, and the pcap list."""
    pcaps = sorted((BENIGN / "network").glob("*.pcap"))
    datasets = ROOT / "feeds" / "suricata"
    files = [p for p in sorted(ROOT.glob("*/**/suricata/*.rules")) if p.parent != datasets]
    work = Path(tempfile.mkdtemp(prefix="td-noise-"))
    allrules = work / "all.rules"
    allrules.write_text("\n".join(p.read_text(encoding="utf-8") for p in files), encoding="utf-8")
    counts, sig = {}, {}
    for pcap in pcaps:
        out = work / pcap.stem
        out.mkdir()
        sidecar = pcap.with_suffix(pcap.suffix + ".home-net")
        home_net = sidecar.read_text(encoding="utf-8").strip() if sidecar.exists() else "any"
        cmd = ["suricata", "-r", str(pcap), "-S", str(allrules), "-l", str(out), "-k", "none",
               "--runmode", "single", "--init-errors-fatal",
               "--set", f"vars.address-groups.HOME_NET={home_net}", "--set", "unix-command.enabled=no"]
        if home_net == "any":
            cmd += ["--set", "vars.address-groups.EXTERNAL_NET=any"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        eve = out / "eve.json"
        if r.returncode != 0 and not eve.exists():
            sys.exit(f"suricata failed on {pcap.name}:\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
        for line in eve.read_text(encoding="utf-8").splitlines() if eve.exists() else []:
            e = json.loads(line)
            if e.get("event_type") == "alert":
                s = e["alert"]["signature_id"]
                counts[s] = counts.get(s, 0) + 1
                sig[s] = e["alert"]["signature"]
    return [p.name for p in pcaps], counts, sig


def render(n_rules, n_events, sigma_hits, pcaps, suri_counts, suri_sig, allow):
    lines = ["# Benign noise figure", "",
             "How often each rule fires on benign traffic and logs. Regenerated by `tools/noise_check.py`; "
             "do not edit by hand. The figure is zero for every rule unless listed below. Allowances live in "
             "`tests/benign/allow.yml`.", "",
             "## Corpus", "",
             f"- Network: {', '.join(pcaps) or 'none'} (replayed through every hand-written Suricata rule, each under its realistic HOME_NET).",
             f"- Logs: {n_events} benign events across {len(list((BENIGN / 'events').glob('*.jsonl')))} files, "
             f"run through {n_rules} Sigma rules.", ""]

    lines += ["## Suricata hits on benign network traffic", ""]
    rows = sorted(suri_counts.items())
    if rows:
        lines += ["| SID | Hits | Allowed | Signature |", "|---|---|---|---|"]
        for sid, n in rows:
            a = allow["suricata"].get(str(sid), {}).get("max", 0)
            lines.append(f"| {sid} | {n} | {a} | {suri_sig.get(sid, '')[:80]} |")
    else:
        lines.append("No Suricata rule fired on the benign captures.")
    lines.append("")

    lines += ["## Sigma matches on benign logs", ""]
    if sigma_hits:
        lines += ["| Rule | Hits | Allowed | Where |", "|---|---|---|---|"]
        for rel, where in sorted(sigma_hits.items()):
            stem = Path(rel).stem
            a = allow["sigma"].get(stem, {}).get("max", 0)
            lines.append(f"| {rel} | {len(where)} | {a} | {', '.join(where[:4])} |")
    else:
        lines.append("No Sigma rule matched a benign event.")
    lines.append("")
    return "\n".join(lines) + "\n"


def main():
    check = "--check" in sys.argv[1:]
    if yaml is None:
        sys.exit("noise_check needs PyYAML (pip install -r tools/requirements.txt)")
    allow = load_allow()
    n_rules, n_events, sigma_hits = run_sigma()
    pcaps, suri_counts, suri_sig = run_suricata()
    report = render(n_rules, n_events, sigma_hits, pcaps, suri_counts, suri_sig, allow)

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    if check:
        current = REPORT.read_text(encoding="utf-8") if REPORT.exists() else ""
        if current != report:
            REPORT.write_text(report, encoding="utf-8")
            sys.exit(f"{REPORT.relative_to(ROOT).as_posix()} was out of date; it has been rewritten. Commit it.")
    else:
        REPORT.write_text(report, encoding="utf-8")

    failures = []
    for sid, n in suri_counts.items():
        a = allow["suricata"].get(str(sid), {})
        if n > a.get("max", 0):
            failures.append(f"Suricata {sid} fired {n}x on benign traffic (allowed {a.get('max', 0)})")
    for rel, where in sigma_hits.items():
        stem = Path(rel).stem
        a = allow["sigma"].get(stem, {})
        if len(where) > a.get("max", 0):
            failures.append(f"Sigma {rel} matched {len(where)} benign event(s) (allowed {a.get('max', 0)}): {', '.join(where[:4])}")

    print(f"Noise check: {n_rules} Sigma rules over {n_events} benign events, "
          f"{len(pcaps)} benign capture(s) through Suricata.")
    if failures:
        for f in failures:
            print("NOISE", f)
        sys.exit(f"{len(failures)} rule(s) fired on benign data")
    print("No unexpected noise. Report:", REPORT.relative_to(ROOT).as_posix())


if __name__ == "__main__":
    main()
