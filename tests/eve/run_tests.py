#!/usr/bin/env python3
"""Test the eve.json hunts end to end: write packets, let Suricata turn them into eve.json with this repository's rules
loaded, run general/suricata-eve/eve_hunts.py over that file, and compare the findings with what each case expects.

Each case is one inside host (or one outside client for the probing hunt) doing one thing. A case passes when the hunt
returns that address exactly when it should. Needs scapy and suricata, like tests/suricata/run_tests.py.

  python3 tests/eve/run_tests.py
"""
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap

ROOT = Path(__file__).resolve().parents[2]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


suri = load(ROOT / "tests" / "suricata" / "run_tests.py", "suricata_tests")
hunts = load(ROOT / "general" / "suricata-eve" / "eve_hunts.py", "eve_hunts")
RESOLVER, T0 = "10.5.0.53", 1795000000.0
PACKETS, CASES = [], []          # (time, packet) and (hunt, address, expected, name)


def at(t):
    """An add() for suricata_tests.exchange that starts at time t and steps a millisecond a packet."""
    clock = [T0 + t]

    def add(p, from_client, wait=0.001):
        clock[0] += 0.001
        PACKETS.append((clock[0], Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / p))
    return add


def connect(t, src, dst, sport, port=443, sent=b"hello", back=b"ok"):
    suri.exchange(at(t), src, dst, sport, [(sent, back)], port=port)


def lookup(t, src, name, k, rcode=0):
    q = DNSQR(qname=name)
    PACKETS.append((T0 + t, Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=RESOLVER) / UDP(sport=20000 + k, dport=53) / DNS(id=k + 1, rd=1, qd=q)))
    PACKETS.append((T0 + t + 0.001, Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / IP(src=RESOLVER, dst=src) / UDP(sport=53, dport=20000 + k) / DNS(id=k + 1, qr=1, rd=1, ra=1, rcode=rcode, qd=q)))


def case(hunt, address, expected, name):
    CASES.append((hunt, address, expected, name))


def define():
    # ---- beacon
    for k in range(24):
        connect(k * 300 + (k * 7 % 10), "10.5.0.10", "203.0.113.50", 30000 + k)
    case("beacon", "10.5.0.10", True, "24 connections five minutes apart, with a few seconds of jitter")
    for k, minute in enumerate((1, 2, 3, 10, 24, 25, 26, 40, 41, 59, 60, 61, 62, 80, 81, 90, 98, 99, 100, 108, 112, 115, 116, 118)):
        connect(minute * 60, "10.5.0.11", "203.0.113.51", 30000 + k)
    case("beacon", "10.5.0.11", False, "near miss: 24 connections in bursts, as browsing looks")
    for k in range(10):
        connect(k * 300, "10.5.0.12", "203.0.113.52", 30000 + k)
    case("beacon", "10.5.0.12", False, "near miss: a steady rhythm, but only 10 connections")
    for k in range(24):
        connect(k * 5, "10.5.0.13", "203.0.113.53", 30000 + k)
    case("beacon", "10.5.0.13", False, "near miss: 24 connections five seconds apart, a busy client and not a timer")
    for k in range(24):
        connect(k * 300, "10.5.0.14", "10.5.9.9", 30000 + k)
    case("beacon", "10.5.0.14", False, "near miss: a steady rhythm to an inside address")

    # ---- upload after an alert. The alert is the lookup of an out-of-band testing domain (sid 3801050).
    big, small = b"A" * 300_000, b"A" * 10_000
    lookup(1000, "10.5.0.20", "abc123.oast.fun", 1)
    connect(1060, "10.5.0.20", "198.51.100.70", 31000, sent=big)
    case("upload", "10.5.0.20", True, "300 KB to a new outside address a minute after an alert")
    connect(900, "10.5.0.21", "198.51.100.71", 31000)
    lookup(1000, "10.5.0.21", "abc124.oast.fun", 2)
    connect(1060, "10.5.0.21", "198.51.100.71", 31001, sent=big)
    case("upload", "10.5.0.21", False, "near miss: the upload goes to an address the host used before the alert")
    connect(1060, "10.5.0.22", "198.51.100.72", 31000, sent=big)
    case("upload", "10.5.0.22", False, "near miss: an upload with no alert before it")
    lookup(1000, "10.5.0.23", "abc125.oast.fun", 3)
    connect(1000 + 7200, "10.5.0.23", "198.51.100.73", 31000, sent=big)
    case("upload", "10.5.0.23", False, "near miss: the upload comes two hours after the alert")
    lookup(1000, "10.5.0.24", "abc126.oast.fun", 4)
    connect(1060, "10.5.0.24", "198.51.100.74", 31000, sent=small)
    case("upload", "10.5.0.24", False, "near miss: 10 KB after an alert")
    connect(940, "10.5.0.25", "198.51.100.75", 31000, sent=big)
    lookup(1000, "10.5.0.25", "abc127.oast.fun", 5)
    case("upload", "10.5.0.25", False, "near miss: the upload came before the alert")

    # ---- many names under one parent
    for k in range(60):
        lookup(2000 + k, "10.5.0.30", f"d{k:03d}a9f3c1.exfil-example.net", 100 + k, rcode=3)
    case("subdomains", "10.5.0.30", True, "60 different names under one parent domain")
    for k in range(60):
        lookup(2000 + k, "10.5.0.31", f"{('www', 'api', 'cdn', 'img', 'mail')[k % 5]}.shop-example.net", 200 + k)
    case("subdomains", "10.5.0.31", False, "near miss: 60 lookups of the same five names")
    for k in range(40):
        lookup(2000 + k, "10.5.0.32", f"h{k:03d}.cdn-example.net", 300 + k)
    case("subdomains", "10.5.0.32", False, "near miss: 40 different names")
    for k in range(60):
        lookup(2000 + k, "10.5.0.33", f"www.site{k:03d}-example.net", 400 + k)
    case("subdomains", "10.5.0.33", False, "near miss: 60 names, each under a parent of its own")

    # ---- web probing
    missing, found = suri.ok("no", "404 Not Found"), suri.ok("yes")
    for client, paths, answer in (("198.51.100.90", [f"/guess{k}" for k in range(80)], missing), ("198.51.100.91", [f"/missing{k % 5}.png" for k in range(80)], missing),
                                  ("198.51.100.92", [f"/page{k}" for k in range(80)], found)):
        suri.exchange(at(3000), client, "10.5.0.40", 32000, [(suri.get(p, host="shop.example.test"), answer) for p in paths])
    case("probing", "198.51.100.90", True, "80 different paths, all not found")
    case("probing", "198.51.100.91", False, "near miss: 80 requests for the same five missing files")
    case("probing", "198.51.100.92", False, "near miss: 80 different pages that exist")


def main():
    if not shutil.which("suricata"):
        sys.exit("suricata is not on the PATH")
    work = Path(tempfile.mkdtemp(prefix="td-eve-"))
    define()
    PACKETS.sort(key=lambda x: x[0])
    for t, p in PACKETS:
        p.time = t
    wrpcap(str(work / "cases.pcap"), [p for _, p in PACKETS])
    files = [p for p in sorted(ROOT.glob("*/**/suricata/*.rules")) if p.parent != ROOT / "feeds" / "suricata"]
    (work / "all.rules").write_text("\n".join(p.read_text(encoding="utf-8") for p in files), encoding="utf-8")
    r = subprocess.run(["suricata", "-r", str(work / "cases.pcap"), "-S", str(work / "all.rules"), "-l", str(work), "-k", "none", "--init-errors-fatal",
                        "--set", "vars.address-groups.HOME_NET=[10.0.0.0/8]", "--runmode", "single", "--set", "unix-command.enabled=no"], capture_output=True, text=True)
    if r.returncode or not (work / "eve.json").exists():
        sys.exit("suricata failed or wrote no eve.json:\n" + r.stdout[-2000:] + r.stderr[-2000:])
    kinds = {}
    for line in (work / "eve.json").read_text(encoding="utf-8").splitlines():
        kind = json.loads(line).get("event_type")
        kinds[kind] = kinds.get(kind, 0) + 1
    missing = [k for k in ("flow", "alert", "dns", "http") if not kinds.get(k)]
    if missing:
        sys.exit(f"eve.json has no {', '.join(missing)} events: the hunts need them (it has {kinds})")
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        hunts.main(["--json", "--upload-min-bytes", "200000", str(work / "eve.json")])
    found = [json.loads(line) for line in out.getvalue().splitlines()]
    hit = {(f["hunt"], f.get("host") or f.get("client")) for f in found}
    failed = 0
    for hunt, address, expected, name in CASES:
        if ((hunt, address) in hit) != expected:
            failed += 1
            print(f"FAIL {hunt}: {name}: expected {'a finding' if expected else 'nothing'} for {address}")
    extra = hit - {(h, a) for h, a, _, _ in CASES}
    if extra:
        failed += 1
        print(f"FAIL findings no case asked for: {sorted(extra)}")
    print(f"{len(CASES)} cases over {sum(kinds.values())} eve.json events ({kinds.get('flow')} flow, {kinds.get('dns')} dns, {kinds.get('http')} http, {kinds.get('alert')} alert), "
          f"{len(found)} findings, {failed} failed")
    shutil.rmtree(work, ignore_errors=True)
    if failed:
        sys.exit(1)
    print("PASS")


if __name__ == "__main__":
    main()
