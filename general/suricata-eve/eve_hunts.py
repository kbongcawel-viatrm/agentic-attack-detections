#!/usr/bin/env python3
"""Hunts over Suricata's own log (eve.json) for behaviour a rule cannot count: it needs hours of history, or distinct values.

  beacon      one inside host connecting to one outside address and port at a steady interval
  upload      a large upload from an inside host to an outside address it had not used before, soon after a rule alerted on that host
  subdomains  one inside host looking up many different names under one parent domain
  probing     one client requesting many different paths from a web server and getting mostly 404, 401 or 403

  python3 eve_hunts.py /var/log/suricata/eve.json            # all four
  python3 eve_hunts.py --hunt beacon eve.json eve.json.1.gz  # one hunt, several files, oldest first or not
  python3 eve_hunts.py --json eve.json                       # one JSON object per finding

Reads flow, alert, dns and http events, so those have to be on in the eve-log section of suricata.yaml (they are by default).
Tested with the eve.json of Suricata 7.0.3 and 8.0.8. Python 3.8 or later, standard library only.
Every finding is a lead. Each hunt's help text says what else it returns.
"""
import argparse
import collections
import gzip
import ipaddress
import json
import sys
from datetime import datetime, timezone


def read(paths):
    """Every event of every file, in file order. A line that is not JSON (a file cut off while being written) is skipped."""
    for path in paths:
        opener = gzip.open if str(path).endswith(".gz") else open
        with (sys.stdin if path == "-" else opener(path, "rt", encoding="utf-8", errors="replace")) as f:
            for line in f:
                if not line.startswith("{"):
                    continue
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def when(event, field="timestamp"):
    """Seconds since 1970 from an eve timestamp such as 2026-12-01T09:14:16.123456+0000."""
    text = event.get(field) if field == "timestamp" else event.get("flow", {}).get(field)
    if not text:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        return None


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class Nets:
    def __init__(self, text):
        self.nets = [ipaddress.ip_network(n.strip()) for n in text.split(",") if n.strip()]
        self.seen = {}

    def __contains__(self, address):
        if address not in self.seen:
            try:
                ip = ipaddress.ip_address(address)
                self.seen[address] = any(ip.version == n.version and ip in n for n in self.nets)
            except ValueError:
                self.seen[address] = False
        return self.seen[address]


def percentile(values, p):
    """Nearest-rank percentile of a sorted list."""
    return values[min(len(values) - 1, max(0, int(round(p / 100 * (len(values) - 1)))))]


def parent(name, labels=2):
    parts = name.rstrip(".").lower().split(".")
    return ".".join(parts[-labels:]) if len(parts) > labels else None


def hunt_beacon(events, a):
    """Flows from one inside host to one outside address and port whose start times are evenly spaced.
    Also returns software that polls on a timer: update checks, monitoring agents, mail clients, time sync."""
    starts = collections.defaultdict(list)
    for e in events:
        if e.get("event_type") != "flow" or e.get("src_ip") not in a.home or e.get("dest_ip") in a.home:
            continue
        t = when(e, "start") or when(e)
        if t is not None:
            starts[(e["src_ip"], e["dest_ip"], e.get("dest_port"), e.get("proto"))].append(t)
    for (src, dst, port, proto), times in starts.items():
        if len(times) < a.beacon_min_connections:
            continue
        times.sort()
        gaps = sorted(b - c for b, c in zip(times[1:], times))
        median = percentile(gaps, 50)
        if median < a.beacon_min_gap:
            continue
        spread = (percentile(gaps, 90) - percentile(gaps, 10)) / median
        if spread <= a.beacon_max_spread:
            yield {"hunt": "beacon", "host": src, "destination": dst, "port": port, "proto": proto, "connections": len(times),
                   "median_gap_seconds": round(median), "spread": round(spread, 2), "first": stamp(times[0]), "last": stamp(times[-1])}


def hunt_upload(events, a):
    """A flow that sent at least --upload-min-bytes from an inside host to an outside address that host has no earlier flow
    to in the files read, starting within --upload-window seconds after a rule whose name matches --upload-alerts alerted
    with that host as source or destination. Also returns a backup or a software upload that happens to follow an alert."""
    alerts, flows = collections.defaultdict(list), collections.defaultdict(list)
    for e in events:
        kind = e.get("event_type")
        if kind == "alert" and e.get("alert", {}).get("signature", "").startswith(a.upload_alerts):
            t = when(e)
            for side in ("src_ip", "dest_ip"):
                if e.get(side) in a.home and t is not None:
                    alerts[e[side]].append((t, e["alert"]["signature"]))
        elif kind == "flow" and e.get("src_ip") in a.home and e.get("dest_ip") not in a.home:
            t = when(e, "start") or when(e)
            if t is not None:
                flows[e["src_ip"]].append((t, e["dest_ip"], e.get("dest_port"), e.get("flow", {}).get("bytes_toserver", 0)))
    for host, seen in alerts.items():
        seen.sort()
        first_use = {}
        for t, dst, port, sent in sorted(flows.get(host, [])):
            first_use.setdefault(dst, t)
        for t, dst, port, sent in sorted(flows.get(host, [])):
            if sent < a.upload_min_bytes:
                continue
            before = [(at, name) for at, name in seen if 0 <= t - at <= a.upload_window]
            if before and first_use[dst] >= before[0][0]:      # the host first used this address after the alert
                yield {"hunt": "upload", "host": host, "destination": dst, "port": port, "megabytes_sent": round(sent / 1e6, 1), "flow_start": stamp(t),
                       "alert": before[-1][1], "alert_time": stamp(before[-1][0]), "seconds_after_alert": round(t - before[-1][0])}


def hunt_subdomains(events, a):
    """One inside host asking for at least --subdomains-min different names under one parent domain (the last two labels).
    Also returns content delivery and tracking domains that give every visitor a name of its own, and endpoint
    protection that looks up file hashes over DNS. A parent under a two-part suffix such as co.uk is counted as co.uk."""
    names, answers = collections.defaultdict(set), collections.Counter()
    for e in events:
        if e.get("event_type") != "dns":
            continue
        dns = e.get("dns", {})
        if dns.get("type") in ("query", "request"):
            client = e.get("src_ip")
            asked = [dns["rrname"]] if "rrname" in dns else [q.get("rrname", "") for q in dns.get("queries", [])]
            for name in asked:
                top = parent(name)
                if client in a.home and top:
                    names[(client, top)].add(name.lower())
        elif dns.get("rcode") == "NXDOMAIN":
            asked = [dns["rrname"]] if "rrname" in dns else [q.get("rrname", "") for q in dns.get("queries", [])]
            for name in asked:
                top = parent(name)
                if top:
                    answers[(e.get("dest_ip"), top)] += 1
    for (client, top), seen in names.items():
        if len(seen) >= a.subdomains_min:
            longest = max(len(n.split(".")[0]) for n in seen)
            yield {"hunt": "subdomains", "host": client, "parent": top, "different_names": len(seen), "nxdomain_answers": answers.get((client, top), 0),
                   "longest_first_label": longest, "examples": sorted(seen)[:3]}


def hunt_probing(events, a):
    """One client requesting at least --probing-min-paths different paths from one web server, with at least
    --probing-min-refused of the answers being 404, 401 or 403. Counts paths without the query string.
    Also returns a search engine crawling a site with many dead links, and a site migration that broke its own links."""
    paths, refused, total = collections.defaultdict(set), collections.Counter(), collections.Counter()
    for e in events:
        if e.get("event_type") != "http":
            continue
        http = e.get("http", {})
        key = (e.get("src_ip"), e.get("dest_ip"), http.get("hostname", ""))
        paths[key].add(http.get("url", "").split("?", 1)[0])
        total[key] += 1
        refused[key] += http.get("status") in (401, 403, 404)
    for key, seen in paths.items():
        share = refused[key] / total[key]
        if len(seen) >= a.probing_min_paths and share >= a.probing_min_refused:
            yield {"hunt": "probing", "client": key[0], "server": key[1], "hostname": key[2], "requests": total[key], "different_paths": len(seen),
                   "refused_share": round(share, 2), "examples": sorted(seen)[:3]}


HUNTS = {"beacon": hunt_beacon, "upload": hunt_upload, "subdomains": hunt_subdomains, "probing": hunt_probing}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="\n".join(f"{name}: {' '.join(fn.__doc__.split())}" for name, fn in HUNTS.items()))
    ap.add_argument("files", nargs="+", help="eve.json files, .gz as well, or - for standard input")
    ap.add_argument("--hunt", choices=sorted(HUNTS), action="append", help="run only this hunt (repeat for several)")
    ap.add_argument("--json", action="store_true", help="print one JSON object per finding")
    ap.add_argument("--home-net", default="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7", help="inside networks, comma separated (default: the private ranges)")
    ap.add_argument("--beacon-min-connections", type=int, default=20, help="fewer flows than this is not enough to call a rhythm (20)")
    ap.add_argument("--beacon-min-gap", type=float, default=30, help="a median gap under this many seconds is a busy client, not a timer (30)")
    ap.add_argument("--beacon-max-spread", type=float, default=0.2, help="(90th percentile gap - 10th percentile gap) / median gap (0.2)")
    ap.add_argument("--upload-min-bytes", type=int, default=50_000_000, help="bytes sent in one flow (50000000)")
    ap.add_argument("--upload-window", type=float, default=3600, help="seconds after the alert (3600)")
    ap.add_argument("--upload-alerts", default="TD ", help="count alerts whose rule name starts with this (TD , the rules of this repository)")
    ap.add_argument("--subdomains-min", type=int, default=50, help="different names under one parent domain (50)")
    ap.add_argument("--probing-min-paths", type=int, default=50, help="different paths requested (50)")
    ap.add_argument("--probing-min-refused", type=float, default=0.8, help="share of answers that are 404, 401 or 403 (0.8)")
    a = ap.parse_args(argv)
    a.home = Nets(a.home_net)
    wanted = a.hunt or sorted(HUNTS)
    events = list(read(a.files)) if len(wanted) > 1 else read(a.files)
    found = 0
    for name in wanted:
        for row in HUNTS[name](events, a):
            found += 1
            print(json.dumps(row) if a.json else f"[{row.pop('hunt')}] " + ", ".join(f"{k}={v}" for k, v in row.items()))
    if not a.json:
        print(f"{found} finding(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
