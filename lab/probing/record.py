#!/usr/bin/env python3
"""Record what real scanning tools put on the wire, so the rate and sequence rules are set and tested from measurements.

Two recordings, both made on one machine with nothing leaving it:

  web-requests.jsonl  every request ffuf, gobuster, dirb, nikto and sqlmap sent to a small web server on localhost,
                      with the time, the request line, the headers a rule could read, the body and the status returned
  scans.jsonl         every SYN nmap sent in a set of scans of loopback addresses, with the time, and whether the port
                      answered with a refusal (RST) or with nothing (the address is behind an iptables DROP rule)
  dns-lookups.jsonl   every lookup gobuster sent to a DNS server on localhost while guessing subdomains, with the answer

Needs root (packet capture, iptables), tshark, nmap, ffuf, gobuster, dirb, nikto and sqlmap. On Ubuntu 24.04:
  apt-get install tshark nmap ffuf gobuster dirb nikto sqlmap

  python3 lab/probing/record.py            # everything
  python3 lab/probing/record.py --only web # or: scans, dns
"""
import argparse
import json
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORDLIST = "/usr/share/dirb/wordlists/common.txt"
KEEP = 400            # requests kept per tool (1,000 for nikto, which takes half a minute to show three kinds of attack); the statistics cover the whole run
DROPPED, DROPPED_NET, CLOSED, CLOSED_NET = "127.0.0.9", "127.0.9.0/24", "127.0.0.1", "127.0.8.0/24"
ADMIN_PORTS = "22,445,3389,5985"


# ---- the web server the tools are pointed at
class Site(BaseHTTPRequestHandler):
    """A few pages that exist, one that asks for a password, and 404 for everything else."""
    protocol_version = "HTTP/1.1"
    log, lock, t0 = [], threading.Lock(), 0.0

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html", "/search", "/item", "/api/fetch", "/login", "/robots.txt"):
            status, text = 200, "<html><body><h1>Shop</h1><a href='/item?id=1'>item</a><form action='/search'><input name='q'></form></body></html>"
        elif path.startswith("/admin"):
            status, text = 401, "authentication required"
        else:
            status, text = 404, "not found"
        with Site.lock:
            row = {"t": round(time.time() - Site.t0, 3), "method": self.command, "target": self.path, "status": status,
                   "ua": self.headers.get("User-Agent", ""), "auth": self.headers.get("Authorization", ""),
                   "cookie": self.headers.get("Cookie", ""), "ctype": self.headers.get("Content-Type", ""),
                   "body": body[:2000].decode("latin-1")}
            Site.log.append({k: v for k, v in row.items() if v != ""})   # empty fields are left out
        data = text.encode()
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="admin"')
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = do_TRACE = do_PROPFIND = answer

    def log_message(self, *a):
        pass


def most_in(times, window):
    best = j = 0
    for i, t in enumerate(times):
        while t - times[j] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def version(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    lines = [line.strip() for line in (r.stdout + r.stderr).splitlines() if any(c.isdigit() for c in line)]
    return " ".join(lines[0].split())[:80] if lines else ""


def record_web():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    tools = [
        ("ffuf", ["ffuf", "-u", f"{base}/FUZZ", "-w", WORDLIST, "-s"], ["ffuf", "-V"], "paths from dirb's common.txt, 40 threads (its default)"),
        ("gobuster", ["gobuster", "dir", "-u", base, "-w", WORDLIST, "-q", "--no-progress"], ["gobuster", "version"], "paths from dirb's common.txt, 10 threads (its default)"),
        ("dirb", ["dirb", base, WORDLIST, "-S", "-r"], ["dirb"], "paths from its common.txt, one at a time"),
        ("nikto", ["nikto", "-h", base, "-maxtime", "120s", "-nointeractive"], ["nikto", "-Version"], "its default checks, stopped after two minutes"),
        ("sqlmap", ["sqlmap", "-u", f"{base}/item?id=1", "--batch", "--level", "2", "--flush-session", "--disable-coloring"], ["sqlmap", "--version"],
         "one parameter, level 2, default risk"),
    ]
    rows = []
    for name, cmd, ver, what in tools:
        if not shutil.which(cmd[0]):
            sys.exit(f"{cmd[0]} is not installed")
        Site.log, Site.t0, keep = [], time.time(), 1000 if name == "nikto" else KEEP
        try:
            subprocess.run(cmd, capture_output=True, timeout=240)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.5)
        with Site.lock:
            log = list(Site.log)
        times = [r["t"] for r in log]
        status = {}
        for r in log:
            status[str(r["status"])] = status.get(str(r["status"]), 0) + 1
        rows.append({"tool": name, "version": version(ver), "run": what, "requests": len(log), "seconds": round(times[-1] - times[0], 1) if times else 0,
                     "most_in_10s": most_in(times, 10), "most_in_60s": most_in(times, 60), "status": status,
                     "distinct_paths": len({r["target"].split("?", 1)[0] for r in log}), "kept": min(keep, len(log)), "first": log[:keep]})
        print(f"{name}: {len(log)} requests in {rows[-1]['seconds']}s, most in 60s {rows[-1]['most_in_60s']}, status {status}")
    server.shutdown()
    (HERE / "web-requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def record_scans():
    for tool in ("nmap", "tshark", "iptables"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is not installed")
    drops = [["iptables", "-I", "INPUT", "-i", "lo", "-d", d, "-p", "tcp", "-j", "DROP"] for d in (DROPPED, DROPPED_NET)]
    for d in drops:
        subprocess.run(d, check=True)
    scans = [
        ("one host, closed ports, default scan", ["-sS", CLOSED], f"host {CLOSED}"),
        ("one host, closed ports, connect scan", ["-sT", CLOSED], f"host {CLOSED}"),
        ("one host, closed ports, polite timing, 100 ports", ["-sS", "-T2", "--top-ports", "100", CLOSED], f"host {CLOSED}"),
        ("one host that drops, default scan", ["-sS", DROPPED], f"host {DROPPED}"),
        ("one host that drops, connect scan", ["-sT", DROPPED], f"host {DROPPED}"),
        ("one host that drops, aggressive timing", ["-sS", "-T4", DROPPED], f"host {DROPPED}"),
        ("256 hosts that drop, SSH, SMB, RDP and WinRM ports", ["-sS", "-p", ADMIN_PORTS, DROPPED_NET], f"net {DROPPED_NET}"),
        ("256 hosts, closed ports, SSH, SMB, RDP and WinRM ports", ["-sS", "-p", ADMIN_PORTS, CLOSED_NET], f"net {CLOSED_NET}"),
    ]
    rows = []
    try:
        for what, args, bpf in scans:
            pcap = Path("/tmp") / "td-scan.pcap"
            cap = subprocess.Popen(["tshark", "-i", "lo", "-f", f"tcp and {bpf}", "-w", str(pcap), "-q"], stderr=subprocess.DEVNULL)
            time.sleep(1.5)
            try:
                subprocess.run(["nmap", "-Pn", "-n", *args], capture_output=True, timeout=90)   # a scan of a host that drops is cut off here
            except subprocess.TimeoutExpired:
                pass
            time.sleep(1)
            cap.terminate()
            cap.wait()
            out = subprocess.run(["tshark", "-r", str(pcap), "-T", "fields", "-e", "frame.time_epoch", "-e", "tcp.flags", "-e", "ip.dst", "-e", "tcp.dstport",
                                  "-e", "ip.src", "-e", "tcp.srcport"], capture_output=True, text=True).stdout
            syn, refused = [], set()
            for line in out.splitlines():
                t, flags, dst, dport, src, sport = line.split("\t")
                flags = int(flags, 16)
                if flags & 0x12 == 0x02:
                    syn.append((float(t), dst, int(dport)))
                elif flags & 0x14 == 0x14:
                    refused.add((src, int(sport)))
            t0 = syn[0][0]
            hosts = sorted({d for _, d, _ in syn})
            times = [t - t0 for t, _, _ in syn]
            rows.append({"scan": what, "nmap": " ".join(["nmap", "-Pn", "-n", *args]), "version": version(["nmap", "--version"]),
                         "syn": len(syn), "seconds": round(times[-1], 1), "hosts": len(hosts), "ports": len({p for _, _, p in syn}),
                         "most_in_10s": most_in(times, 10), "most_in_60s": most_in(times, 60), "refused": sum((d, p) in refused for _, d, p in syn),
                         # each SYN: milliseconds from the first, index of the host, port, 1 when the port refused
                         "packets": [[round((t - t0) * 1000), hosts.index(d), p, int((d, p) in refused)] for t, d, p in syn]})
            print(f"{what}: {len(syn)} SYN in {rows[-1]['seconds']}s, most in 10s {rows[-1]['most_in_10s']}, in 60s {rows[-1]['most_in_60s']}, refused {rows[-1]['refused']}")
    finally:
        for d in drops:
            subprocess.run([d[0], "-D", *d[2:]])
    (HERE / "scans.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def record_dns():
    """A DNS server that knows three names and answers NXDOMAIN for the rest, and gobuster guessing subdomains against it."""
    known = {"www.shop.example.test", "mail.shop.example.test", "api.shop.example.test"}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    log, t0, stop = [], time.time(), threading.Event()

    def serve():
        sock.settimeout(0.5)
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(2048)
            except socket.timeout:
                continue
            labels, at = [], 12
            while data[at]:
                labels.append(data[at + 1:at + 1 + data[at]].decode("latin-1"))
                at += 1 + data[at]
            name, qtype = ".".join(labels).lower(), struct.unpack(">H", data[at + 1:at + 3])[0]
            question = data[12:at + 5]
            rcode = 0 if name in known else 3
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 10]) if rcode == 0 and qtype == 1 else b""
            sock.sendto(data[:2] + struct.pack(">HHHHH", 0x8180 | rcode, 1, 1 if answer else 0, 0, 0) + question + answer, peer)
            log.append({"t": round(time.time() - t0, 3), "name": name, "qtype": qtype, "rcode": rcode})

    threading.Thread(target=serve, daemon=True).start()
    cmd = ["gobuster", "dns", "-d", "shop.example.test", "-w", WORDLIST, "-r", f"127.0.0.1:{sock.getsockname()[1]}", "-q", "--no-progress"]
    try:
        subprocess.run(cmd, capture_output=True, timeout=240)
    except subprocess.TimeoutExpired:
        pass
    time.sleep(0.5)
    stop.set()
    times = [r["t"] for r in log]
    row = {"tool": "gobuster dns", "version": version(["gobuster", "version"]), "run": "subdomains from dirb's common.txt, 10 threads (its default)",
           "lookups": len(log), "seconds": round(times[-1] - times[0], 1), "nxdomain": sum(r["rcode"] == 3 for r in log),
           "most_in_10s": most_in(times, 10), "most_in_60s": most_in(times, 60), "kept": min(KEEP, len(log)), "first": log[:KEEP]}
    print(f"gobuster dns: {row['lookups']} lookups in {row['seconds']}s, {row['nxdomain']} NXDOMAIN, most in 60s {row['most_in_60s']}")
    (HERE / "dns-lookups.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", choices=["web", "scans", "dns"])
    a = ap.parse_args()
    if a.only in (None, "web"):
        record_web()
    if a.only in (None, "scans"):
        record_scans()
    if a.only in (None, "dns"):
        record_dns()
