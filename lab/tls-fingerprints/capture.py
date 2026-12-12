#!/usr/bin/env python3
"""Record the TLS ClientHello of real HTTP clients and compute JA3 and JA4 from the recorded bytes.

    python3 lab/tls-fingerprints/capture.py                # run every client in MATRIX, write captures.jsonl
    python3 lab/tls-fingerprints/capture.py --only go      # only the clients whose id starts with "go"

A TLS server on localhost keeps the first record of every connection (the ClientHello) before it answers, then
completes the handshake and reads the HTTP request, so each fingerprint is stored next to the User-Agent the same
connection sent. Nothing leaves the machine. Needs: uv (Python versions and packages), go, node and npx, curl,
Playwright with Chromium. A client whose tool is missing or fails to install is reported and skipped, never guessed.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ja  # noqa: E402

VENVS = Path(tempfile.gettempdir()) / "td-tls-venvs"
RUNS = 3   # connections recorded per client, to see whether its fingerprint is the same every time

PYTHONS = ["3.9.10", "3.10.13", "3.11.6", "3.12.3", "3.12.7", "3.13.14", "3.14.6", "/usr/bin/python3"]
PY_CLIENTS = [
    ("requests", ["requests==2.25.1", "urllib3==1.26.5"]),
    ("requests", ["requests==2.31.0", "urllib3==1.26.18"]),
    ("requests", ["requests==2.31.0", "urllib3==2.0.7"]),
    ("requests", ["requests==2.32.3", "urllib3==2.2.3"]),
    ("requests", ["requests", "urllib3"]),
    ("httpx", ["httpx==0.23.3"]),
    ("httpx", ["httpx==0.24.1"]),
    ("httpx", ["httpx==0.27.2"]),
    ("httpx", ["httpx==0.28.1"]),
    ("httpx", ["httpx"]),
    ("httpx-http2", ["httpx[http2]==0.27.2"]),
    ("httpx-http2", ["httpx[http2]==0.28.1"]),
    ("aiohttp", ["aiohttp==3.8.6"]),
    ("aiohttp", ["aiohttp==3.9.5"]),
    ("aiohttp", ["aiohttp==3.10.11"]),
    ("aiohttp", ["aiohttp"]),
    ("urllib", []),
    ("openai", ["openai==1.54.0", "httpx==0.27.2"]),
    ("openai", ["openai"]),
    ("anthropic", ["anthropic==0.39.0", "httpx==0.27.2"]),
    ("anthropic", ["anthropic"]),
    ("curl_cffi", ["curl_cffi"]),
    ("curl_cffi:chrome", ["curl_cffi"]),
]
GO = ["go1.21.13", "go1.22.12", "go1.23.12", "go1.24.7", "go1.25.5", "go1.26.11", "go1.27.4"]
NODE = ["18", "20", "22", "24"]


def matrix():
    for py in PYTHONS:
        for client, packages in PY_CLIENTS:
            yield f"python {client} [{' '.join(packages) or 'stdlib'}] on {py}", ["python", str(HERE / "clients/py_client.py"), client], {"_python": py, "_pip": packages}
    for go in GO:
        yield f"go net/http {go}", ["go", "run", str(HERE / "clients/go_client.go")], {"GOTOOLCHAIN": go, "GOFLAGS": "-mod=mod"}
    for node in NODE:
        for mode in ("https", "fetch"):
            yield f"node {mode} v{node}", ["npx", "-y", f"node@{node}", str(HERE / "clients/node_client.mjs"), mode], {}
    yield "node axios (current node)", ["node", str(HERE / "clients/node_client.mjs"), "axios"], {"_npm": "axios"}
    about = re.match(r"curl (\S+) .*?OpenSSL/(\S+)", subprocess.run(["curl", "--version"], capture_output=True, text=True).stdout)
    curl = {"_info": {"curl": about.group(1), "tls_library": "OpenSSL " + about.group(2)}} if about else {}
    yield "curl", ["curl", "-sS", "-o", os.devnull], curl
    yield "curl --http1.1", ["curl", "-sS", "--http1.1", "-o", os.devnull], curl
    yield "chromium headless shell (playwright)", ["node", str(HERE / "clients/chromium_client.js"), "headless-shell"], {}
    yield "chromium new headless (playwright)", ["node", str(HERE / "clients/chromium_client.js"), "chrome-new-headless"], {}


class Recorder:
    """TLS server on localhost. Keeps (ClientHello record, User-Agent, negotiated version and ALPN) per connection."""

    def __init__(self, work):
        self.seen, self.lock = [], threading.Lock()
        self.cert, key = Path(work) / "lab.pem", Path(work) / "lab.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(self.cert), "-days", "2",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(self.cert, key)
        self.ctx.set_alpn_protocols(["http/1.1"])
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        entry = {}
        try:
            conn.settimeout(10)
            seen = b""
            while len(seen) < 5 or len(seen) < 5 + struct.unpack(">H", seen[3:5])[0]:
                more = conn.recv(65536, socket.MSG_PEEK)
                if len(more) == len(seen):
                    threading.Event().wait(0.01)
                if not more:
                    return
                seen = more
            entry["hello"] = seen[:5 + struct.unpack(">H", seen[3:5])[0]]
            with self.lock:
                self.seen.append(entry)
            tls = self.ctx.wrap_socket(conn, server_side=True)
            entry.update(negotiated=tls.version(), alpn=tls.selected_alpn_protocol())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                head += chunk
            entry["request_line"] = head.split(b"\r\n")[0].decode("latin-1")
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"user-agent:"):
                    entry["user_agent"] = line.split(b":", 1)[1].strip().decode("latin-1")
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            entry["answered"] = True
        except (OSError, ssl.SSLError, ValueError):
            pass   # a client that hangs up early has still sent its ClientHello, which is all the lab needs
        finally:
            conn.close()

    def take(self):
        with self.lock:
            out, self.seen = self.seen, []
        return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="run only the clients whose label starts with this text")
    ap.add_argument("--out", default=str(HERE / "captures.jsonl"))
    args = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="td-tls-"))
    rec = Recorder(work)
    url = f"https://localhost:{rec.port}/"
    base = dict(os.environ, SSL_CERT_FILE=str(rec.cert), REQUESTS_CA_BUNDLE=str(rec.cert), CURL_CA_BUNDLE=str(rec.cert), NODE_EXTRA_CA_CERTS=str(rec.cert),
                NO_PROXY="localhost,127.0.0.1", no_proxy="localhost,127.0.0.1")
    kept = [json.loads(line) for line in Path(args.out).read_text().splitlines()] if args.only and Path(args.out).exists() else []
    kept = [k for k in kept if not k["label"].startswith(args.only)]
    rows, skipped, today = [], [], datetime.date.today().isoformat()
    for label, cmd, extra in matrix():
        if not label.startswith(args.only):
            continue
        env, cwd = dict(base, **{k: v for k, v in extra.items() if not k.startswith("_")}), None
        if "_npm" in extra:
            cwd = work / "npm"
            cwd.mkdir(exist_ok=True)
            subprocess.run(["npm", "install", "--silent", "--no-audit", "--no-fund", extra["_npm"]], cwd=cwd, capture_output=True)
            shutil.copy(cmd[1], cwd)
            cmd = [cmd[0], str(cwd / Path(cmd[1]).name), *cmd[2:]]
        info, problem = dict(extra.get("_info", {})), ""
        if "_python" in extra:
            # Build the environment first, with the machine's own settings, so the lab's CA file is only seen by the client.
            venv = VENVS / hashlib.sha1(json.dumps([extra["_python"], extra["_pip"]]).encode()).hexdigest()[:12]
            if not (venv / "ok").exists():
                r = subprocess.run(["uv", "venv", "-q", "--python", extra["_python"], str(venv)], capture_output=True, text=True)
                if not r.returncode and extra["_pip"]:
                    r = subprocess.run(["uv", "pip", "install", "-q", "--python", str(venv / "bin/python"), *extra["_pip"]], capture_output=True, text=True)
                if r.returncode:
                    skipped.append((label, "could not build the environment: " + (r.stderr.strip().splitlines() or ["?"])[-1][:160]))
                    print(f"SKIP {label}: {skipped[-1][1]}", flush=True)
                    shutil.rmtree(venv, ignore_errors=True)
                    continue
                (venv / "ok").write_text("")
            cmd = [str(venv / "bin/python"), *cmd[1:]]
        for _ in range(RUNS):
            r = subprocess.run(cmd + [url], env=env, cwd=cwd, capture_output=True, text=True, timeout=600)
            lines = [x for x in r.stdout.splitlines() if x.startswith("{")]
            if lines:
                info = json.loads(lines[-1])
            elif r.returncode:
                problem = (r.stderr.strip().splitlines() or ["failed"])[-1][:200]
                break
        threading.Event().wait(0.3)
        got = [e for e in rec.take() if "hello" in e]
        if not got:
            skipped.append((label, problem or "no connection reached the recorder"))
            print(f"SKIP {label}: {skipped[-1][1]}", flush=True)
            continue
        seen = {}
        for e in got:
            h = e["hello"]
            row = seen.setdefault((ja.ja3(h)[0], ja.ja4(h)[0]), dict(
                label=label, recorded=today, info=info, connections=0, sni=ja.parse(h)["sni"], alpn_offered=[a.decode("latin-1") for a in ja.parse(h)["alpn"]], request_read=False, ja3=ja.ja3(h)[0], ja4=ja.ja4(h)[0], hello=h.hex()))
            row["connections"] += 1
            row["request_read"] = row["request_read"] or bool(e.get("answered"))
            for key in ("user_agent", "negotiated"):
                if e.get(key):
                    row[key] = e[key]
        rows += seen.values()
        first = next(iter(seen.values()))
        print(f"ok   {label}: {len(got)} connections, {len(seen)} distinct  {first['ja4']}  {first['ja3']}  ua={first.get('user_agent')}", flush=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for r in kept + rows:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    print(f"{sum(r['connections'] for r in rows)} connections from {len({r['label'] for r in rows})} clients written to {args.out}; {len(skipped)} skipped")
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
