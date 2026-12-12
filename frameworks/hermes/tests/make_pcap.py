#!/usr/bin/env python3
"""Write tests/hermes-sample.pcap: Hermes Agent dashboard, sign-in and WebUI answers and near misses for the Zeek test.

    pip install scapy && python3 tests/make_pcap.py

The titles come from NousResearch/hermes-agent at 231f45b0 (hermes_cli/dashboard_auth/login_page.py:26). None of it is
captured traffic.
"""
from pathlib import Path
from scapy.all import IP, TCP, Ether, Raw, wrpcap

pkts = []
t = [1795200000.0]
E = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
ER = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")


def stamp(p):
    t[0] += 0.01
    p.time = t[0]
    return p


def http(cli, srv, sport, dport, request, response):
    c, s = 1000, 5000
    pkts.append(stamp(E / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="S", seq=c)))
    pkts.append(stamp(ER / IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="SA", seq=s, ack=c + 1)))
    c += 1; s += 1
    pkts.append(stamp(E / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c, ack=s)))
    pkts.append(stamp(E / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="PA", seq=c, ack=s) / Raw(request)))
    c += len(request)
    pkts.append(stamp(ER / IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="PA", seq=s, ack=c) / Raw(response)))
    s += len(response)
    pkts.append(stamp(E / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="FA", seq=c, ack=s)))
    pkts.append(stamp(ER / IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="FA", seq=s, ack=c + 1)))
    pkts.append(stamp(E / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c + 1, ack=s + 1)))


def req(method, path, ua, body=""):
    b = body.encode()
    extra = f"Content-Type: application/json\r\nContent-Length: {len(b)}\r\n" if body else ""
    return f"{method} {path} HTTP/1.1\r\nHost: target.example.test\r\nUser-Agent: {ua}\r\n{extra}Accept: */*\r\n\r\n".encode() + b


def resp(body, status="200 OK", ctype="text/html", extra=""):
    b = body.encode()
    return f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(b)}\r\n{extra}\r\n".encode() + b



SRV = "10.0.0.8"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

# The dashboard, the English and Chinese sign-in pages, and the WebUI Server header
http("10.0.0.20", SRV, 43001, 9119, req("GET", "/", BROWSER), resp("<html><head><title>Hermes Agent - Dashboard</title></head></html>"))
http("10.0.0.21", SRV, 43002, 9119, req("GET", "/login", BROWSER), resp("<html><head><title>Sign in \u2014 Hermes Agent</title></head></html>"))
http("10.0.0.22", SRV, 43003, 443, req("GET", "/login", BROWSER), resp("<html><head><title>\u767b\u5f55 \u2014 Hermes Agent</title></head></html>"))
http("10.0.0.23", SRV, 43004, 8878, req("GET", "/", BROWSER), resp("<html><head><title>Chat</title></head></html>", extra="Server: HermesWebUI/0.4\r\n"))

# Near misses: a blog post about Hermes Agent, a page titled Hermes Agent with no dash, and another Hermes product
http("10.0.0.40", "198.51.100.50", 43100, 80, req("GET", "/blog", BROWSER),
     resp("<html><head><title>Running Hermes Agent at home</title></head><body>Hermes Agent - Dashboard screenshots</body></html>"))
http("10.0.0.41", "198.51.100.51", 43101, 80, req("GET", "/", BROWSER), resp("<html><head><title>Hermes Agent</title></head></html>"))
http("10.0.0.42", "198.51.100.52", 43102, 80, req("GET", "/", BROWSER), resp("<html><head><title>Hermes Parcel Tracking</title></head></html>",
     extra="Server: Hermes\r\n"))

out = Path(__file__).with_name("hermes-sample.pcap")
wrpcap(str(out), pkts)
print(f"wrote {out} ({len(pkts)} packets)")
