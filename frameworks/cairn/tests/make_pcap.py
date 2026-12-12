#!/usr/bin/env python3
"""Write tests/cairn-sample.pcap: Cairn console and server answers, renamed builds and near misses for the Zeek test.

    pip install scapy && python3 tests/make_pcap.py

The pages are the head of cairn/src/cairn/server/static/index.html (oritera/Cairn at 8e7e0ea) with the title changed
as renamed builds do. None of it is captured attack traffic.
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
UVICORN = "server: uvicorn\r\n"
HEAD = ('<html lang="en"><head><meta charset="UTF-8"><title>{title}</title>'
        '<script src="/static/vendor/cytoscape.min.js"></script><script src="/static/vendor/cytoscape-elk.js"></script>'
        '<script defer src="/static/vendor/alpine.min.js"></script>{style}</head><body></body></html>')
BEACON = "<style>.reason-beacon::after { animation: reasonBeaconPulse 1.8s ease-out infinite; }</style>"

# Console pages: stock, renamed to Zero (beacon animation), renamed without the animation (scripts and uvicorn), Chinese name
http("10.0.0.20", SRV, 42001, 8000, req("GET", "/", BROWSER), resp(HEAD.format(title="Cairn", style=BEACON), extra=UVICORN))
http("10.0.0.21", SRV, 42002, 443, req("GET", "/", BROWSER), resp(HEAD.format(title="Zero", style=BEACON), extra="Server: nginx\r\n"))
http("10.0.0.22", SRV, 42003, 8000, req("GET", "/", BROWSER), resp(HEAD.format(title="Workbench", style=""), extra=UVICORN))
http("10.0.0.23", SRV, 42004, 8080, req("GET", "/", BROWSER),
     resp("<html><head><title>\u884d\u8ff9 \u00b7 \u81ea\u4e3b\u63a2\u7d22\u5de5\u4f5c\u53f0</title></head></html>"))
# Server data: the OpenAPI description and the project list
http("10.0.0.24", SRV, 42005, 8000, req("GET", "/openapi.json", "python-requests/2.32.3"),
     resp('{"info":{"title":"Cairn","description":"Fact-graph based collaborative exploration protocol"}}', ctype="application/json", extra=UVICORN))
http("10.0.0.25", SRV, 42006, 8000, req("GET", "/projects", "python-requests/2.32.3"),
     resp('[{"id":"p_1","working_intent_count":1,"unclaimed_intent_count":1,"bootstrap_enabled":true}]', ctype="application/json", extra=UVICORN))

# Near misses: the vendored scripts behind another server, another cytoscape app on uvicorn, the animation name in a
# blog post, the Chinese name in a page body, and an ordinary project list
http("10.0.0.40", "10.0.0.9", 42100, 8000, req("GET", "/", BROWSER), resp(HEAD.format(title="Graph", style=""), extra="Server: nginx\r\n"))
http("10.0.0.41", "10.0.0.9", 42101, 8000, req("GET", "/", BROWSER),
     resp('<html><head><title>Graph</title><script src="/assets/cytoscape-elk.js"></script><script src="/assets/alpine.min.js"></script></head></html>',
          extra=UVICORN))
http("10.0.0.42", "198.51.100.50", 42102, 80, req("GET", "/blog", BROWSER),
     resp("<html><body>The reasonBeaconPulse keyframes are a nice touch.</body></html>"))
http("10.0.0.43", "198.51.100.51", 42103, 80, req("GET", "/news", BROWSER),
     resp("<html><head><title>News</title></head><body>\u884d\u8ff9</body></html>"))
http("10.0.0.44", "10.0.0.9", 42104, 8000, req("GET", "/projects", BROWSER),
     resp('[{"id":1,"title":"Website","status":"active"}]', ctype="application/json"))

out = Path(__file__).with_name("cairn-sample.pcap")
wrpcap(str(out), pkts)
print(f"wrote {out} ({len(pkts)} packets)")
