#!/usr/bin/env python3
"""Run the console templates in exposure/nuclei/ against local test servers and check what each one finds.

    python3 tests/nuclei/run_tests.py        # uses nuclei from the PATH, or the projectdiscovery/nuclei Docker image

Every case below is one small web server on 127.0.0.1 that answers a few paths the way a console does, written from
the framework's source code or from the scan data in exposure/consoles.csv. A case passes only when the templates that
fire on it are exactly the templates in `expect` and every (template, matcher) pair in `expect` fired; a page can
also set off a second matcher of the same template, such as a stock ARTEX title that also ends like a renamed one. A
case with `expect=[]` is a near miss that must stay silent. The run fails if a template or a named matcher is not exercised by a case.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "exposure" / "nuclei"
CASES = []

NEXT = '<script src="/_next/static/chunks/main.js"></script>'
CAIRN_HEAD = ('<html lang="en"><head><meta charset="UTF-8"><title>{title}</title>'
              '<script src="/static/vendor/cytoscape.min.js"></script><script src="/static/vendor/cytoscape-elk.js"></script>'
              '<script defer src="/static/vendor/alpine.min.js"></script>{style}</head><body></body></html>')
BEACON = "<style>.reason-beacon::after { animation: reasonBeaconPulse 1.8s ease-out infinite; }</style>"


def case(name, expect, routes):
    """routes: path -> (status, {header: value}, body). Any other path answers 404."""
    CASES.append(dict(name=name, expect=sorted(expect), routes=routes))


def page(body, status=200, **headers):
    return (status, {"Content-Type": "text/html; charset=utf-8", **headers}, body)


def realm(name):
    return (401, {"WWW-Authenticate": f'Basic realm="{name}"'}, "")


# ---- ARTEX
case("artex stock console", [("artex-console", "title")],
     {"/": page(f"<html><head><title>ARTEX — Autonomous Penetration Testing Console</title>{NEXT}</head></html>")})
case("renamed artex console, English title ending", [("artex-console", "title-ending-en")],
     {"/": page(f"<html><head><title>FORANG — Autonomous Penetration Testing Console</title>{NEXT}</head></html>")})
case("renamed artex console, Chinese title ending", [("artex-console", "title-ending-zh")],
     {"/": page(f"<html><head><title>月落 — 自主渗透测试控制台</title>{NEXT}</head></html>")})
case("renamed artex console, Korean title ending", [("artex-console", "title-ending-ko")],
     {"/": page(f"<html><head><title>KAI — 자율 침투 테스트 콘솔</title>{NEXT}</head></html>")})
case("renamed artex console, Japanese title ending", [("artex-console", "title-ending-ja")],
     {"/": page(f"<html><head><title>KAI — 自律型ペネトレーションテストコンソール</title>{NEXT}</head></html>")})
case("renamed artex console, Chinese page description only", [("artex-console", "description-zh")],
     {"/": page(f'<html><head><title>Console</title><meta name="description" content="LLM 驱动的自主渗透测试系统控制台"/>{NEXT}</head></html>')})
case("pojun console", [("artex-console", "pojun-description")],
     {"/": page(f'<html><head><title>Console</title><meta name="description" content="Authorized operations console"/>{NEXT}</head></html>')})
case("artex auth proxy header", [("artex-console", "auth-proxy-header")],
     {"/": (401, {"WWW-Authenticate": 'Basic realm="Restricted"', "X-Artex-Auth": "basic"}, '{"error":"unauthorized"}')})
case("artex basic auth realm", [("artex-console", "basic-auth-realm-probable")], {"/": realm("ARTEX Gateway")})
case("near miss: a page that only mentions the English title ending", [],
     {"/": page("<html><head><title>Blog</title></head><body>An Autonomous Penetration Testing Console review</body></html>")})
case("near miss: a Next.js site titled LUCKY", [], {"/": page(f"<html><head><title>LUCKY Casino</title>{NEXT}</head></html>")})
case("near miss: a realm that only starts with Artex", [], {"/": realm("Artexis Portal")})

# ---- Cairn
case("cairn stock console on uvicorn", [("cairn-console", "beacon-animation")],
     {"/": page(CAIRN_HEAD.format(title="Cairn", style=BEACON), server="uvicorn")})
case("renamed cairn console behind nginx", [("cairn-console", "beacon-animation")],
     {"/": page(CAIRN_HEAD.format(title="Zero", style=BEACON), server="nginx")})
case("renamed cairn console without the animation", [("cairn-console", "page-scripts-uvicorn")],
     {"/": page(CAIRN_HEAD.format(title="Workbench", style=""), server="uvicorn")})
case("cairn console under its Chinese name", [("cairn-console", "title-zh")],
     {"/": page("<html><head><title>衍迹 · 自主探索工作台</title></head></html>")})
case("cairn OpenAPI description behind a proxy that hides the page", [("cairn-console", "openapi-description")],
     {"/": page("<html><head><title>Welcome</title></head></html>"),
      "/openapi.json": (200, {"Content-Type": "application/json"},
                        '{"info":{"title":"Cairn","description":"Fact-graph based collaborative exploration protocol"}}')})
case("cairn basic auth realm", [("cairn-console", "basic-auth-realm-probable")], {"/": realm("Cairn")})
case("near miss: the vendored scripts behind another server", [],
     {"/": page(CAIRN_HEAD.format(title="Graph", style=""), server="nginx")})
case("near miss: a realm that only starts with Cairn", [], {"/": realm("Cairns Holiday Rentals")})

# ---- Hermes Agent
case("hermes dashboard", [("hermes-agent-console", "dashboard-title")],
     {"/": page("<html><head><title>Hermes Agent - Dashboard</title></head></html>")})
case("hermes sign-in page", [("hermes-agent-console", "sign-in-title")],
     {"/": (302, {"Location": "/login"}, ""), "/login": page("<html><head><title>Sign in — Hermes Agent</title></head></html>")})
case("hermes sign-in page in Chinese", [("hermes-agent-console", "sign-in-title")],
     {"/login": page("<html><head><title>登录 — Hermes Agent</title></head></html>")})
case("hermes webui", [("hermes-agent-console", "webui-server-header")], {"/": page("<html></html>", server="HermesWebUI/0.4")})
case("near miss: a page titled Hermes Agent", [], {"/": page("<html><head><title>Hermes Agent</title></head></html>")})

# ---- CyberStrikeAI
case("cyberstrikeai console", [("cyberstrikeai-console", "title")],
     {"/": page("<html><head><title>CyberStrikeAI</title></head></html>")})
case("renamed cyberstrikeai console", [("cyberstrikeai-console", "login-wordmark")],
     {"/": page('<html><head><title>Red Team</title></head><body><span class="brand-wordmark__core">RT</span></body></html>')})
case("cyberstrikeai basic auth realm", [("cyberstrikeai-console", "basic-auth-realm-probable")], {"/": realm("CyberStrikeAI")})

# ---- PentAGI
case("pentagi console", [("pentagi-console", "title")], {"/": page("<html><head><title>PentAGI</title></head></html>")})
case("pentagi swagger page", [("pentagi-console", "swagger")],
     {"/": page("<html><head><title>App</title></head></html>"),
      "/api/v1/swagger/index.html": page("<html><head><title>PentAGI Swagger API</title></head></html>")})
case("pentagi basic auth realm", [("pentagi-console", "basic-auth-realm-probable")], {"/": realm("PentAGI")})

# ---- Agent Zero
case("agent zero web ui", [("agent-zero-console", "title")], {"/": page("<html><head><title>Agent Zero</title></head></html>")})
case("agent zero login page", [("agent-zero-console", "login-title")],
     {"/login": page("<html><head><title>Login - Agent Zero</title></head></html>")})
case("near miss: a sales page about Agent Zero", [], {"/": page("<html><head><title>Agent Zero Sales</title></head></html>")})

# ---- HexStrike
case("hexstrike health answer", [("hexstrike-server", "health-answer")],
     {"/health": (200, {"Content-Type": "application/json"},
                  '{"status":"healthy","message":"HexStrike AI Tools API Server is operational","version":"6.0.0"}')})
case("near miss: another health answer", [], {"/health": (200, {"Content-Type": "application/json"}, '{"status":"healthy"}')})

# ---- Pentest Swarm AI
case("pentest swarm dashboard", [("pentestswarm-console", "title")],
     {"/": page("<html><head><title>Pentest Swarm Operations Deck</title></head></html>")})
case("renamed pentest swarm dashboard", [("pentestswarm-console", "palette")],
     {"/": page('<html><head><title>Ops</title></head><body data-palette="#ff5d6e,#f5b35a,#ffcf5c,#5b93ff,#7d8a83"></body></html>')})
case("pentest swarm API health answer", [("pentestswarm-console", "health-answer")],
     {"/api/v1/health": (200, {"Content-Type": "application/json"}, '{"service":"pentestswarm","status":"ok"}')})

# ---- Nothing
case("near miss: an ordinary site", [], {"/": page("<html><head><title>Home</title></head><body>Welcome</body></html>")})


def serve(routes):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, headers, body = routes.get(self.path.split("?")[0], (404, {"Content-Type": "text/plain"}, "not found"))
            data = body.encode()
            self.send_response_only(status)
            for k, v in headers.items():
                self.send_header(k, v)
            if not any(k.lower() == "server" for k in headers):
                self.send_header("Server", "test")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def nuclei_command(out):
    if shutil.which("nuclei"):
        return ["nuclei", "-t", str(TEMPLATES), "-o", str(out)], None
    if shutil.which("docker"):
        return (["docker", "run", "--rm", "--network", "host", "-v", f"{TEMPLATES}:/templates:ro", "-v", f"{out.parent}:/out",
                 "projectdiscovery/nuclei:latest", "-t", "/templates", "-o", f"/out/{out.name}"], out.parent)
    sys.exit("nuclei is not on the PATH and docker is not available")


def main():
    templates = {}
    for p in sorted(TEMPLATES.glob("*.yaml")):
        t = yaml.safe_load(p.read_text(encoding="utf-8"))
        names = {m["name"] for req in t.get("http", []) for m in req.get("matchers", []) if "name" in m}
        templates[t["id"]] = names
    servers = [serve(c["routes"]) for c in CASES]
    by_port = {s.server_address[1]: c for s, c in zip(servers, CASES)}
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        targets = work / "targets.txt"
        targets.write_text("".join(f"http://127.0.0.1:{port}\n" for port in by_port), encoding="utf-8")
        out = work / "results.jsonl"
        cmd, mount = nuclei_command(out)
        if mount:
            cmd += ["-l", "/out/targets.txt"]
        else:
            cmd += ["-l", str(targets)]
        cmd += ["-jsonl", "-silent", "-duc", "-ni", "-nmhe", "-c", "50", "-rl", "1000", "-timeout", "5"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            print(r.stdout, r.stderr)
            sys.exit(f"nuclei exited with {r.returncode}")
        got = {port: set() for port in by_port}
        lines = out.read_text(encoding="utf-8").splitlines() if out.exists() else []
        for line in lines:
            hit = json.loads(line)
            port = int(hit.get("port") or hit["host"].rsplit(":", 1)[-1].strip("/"))
            got[port].add((hit["template-id"], hit.get("matcher-name", "")))
    failed = 0
    seen = set()
    for port, c in by_port.items():
        found = sorted(got[port])
        seen.update(found)
        if {t for t, _ in found} != {t for t, _ in c["expect"]} or not set(c["expect"]) <= set(found):
            failed += 1
            print(f"FAIL {c['name']}: expected {c['expect']}, got {found}")
    for tid, names in templates.items():
        for name in sorted(names):
            if (tid, name) not in seen:
                failed += 1
                print(f"FAIL {tid} matcher {name} is not exercised by a case")
    version = subprocess.run(cmd[:cmd.index("-t")] + ["-version"], capture_output=True, text=True)
    ver = next((l for l in (version.stdout + version.stderr).splitlines() if "Version" in l), "").strip()
    print(f"{len(CASES)} cases, {len(templates)} templates, {failed} failed ({ver})")
    print("PASS" if not failed else "FAIL")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
