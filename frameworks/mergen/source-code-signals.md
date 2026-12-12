# What Mergen leaves behind

Mergen ([TiaMEOWS/mergen](https://github.com/TiaMEOWS/mergen); first commit September 20, 2026, "Mergen v1.0 — AI-powered offensive security harness (fork of CyberStrike, AGPL-3.0): full rebrand"; AGPL-3.0; TypeScript on Bun; package version 1.2.0; reviewed at `365d7fdc` (`365d7fdcda486871ba1841c2bf2db39d0e3ed9e2`), September 21, 2026, the head of `main` on December 12, 2026) is listed in AI Cloud Report's "46 AI pentesting frameworks for 2027". It is a rebrand of [CyberStrike](../cyberstrike), which is built on the OpenCode coding agent: `cyberstrike` became `mergen` in commands, headers, user agents and environment variables, and the web app kept CyberStrike's theme script. Its README adds an MCP Guard that audits MCP tool descriptions, evidence-bound findings, replayable PoC export, a scope firewall and an autonomous campaign mode (`README.md:22-70`).

**Fragility** says what it takes to remove a signal: *code* means editing Mergen, *config* means a setting or environment variable, *operator* means a choice made at run time. File references are to `packages/mergen/src/` unless they start with `packages/` or a top-level file name.

## How it runs

| Part | What it does | Code |
|---|---|---|
| CLI | `mergen` (terminal UI), `mergen run`, `mergen campaign <target>` (full engagement, no person in the loop), `mergen hackbrowser <target>`, `mergen verify [path]` (replays exported PoCs, exit 1 if any still works), `mergen serve`, `mergen web`, `mergen mcp audit` | `cli/cmd/campaign.ts:42`, `cli/cmd/hackbrowser.ts:10`, `cli/cmd/verify.ts:18`, `cli/cmd/serve.ts`, `cli/cmd/web.ts` |
| Install | `curl -fsSL https://mergen.dev/install.sh \| bash` into `~/.mergen/bin`; the npm launcher `bin/mergen` honours `MERGEN_BIN_PATH` | `install:24,75`, `packages/mergen/bin/mergen` |
| Server | Hono server on `--port` 4096 and `--hostname` 127.0.0.1 by default (`--mdns` switches to 0.0.0.0 and publishes `mergen-<port>` as an `_http._tcp` service). With no `MERGEN_SERVER_PASSWORD` every request is allowed; with one, remote requests need Basic auth (user `mergen` by default) but `/`, `/assets/` and static files stay open. CORS allows the header `x-mergen-directory` | `cli/network.ts:4-30`, `server/mdns.ts:16-20`, `server/server.ts:109-140` |
| Web console | `packages/app`, titled `Mergen`, with CyberStrike's `<script id="cs-theme-preload-script" src="/cs-theme-preload.js">`. `mergen serve` answers every non-API path with `{"error":"API-only mode. Use 'mergen web' for the web interface."}` and 404 | `packages/app/index.html:6,31`, `server/server.ts:575-581` |
| Scope firewall | `scope.json` or `.mergen/scope.json` in the project; blocked or warned tool calls go to `.mergen/firewall-audit.jsonl` as `{"time":...,"tool":...,"action":"blocked"\|"warned","violations":[...]}`. Off with `MERGEN_DISABLE_SCOPE_FIREWALL=1` | `scope/index.ts:14,44,70-77` |
| Findings | `export_poc` writes curl `.sh` and Python `.py` replays to `.mergen/findings/<session>/poc/` | `tool/export-poc.ts:19-30,69` |
| Model | Any provider OpenCode supports. Requests to OpenRouter-style gateways carry `HTTP-Referer: https://mergen.dev/` and `X-Title: mergen`; model calls carry `User-Agent: mergen/<version>` | `provider/provider.ts:377-378,476-477`, `session/llm.ts:222` |

## Signals on the target side

| Signal | What it looks like | Code | Fragility |
|---|---|---|---|
| SSTI probes | `7919*6841` wrapped as `{{ }}`, `${ }`, `#{ }`, `<%= %>`, `@( )`, `%{ }`, `*{ }`, `[[${ }]]` and `{{= }}`, then `{{ 7919191\|add:6841 }}` (Django) and `{% set _p=7919*6841 %}{{_p}}`. It looks for 54173879 or 7926032 in the answer. Sent as query or form values. `7919*6841` is the same as PentestCode's (both took it from CyberStrike); `7919191` is only here | `tool/inject-probe.ts:145-183` | Code |
| XSS probes | First a nonce `m<10 hex>`, then one request per tag: `<script/data-p=m<hex>>`, `<img/data-p=...>`, `<svg/...>`, `<body/...>`, `<style/...>`, `<details/...>`, `<a/...>`, `<marquee/...>`, `<input/...>`, `<iframe/...>`, `<image/...>`; then `<svg onload=alert(m<hex>)>` and similar | `tool/inject-probe.ts:39-60,411-413,1124-1153` | Code |
| Command injection probes | `id`, `i''d`, `i\d`, `ver`, `v^er` behind `;`, `\|`, `&&`, `\|\|`, `&`, `$( )`, backticks, a newline, `'; ` and `"; `. Common shapes, context only | `tool/inject-probe.ts:191-208` | Code |
| Path traversal probes | Twelve `../` (or `..\`, `..%2f`, `..%5c`, `%2e%2e%2f`, `..%252f`, `....//`, `....\\`, `....\/`) before `etc/passwd`, `windows/win.ini` or `windows/system32/drivers/etc/hosts` | `tool/inject-probe.ts:217-250` | Code |
| SQL, NoSQL, LDAP, XPath | Boolean pairs such as `'/**/AND/**/'1'='1` / `'1'='2`, `*)(cn=*)` / `*)(cn=z%zznomatch)`, `$regex` `.*` / `^zzNoMatch$` | `tool/inject-probe.ts:290-410,1589` | Code |
| User agent of probes and webfetch | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36`, a real Chrome string | `tool/webfetch.ts:59-64` | Code |
| Webfetch retry | After a 403 with `cf-mitigated: challenge`, the same request again with `User-Agent: mergen` | `tool/webfetch.ts:68-72` | Code |

## Signals on the operator's network and host

| Signal | What it looks like | Code | Fragility |
|---|---|---|---|
| Catalog fetch | `GET https://models.dev/api.json` with `User-Agent: mergen/<channel>/<version>/<client>` (channel `local` for a source build). Off with `MERGEN_DISABLE_MODELS_FETCH` | `provider/models.ts:119-147`, `installation/index.ts:193-194` | Code, config |
| Model calls | `User-Agent: mergen/<version>`; `HTTP-Referer: https://mergen.dev/` and `X-Title: mergen` to gateways (TLS, needs a decrypting proxy) | `session/llm.ts:222`, `provider/provider.ts:377-378` | Code |
| Client to server | Every SDK request carries `x-mergen-directory: <url-encoded project path>` | `packages/sdk/js/src/client.ts:24`, `packages/sdk/js/src/v2/client.ts:26` | Code |
| Files | `~/.mergen/bin/mergen`, `.mergen/scope.json`, `.mergen/firewall-audit.jsonl`, `.mergen/findings/<session>/poc/*.sh` and `*.py` | `install:75`, `scope/index.ts:44,72`, `tool/export-poc.ts:69` | Code |
