# Mergen Detection Rules and IOCs

Part of [Agentic Attack Detections](../../README.md). Shared indicators and feeds live at the repository root; the rules for behaviors that every agentic framework shows are in [`behaviors/`](../../behaviors).

**Mergen** ([TiaMEOWS/mergen](https://github.com/TiaMEOWS/mergen), version 1.2.0, reviewed at `365d7fdc`, September 21, 2026). Open-source (AGPL-3.0) "AI-powered offensive security harness": a rebrand of [CyberStrike](../cyberstrike), itself built on the OpenCode coding agent, with a terminal UI, a web console, 40+ attack skills, a large offensive knowledge base, a scope firewall and an autonomous `mergen campaign <target>` mode that runs recon, testing, confirmation and reporting with no person in the loop. Its `inject_probe` tool fires fixed XSS, template injection, command injection, SQL, NoSQL, LDAP, XPath and path traversal batteries at a request's parameters.

Its server (`mergen serve` or `mergen web`) listens on `127.0.0.1:4096` by default and needs no password unless `MERGEN_SERVER_PASSWORD` is set; it keeps CyberStrike's `cs-theme-preload-script`, so the CyberStrike exposure search finds Mergen consoles too. No vendor or CERT report of Mergen in a real intrusion was found on December 12, 2026.

| | |
|---|---|
| Tool | [TiaMEOWS/mergen](https://github.com/TiaMEOWS/mergen), reviewed at `365d7fdc` |
| Platforms | Microsoft Sentinel and Defender XDR, Sigma, Suricata, YARA |
| Docs | [What Mergen leaves behind](source-code-signals.md), [where to start](hunting-order.md) and the [coverage matrix](coverage.md) |
| Status | Experimental. Written from the source code, not from captured runs. Suricata rules tested against flows written from the source, YARA against the source tree and a synthetic audit log. Baseline every rule on your own data before alerting |

## What Mergen leaves behind

The short version. The full list is in [source-code-signals.md](source-code-signals.md).

| Signal | What it looks like | Code |
|---|---|---|
| Template injection probes | `7919*6841` in nine template syntaxes (the same as PentestCode, so its rules 3819804 to 3819806 fire too) and `{{ 7919191\|add:6841 }}` for Django | `packages/mergen/src/tool/inject-probe.ts:150-178` |
| XSS probes | `<tag/data-p=m<10 hex>>` for eleven tags | `packages/mergen/src/tool/inject-probe.ts:411-413,1125-1131` |
| User agents | Exactly `mergen` (webfetch retry after a Cloudflare challenge), `mergen/<channel>/<version>/<client>` (models.dev catalog), `mergen/<version>` (model calls) | `packages/mergen/src/tool/webfetch.ts:69-72`, `src/provider/models.ts:144-147`, `src/session/llm.ts:222` |
| Server | Clients send `x-mergen-directory`; API-only mode answers `API-only mode. Use 'mergen web' for the web interface.`; the console is titled `Mergen` | `packages/sdk/js/src/client.ts:24`, `packages/mergen/src/server/server.ts:109,575-581`, `packages/app/index.html:6` |
| Host | `mergen campaign <target>`, `mergen hackbrowser <target>`, `mergen verify`; `~/.mergen/bin/mergen`; `.mergen/firewall-audit.jsonl` and `.mergen/findings/<session>/poc/` in the project folder | `packages/mergen/src/cli/cmd/campaign.ts:42`, `install:75`, `src/scope/index.ts:72`, `src/tool/export-poc.ts:69` |

## What is in this folder

| Folder | Contents |
|---|---|
| [`sentinel/hunting/`](sentinel/hunting) | 2 KQL hunts: Mergen on a host, its probe markers and user agents in web and proxy logs |
| [`sentinel/analytics/`](sentinel/analytics) | 1 scheduled rule: the Mergen CLI on a host |
| [`sigma/`](sigma) | 2 Sigma rules: the CLI, its engagement files |
| [`suricata/`](suricata) | 8 rules: the Django template and XSS probes, its user agents, its client header, the API-only answer and the console page |
| [`yara/`](yara) | Rules for the source or binary and its firewall audit log |

Model traffic and the tools the model runs through its bash tool look like any agent; the cross-framework rules in [`behaviors/`](../../behaviors) cover them.

Indicators go in [`../../iocs/indicators.csv`](../../iocs/indicators.csv) with `framework` set to `mergen`.

## Limits

- The probe values come from `inject_probe` only. Requests the model writes itself through `http_replay`, `attack_script` or bash carry no fixed value.
- `inject_probe` and webfetch send a real Chrome 143 user agent; only the retry and its own catalog and model calls name Mergen.
- A match means Mergen, not an attacker: it is sold as a tool for authorized tests. Check who ran it and whether the test was agreed.
