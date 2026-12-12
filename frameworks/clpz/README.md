# CLPZ Detection Rules and IOCs

Part of [Agentic Attack Detections](../../README.md). Shared indicators and feeds live at the repository root; the rules for behaviors that every agentic framework shows are in [`behaviors/`](../../behaviors).

**CLPZ** is the name an AI pentest agent leaves in its traffic. The agent is [clpzcode](https://github.com/clpzbug/clpzcode), published by clpzbug in June 2026: an open-source command-line agent that takes a target and runs recon, exploitation and privilege-escalation chains with xAI, OpenAI, Gemini or Ollama models. Its built-in probes carry fixed `clpz` markers, which the [probe-marker rule](sigma/web/web_clpz_clpzcode_probe_markers.yml) matches. Most of this folder comes from the telemetry of one real intrusion: a seven-week campaign against a Brazilian government agency in October to December 2026, shared in sanitized form by the responding team. The kit names itself in its user agents (`CLPZ-PROF/1.0`, `clpz-diag/1`), in the routes it planted on the victim's API gateway (`clpz-r1046-ws`, `clpz-mtls`), in a multipart boundary (`clpzdecla…`) and in marker files (`__clpz_negative_…`). The victim is described by shape only; its name, addresses and hostnames are withheld.

The campaign in one paragraph: reconnaissance of the public web service, then scripted fraud against it from rotating addresses; a file-inclusion flaw in a report endpoint as the foothold into application servers; a backdoored login flow driven by automation on a short heartbeat; persistence planted by importing a crafted declarative config into the API gateway's exposed admin API, creating routes that relayed to internal services; code execution on the database host through a superuser database account; and data staged under `/tmp` before exfiltration through one of the planted routes.

| | |
|---|---|
| Actors | Not attributed beyond the kit's own name. Addresses across at least eight hosting providers and Brazilian residential ISPs |
| Platforms | Web server, proxy and gateway logs; Sigma and KQL |
| Status | Experimental. The campaign strings are from one intrusion's telemetry; the probe markers and WebFetch user agent are from the clpzcode source at commit `5721e23` |

## What CLPZ leaves behind

The short version. The full list, with where each signal was seen, is in [source-code-signals.md](source-code-signals.md).

| Signal | What it looks like | Seen in |
|---|---|---|
| User agents | `CLPZ-PROF/1.0`, `CLPZ-ESC2/1.0`, `CLPZ-IDOR/1.0`, `clpz-diag/1`, `clpz-limpeza/1.0`, `clpz-estado/1.0`, and a target-named `CLPZ-<target>-WEB/2.0` | Web, proxy and application logs |
| Gateway routes | `clpz-r1046-ws`, `clpz-http`, `clpz-mtls`, `clpz-int80`, `clpz-waf-probe` | Gateway admin logs, config dumps |
| Config import | `POST /admin/config` with multipart boundary `clpzdecla1b2c3d4e5f60718` | Gateway admin logs |
| URI markers | `clpzhost=` query parameter, `/clpz-probe`, `/clpz-probe-x` | Web and proxy logs |
| Headers | `X-CLPZ-R142` canary, `X-CLPZ-EL` carrying Expression-Language probes | Web and proxy logs |
| Host artifacts | `clpz_svc` database role, `/tmp/clpz_tar`, `clpz_<hex>.out`, `.clpzbkp` backups | Database host |
| Inclusion calibration | `__clpz_missing_`, `__clpz_negative_` marker names | Application logs |

## What is in this folder

| Folder | Contents |
|---|---|
| [`sigma/web/`](sigma/web) | The kit's user agents; its URI and route markers; clpzcode's probe markers |
| [`sentinel/hunting/`](sentinel/hunting) | User agents; URI, route and probe markers |
| [`sentinel/analytics/`](sentinel/analytics) | One scheduled rule over the user-agent and URI markers |
| [`zeek/intel/`](zeek/intel) | Intel framework file generated from the CSV |
| [`suricata/`](suricata) | Address rules generated from the CSV |

Indicators go in [`../../iocs/indicators.csv`](../../iocs/indicators.csv) with `framework` set to `clpz`.

## What to run instead for the steps after the kit arrives

- A web or database service starting shells and download tools: [general hunt 12](../../general/sentinel/hunting/12-web-and-database-services-starting-shells-and-download-tools.kql) and the Sigma rules in [`general/sigma/process_creation/`](../../general/sigma/process_creation). The kit's code execution on the database host came from a superuser account running shell commands through the database engine.
- Commands that read several kinds of secret files: [general hunt 19](../../general/sentinel/hunting/19-commands-reading-several-kinds-of-secret-files.kql).
- A server calling back to the address that just probed it: [general hunt 04](../../general/sentinel/hunting/04-server-calls-back-to-the-address-that-probed-it.kql).
- Three ATT&CK tactics on one host in 15 minutes: [the rule over alerts](../../behaviors/sentinel/analytics/three-attack-tactics-on-one-entity-in-15-minutes.yaml).

## Limits

- The campaign strings come from one intrusion and are not in the public clpzcode code. They are operator-chosen and can change in the next campaign; the behaviors (route planting through an exposed admin API, marker-name calibration, heartbeat automation, address rotation) are the durable part.
- The exact target-named user agents (`CLPZ-<target>-WEB/2.0` and `clpz-<target>/1.0`) are withheld because they carry the victim's system name. The `CLPZ-` and `clpz-` prefix rules match them.
- The generic user agent `medicao` (Portuguese for measurement) and `python-requests` are context, not indicators: too common to alert on.
- Low-confidence addresses may be compromised residential proxies rather than the operator's own infrastructure.
