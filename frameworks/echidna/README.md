# Echidna Detection Rules and IOCs

Part of [Agentic Attack Detections](../../README.md). Shared indicators and feeds live at the repository root; the rules for behaviors that every agentic framework shows are in [`behaviors/`](../../behaviors).

**Echidna** ([Echidna-Pentest/Echidna](https://github.com/Echidna-Pentest/Echidna), reviewed at `711128bd`, August 24, 2025). Open-source (Apache-2.0) penetration test assistance and collaboration tool. A Node.js API server holds each tester's bash shell on the Echidna host, parses the output of nmap, nikto, hydra, smbmap and other tools into a shared target tree, and suggests the next command from its template database or from an LLM (Gemini, OpenAI or a local OpenAI-compatible model, through LangChain). A Vue web console and a Node CLI are the front ends. It is meant to run on a Kali host.

Its API server listens on every interface on 8888 (plus a notification websocket on 8889) with no authentication of any kind: the login form only gates the web page, and it is off by default. Anyone who reaches 8888 can create a terminal and run commands on the Echidna host with one POST. No vendor or CERT report of Echidna in a real intrusion was found on December 12, 2026.

| | |
|---|---|
| Tool | [Echidna-Pentest/Echidna](https://github.com/Echidna-Pentest/Echidna), reviewed at `711128bd` |
| Platforms | Microsoft Sentinel and Defender XDR, Sigma, Suricata, YARA |
| Docs | [What Echidna leaves behind](source-code-signals.md), [where to start](hunting-order.md) and the [coverage matrix](coverage.md) |
| Status | Experimental. Written from the source code, not from captured runs. Suricata rules tested against flows written from the source, YARA against the source tree and a synthetic shell history. Baseline every rule on your own data before alerting |

## What Echidna leaves behind

The short version. The full list is in [source-code-signals.md](source-code-signals.md).

| Signal | What it looks like | Code |
|---|---|---|
| Shell API | `POST /terminals/<n>/shell` with `{"command": "..."}` on 8888, no authentication; `GET /terminals/<n>/shell/env` answers `{"currenthost":"...","currentcommand":"..."}` | `server/api_server/routes/shell.js:471-487`, `lib/echidnaapi.js:127` |
| Terminal prompt | Every terminal is `bash` started with `PS1=<user>@ECHIDNA$`, so the prompt is in every log answer and in the account's shell history | `server/api_server/routes/shell.js:12-13,145-153` |
| Server helpers | After each command: `for pid in $(pstree -p <pid> \| grep -oP '\(\K\d+(?=\))'); do lsof -i -a -p $pid 2>/dev/null; done \| tail -n 1` and ``lsof -a -p `(pgrep -P <pid>)`\| grep metasploit \| wc -l`` | `server/api_server/routes/shell.js:324,360` |
| AI agent | `python3 <api_server>/commands/agent_react.py` and `commands/agent_validation.py`, whose `shell_command` tool runs model-chosen commands | `server/api_server/echidna.json`, `server/api_server/routes/chats.js:170-200,328-352`, `server/api_server/commands/agent_react.py:225-260` |
| Web console | `<title>echidna-web</title>` (vue-cli takes the package name) on 8080; the Vite build is titled `Echidna` | `server/web_server/package.json:2`, `server/vue3_server/index.html` |

## What is in this folder

| Folder | Contents |
|---|---|
| [`sentinel/hunting/`](sentinel/hunting) | 2 KQL hunts: the API server on a host, its API reached over the network |
| [`sentinel/analytics/`](sentinel/analytics) | 1 scheduled rule: the API server running on a host |
| [`sigma/`](sigma) | 1 Sigma rule: the server's helper commands and its AI agent scripts |
| [`suricata/`](suricata) | 4 rules: a command sent to a terminal, the shell state answer, the terminal prompt in an answer, the web console |
| [`yara/`](yara) | Rules for the source and for its prompt in shell history |

The tools the testers run (nmap, nikto, hydra, Metasploit) look like any tester; the cross-framework rules in [`behaviors/`](../../behaviors) cover them.

Indicators go in [`../../iocs/indicators.csv`](../../iocs/indicators.csv) with `framework` set to `echidna`.

## Limits

- Echidna is a human-driven tool with AI suggestions, not an autonomous agent. A match means a tester is using it, or someone found an exposed API.
- Suricata 3817341 fires on any client that drives the API, including Echidna's own web console and CLI. Look at where the request comes from.
- The port (8888) can be changed with `PORT`. The rules do not depend on it.
