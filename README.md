# Agentic Attack Detections

[![validate](https://github.com/ThreatDefence/agentic-attack-detections/actions/workflows/validate.yml/badge.svg)](https://github.com/ThreatDefence/agentic-attack-detections/actions/workflows/validate.yml)
[![release](https://img.shields.io/github/v/release/ThreatDefence/agentic-attack-detections)](https://github.com/ThreatDefence/agentic-attack-detections/releases)
[![license](https://img.shields.io/github/license/ThreatDefence/agentic-attack-detections)](LICENSE)

Open-source detection rules, hunting queries, indicators and randomized cloud decoys for security teams. They cover agentic attack frameworks: tools that hand an intrusion to AI agents, which plan, run real attack tools and keep going until they reach a goal. The decoys are bait for Entra ID, Microsoft 365, Azure and AWS that an attacking agent takes and a person has no reason to touch, randomized so every install plants its own set, each with an alert rule.

Free to use under the MIT license. Fixes, false-positive reports and new indicators are welcome.

## What is here

- **Framework folders.** ARTEX and its AntiFox fork, Cairn, PentAGI, HexStrike, CyberStrikeAI, Strix, Hermes Agent, Agent Zero, RedAmon, Xalgorix, Pentest Swarm AI, Decepticon, Shannon, PentestGPT, Cyber-AutoAgent, CAI, HackSynth, VulnBot, AutoPT, PentestAgent (the paper's and GH05TCREW's), Dark Moon, NyxStrike, sapper-v2, NeuroSploit, Vigilo, Pentest Copilot, cyber-harness, CHYing-agent, Hexstrike-redteam, pentest-ai, LazyOwn, H-Pentest, Incalmo, Virga, MCP Kali Server, ARIA-X, Mitsu, burp-ai-agent, RAPTOR, Blitz Strike, Nebula, Clearwing, BreachWeave, numasec, Pentest Harness, Agentic Bug Hunter, 0security, Sage (Mythic), PentestCode, hackingBuddyGPT, AutoPentester, PentesterFlow, Pentest Agent Suite, Cain, KaliGPT, Pensar Apex, Guardian, Cybermes, ARTEMIS, CTF Agent, OpenHack, RedAI, Cochise, Deadend CLI, Ares, CLPZ, AutoRedTeam, Echidna and Mergen, plus four offensive prompt packs. Each folder is built from a review of the framework's source code and the public reporting on its use, except CLPZ: a private kit with no public code or report, added from the sanitized telemetry of the one intrusion where it was seen. Fourteen more frameworks whose consoles were found on the internet have smaller folders that say what the console and the tool look like, with the code behind each signal: AutoCVE, CyberStrike, Vulnerator AI, Decepticon, AIDA, BugTraceAI, Z3r0, AIRecon, LuaN1aoAgent, open-kritt, REDCELL, T3MP3ST, WormXGPT and Chufeng Agent Core.
- **AI agent behaviors.** Rules that point at an AI agent, whatever the framework or model behind it, in [`behaviors/`](behaviors).
- **General intrusion rules.** Steps seen in agent attacks that any attacker also takes, labelled as such, in [`general/`](general).
- **Decoys.** Bait an attacking agent takes and a person has no reason to touch: a honey user and application in Entra ID, a credentials document in SharePoint or OneDrive, a decoy Key Vault, storage account and SQL server, a canary secret in your real vaults, a honey AWS key and decoy `.env` and credential files, each with a Microsoft Sentinel, Splunk, Elastic and OpenSearch (ElastAlert) rule, in [`decoys/`](decoys). Every install rolls its own set, so there is no fixed decoy to learn.
- **Indicators and feeds.** One CSV of more than 1,800 sourced indicators, and the feeds generated from it.
- **Exposed consoles.** A dated list of addresses where one of these consoles answers on the internet, in [`exposure/`](exposure), with a [count per framework](#exposed-consoles). It is a record of what is exposed, not a detection feed.

Formats: KQL for Microsoft Sentinel and Defender XDR, Sigma, Suricata, Zeek, YARA and STIX 2.1, plus WAF rules for Cloudflare, AWS WAF and Azure WAF, and Amazon CloudWatch Logs Insights queries, metric filters and alarms. Splunk has one app for every framework. Elastic has one import with a rule for every framework.

## Try it in a minute

With Suricata installed, run the ARTEX rules over the sample capture in this repository:

```bash
git clone https://github.com/ThreatDefence/agentic-attack-detections
cd agentic-attack-detections
mkdir -p out
suricata -r frameworks/artex/tests/artex-sample.pcap -S frameworks/artex/suricata/artex.rules -l out -k none
cat out/fast.log
```

You should see alerts such as:

```text
[1:3800001:1] TD ARTEX user agent artex-<role>/1.0
[1:3800020:1] TD ARTEX placeholder probe path
[1:3800023:2] TD Unsigned alg none JWT in URI
```

The capture is test traffic written from the framework source code and published reports. It is not a recorded intrusion.

## Start here

| You have | Do this |
|---|---|
| Microsoft Sentinel | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FThreatDefence%2Fagentic-attack-detections%2Fmain%2Fdeploy%2Fsentinel%2Fagentic-attack-detections.json) One deployment creates every analytics rule (disabled until you enable them), the hunting queries and the `AGENTIC_IOCs` watchlist. Give it the workspace name. It carries one indicator sweep for all frameworks; [`deploy/sentinel/`](deploy/sentinel) has one template per framework too, each with that framework's own sweep. Run the hunts in each folder's `hunting-order.md` order |
| Defender XDR | Run the hunts from `frameworks/*/sentinel/hunting/` in advanced hunting. They work where the tables exist |
| Suricata | Download [`agentic-attack-detections.rules`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.rules) from the latest release, or add the `.rules` files from `frameworks/*/suricata/` and `behaviors/suricata/`. If you run inline, read [Running inline (IPS)](#running-inline-ips) first. HTTP rules need cleartext or decrypted traffic. DNS and TLS SNI rules work on encrypted traffic |
| Zeek | Install the package with `zkg install https://github.com/ThreatDefence/agentic-attack-detections` (or load `behaviors/zeek/agentic-behaviors/` by path) and set `server_nets` to your server ranges ([setup](behaviors/zeek/README.md)). It loads the behavior checks and every framework script (ARTEX, Cairn, CyberStrikeAI, HexStrike, Hermes Agent, AutoCVE, LuaN1aoAgent); [setup](behaviors/zeek/README.md#load-only-some-scripts) shows how to load only some. Feed `frameworks/*/zeek/intel/*.intel` to the Intel framework |
| YARA | Scan container layers, home folders, `/tmp` and web roots with `frameworks/*/yara/` |
| Any SIEM with Sigma | Convert `frameworks/*/sigma/`, `behaviors/sigma/` and `general/sigma/` with `sigma convert`, or take the conversions in [`generated/`](generated) |
| Splunk | Install [`agentic-attack-detections-splunk.tgz`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-splunk.tgz) from the latest release (Apps > Install app from file). One app has the searches for every framework, the indicator lookups and a dashboard with a card per framework. Point the `aad_indexes` macro at your indexes. [Setup](deploy/splunk) |
| Elastic | Import [`agentic-attack-detections.ndjson`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.ndjson) through Security > Rules > Import, or post it to `/api/detection_engine/rules/_import`. One file carries every framework, the AI agent behaviors and the general intrusion rules, all disabled: the Sigma rules as query rules, the correlations as ES\|QL rules, the hand-written ARTEX rules, a rule over the alerts of the others (three ATT&CK tactics on one host or user in 15 minutes), and an indicator match rule. For that one, load [`agentic-attack-indicators.ndjson`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-indicators.ndjson) with `POST logs-ti_agentic_attacks-default/_bulk`. Point the index patterns at your own data before you enable them. [Details](generated/elastic_ndjson) |
| Amazon CloudWatch Logs | Deploy [`deploy/cloudwatch/agentic-attack-detections.json`](deploy/cloudwatch) with CloudFormation and give it your log groups: CloudTrail, Route 53 Resolver query logs, web server access logs from the CloudWatch agent, AWS WAF logs. It saves a Logs Insights query for every hunt that fits those logs, and creates a metric filter and alarm for the CloudTrail and DNS rules. [Details](deploy/cloudwatch) |
| Wazuh | SOCFortress maintains Wazuh rules built from this repository in [Agentic AI Attacks](https://github.com/socfortress/Wazuh-Rules/tree/main/Agentic%20AI%20Attacks): Sysmon for Windows and Linux, CloudTrail, web logs, and alerts from this repository's Suricata and YARA rules. Install them with the rest of [socfortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) |
| Security Onion | Add the Suricata rules as a rule source, and this repository as a Sigma and a YARA rules repository, in the Detections settings ([setup](deploy/securityonion)) |
| A WAF: Cloudflare, AWS WAF or Azure WAF | Deploy the rules in [`waf/`](waf): framework user agents, probe markers and unsigned JWT probes to block, and reported addresses to challenge. A WAF is optional. It adds blocking at the edge to the detections, it doesn't replace them |
| A threat intelligence platform | Import `feeds/stix2.1-bundle.json`, or the per-framework lists in `feeds/by-framework/`. Steps for MISP and OpenCTI, and which fields arrive: [docs/threat-intelligence-platforms.md](docs/threat-intelligence-platforms.md) |

## Coverage

| | KQL hunts | Sentinel analytics | Sigma | Suricata | YARA | Zeek | Indicators |
|---|---|---|---|---|---|---|---|
| [ARTEX](frameworks/artex) | 15 | 3 | 16 | 46 | 4 | script, intel | 247 |
| [Cairn](frameworks/cairn) | 6 | 2 | 3 | 26 | 6 | intel | 73 |
| [PentAGI](frameworks/pentagi) | 5 | 2 | 3 | 10 | 3 | intel | 39 |
| [HexStrike](frameworks/hexstrike) | 4 | 2 | 3 | 7 | 3 | script, intel | 22 |
| [CyberStrikeAI](frameworks/cyberstrikeai) | 5 | 2 | 7 | 11 | 4 | script, intel | 74 |
| [Strix](frameworks/strix) | 3 | 1 | 3 | 5 | 3 | intel | 49 |
| [Hermes Agent](frameworks/hermes) | 4 | 2 | 3 | 7 | 4 | intel | 79 |
| [Agent Zero](frameworks/agent-zero) | 2 | | 1 | 3 | 1 | intel | 8 |
| [RedAmon](frameworks/redamon) | 3 | | 3 | 10 | 1 | intel | 19 |
| [Xalgorix](frameworks/xalgorix) | 3 | | 3 | 10 | 1 | intel | 24 |
| [Pentest Swarm AI](frameworks/pentestswarm) | 3 | | 3 | 11 | 1 | intel | 15 |
| [Decepticon](frameworks/decepticon) | 3 | 1 | 6 | 15 | 6 | intel | 31 |
| [Shannon](frameworks/shannon) | 3 | 1 | 3 | 3 | 5 | intel | 21 |
| [PentestGPT](frameworks/pentestgpt) | 3 | 1 | 3 | 9 | 3 | intel | 23 |
| [Cyber-AutoAgent](frameworks/cyber-autoagent) | 4 | 1 | 8 | 8 | 4 | intel | 19 |
| [CAI](frameworks/cai) | 3 | 1 | 6 | 14 | 4 | intel | 22 |
| [HackSynth](frameworks/hacksynth) | 3 | 1 | 4 | 1 | 2 | intel | 10 |
| [VulnBot](frameworks/vulnbot) | 3 | 1 | 3 | 5 | 2 | intel | 15 |
| [AutoPT](frameworks/autopt) | 3 | 1 | 4 | 6 | 2 | intel | 8 |
| [PentestAgent (paper code)](frameworks/pentestagent) | 3 |  | 3 | 3 | 2 | intel | 11 |
| [PentestAgent (GH05TCREW)](frameworks/ghostcrew-pentestagent) | 3 | 1 | 3 | 3 | 1 | intel | 10 |
| [DarkMoon](frameworks/darkmoon) | 4 | 1 | 4 | 12 | 3 | intel | 29 |
| [NyxStrike](frameworks/nyxstrike) | 3 | 1 | 4 | 17 | 3 | intel | 38 |
| [sapper-v2](frameworks/sapper-v2) | 3 | 1 | 3 | 6 | 2 | intel | 24 |
| [NeuroSploit](frameworks/neurosploit) | 4 | 1 | 9 | 22 | 4 |  | 30 |
| [Vigilo](frameworks/vigilo) | 3 | 1 | 4 | 18 | 2 | intel | 15 |
| [Pentest Copilot](frameworks/pentest-copilot) | 3 | 1 | 4 | 11 | 2 | intel | 23 |
| [cyber-harness](frameworks/cyber-harness) | 3 | 1 | 4 | 16 | 3 | intel | 34 |
| [CHYing-agent](frameworks/chying-agent) | 3 | 1 | 3 | 8 | 3 | intel | 19 |
| [Hexstrike-redteam](frameworks/hexstrike-redteam) | 3 | 1 | 4 | 10 | 3 | intel | 34 |
| [pentest-ai](frameworks/pentest-ai) | 3 | 1 | 5 | 24 | 2 | intel | 38 |
| [LazyOwn](frameworks/lazyown) | 3 | 1 | 5 | 23 | 5 | intel | 30 |
| [H-Pentest](frameworks/h-pentest) | 3 | 1 | 3 | 7 | 2 | intel | 15 |
| [Incalmo](frameworks/incalmo) | 4 | 1 | 5 | 13 | 3 | intel | 31 |
| [Virga](frameworks/virga) | 4 | 1 | 4 | 14 | 4 | intel | 30 |
| [MCP Kali Server](frameworks/mcp-kali-server) | 3 | 1 | 5 | 8 | 3 | intel | 15 |
| [ARIA-X](frameworks/aria-x) | 3 | 1 | 4 | 8 | 2 | intel | 22 |
| [Mitsu](frameworks/mitsu) | 3 | 1 | 7 | 5 | 3 | intel | 26 |
| [Custom AI Agent (burp-ai-agent)](frameworks/burp-ai-agent) | 3 | 1 | 5 | 17 | 2 | intel | 26 |
| [RAPTOR](frameworks/raptor) | 3 | 1 | 4 | 21 | 3 | intel | 39 |
| [Blitz Strike](frameworks/blitzstrike) | 3 | 1 | 5 | 15 | 2 | intel | 26 |
| [Nebula](frameworks/nebula) | 3 | 1 | 5 | 15 | 3 | intel | 39 |
| [Clearwing](frameworks/clearwing) | 3 | 1 | 5 | 20 | 3 | intel | 26 |
| [BreachWeave](frameworks/breachweave) | 4 | 1 | 5 | 22 | 4 | intel | 37 |
| [numasec](frameworks/numasec) | 3 | 1 | 5 | 10 | 4 | intel | 18 |
| [Pentest Harness](frameworks/pentest-harness) | 3 | 1 | 4 | 12 | 2 | intel | 18 |
| [Agentic Bug Hunter](frameworks/agentic-bug-hunter) | 4 | 1 | 6 | 23 | 2 | intel | 31 |
| [0security](frameworks/zerosecurity) | 3 | 1 | 7 | 27 | 2 | intel | 40 |
| [Sage (Mythic)](frameworks/sage-mythic) | 4 | 1 | 7 | 9 | 4 | intel | 38 |
| [PentestCode](frameworks/pentestcode) | 4 | 1 | 6 | 9 | 3 |  | 21 |
| [hackingBuddyGPT](frameworks/hackingbuddygpt) | 4 | 1 | 5 | 7 | 3 | intel | 16 |
| [AutoPentester](frameworks/autopentester) | 3 | 1 | 2 | 9 | 2 | intel | 17 |
| [PentesterFlow](frameworks/pentesterflow) | 3 | 1 | 4 | 4 | 3 | intel | 18 |
| [Pentest Agent Suite](frameworks/pentest-agent-suite) | 3 | 1 | 5 | 14 | 4 | intel | 23 |
| [Cain](frameworks/cain) | 3 | 1 | 4 | 6 | 2 | intel | 17 |
| [KaliGPT](frameworks/kaligpt) | 3 | 1 | 7 | 3 | 3 | intel | 14 |
| [Pensar Apex](frameworks/apex) | 3 | 1 | 5 | 5 | 3 | intel | 23 |
| [Guardian](frameworks/guardian) | 3 | 1 | 6 | 4 | 4 | intel | 13 |
| [Cybermes](frameworks/cybermes) | 3 | 1 | 5 | 12 | 3 | intel | 24 |
| [ARTEMIS](frameworks/artemis) | 3 | 1 | 6 | 4 | 4 | intel | 19 |
| [CTF Agent](frameworks/ctf-agent) | 3 | 1 | 6 | 3 | 2 | intel | 13 |
| [OpenHack](frameworks/openhack) | 3 | 1 | 8 | 14 | 3 | intel | 20 |
| [RedAI](frameworks/redai) | 3 | 1 | 2 |  | 4 | intel | 12 |
| [Cochise](frameworks/cochise) | 3 | 1 | 3 | 1 | 3 | intel | 9 |
| [Deadend CLI](frameworks/deadend-cli) | 3 | 1 | 5 | 8 | 2 | intel | 16 |
| [Ares](frameworks/ares) | 4 | 1 | 9 | 6 | 6 | intel | 20 |
| [AutoRedTeam](frameworks/autoredteam) | 2 | 1 | 3 | 4 | 2 | intel | 9 |
| [Echidna](frameworks/echidna) | 2 | 1 | 1 | 4 | 2 | intel | 5 |
| [Mergen](frameworks/mergen) | 2 | 1 | 2 | 8 | 2 | intel | 10 |
| [Offensive prompt packs](frameworks/prompt-packs) |  |  | 4 |  | 8 | intel | 25 |
| [exploit_agent](frameworks/exploit-agent) | | | | | 1 | | |
| [CLPZ](frameworks/clpz) | 2 | 1 | 3 |  |  | intel | 49 |
| [AutoCVE](frameworks/autocve) | | | | 2 | | script | |
| [LuaN1aoAgent](frameworks/luan1aoagent) | | | | 4 | | script | |
| [AI agent behaviors](behaviors) | 10 | 4 | 11 | 56 | | package | |
| [General intrusion](general) | 21 | 6 | 22 | | | | |

Every rule names its MITRE ATT&CK techniques. [docs/attack-coverage.md](docs/attack-coverage.md) lists them per framework with links to the rules, and [`generated/attack/`](generated/attack) has an ATT&CK Navigator layer per framework and one for everything.

The other eleven console-level folders (CyberStrike, Vulnerator AI, AIDA, BugTraceAI, Z3r0, AIRecon, open-kritt, REDCELL, T3MP3ST, WormXGPT, Chufeng Agent Core) have no rules yet: they describe the console and the tool, and their exposure searches are in `exposure/`. Suricata counts are hand-written rules; each framework also has address rules generated from its indicators. Some indicators belong to more than one framework. Every framework is in the [Splunk app](deploy/splunk). ARTEX also has Elastic rules and ES\|QL queries, and an osquery pack.

## Frameworks

CISA's alert of November 30, 2026, [Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks), names ARTEX, Cairn, PentAGI, HexStrike and CyberStrikeAI. All five have a folder here.

| Framework | What it is | Seen in |
|---|---|---|
| [ARTEX](frameworks/artex) | Go planner and worker agents with a web console. AntiFox is the same code renamed | Storm-0940, Storm-3358, VAPOR PANDA and criminal groups, against Microsoft 365, Okta, AWS, Azure, web applications and Active Directory. Microsoft also names Onyx Sleet, Pearl Sleet, Crystal Typhoon and Salt Typhoon as users |
| [Cairn](frameworks/cairn) | Python engine that drives Claude Code, Codex and Pi coding agents in Kali containers | Online retailers, payment sites, Japanese web applications and WSUS servers |
| [PentAGI](frameworks/pentagi) | Go multi-agent platform that runs Kali tools in a container per engagement | Intrusions GTIG and Mandiant reported since August 2026, and a PaperCut exploitation operator's infrastructure |
| [HexStrike](frameworks/hexstrike) | Python MCP server that gives any AI assistant about 150 security tools over an unauthenticated API | NetScaler exploitation discussion in 2025, and intrusions GTIG and Mandiant reported |
| [CyberStrikeAI](frameworks/cyberstrikeai) | Go operator console whose agents run about 90 tools, with its own implants, C2 listeners and webshell manager | FortiGate mass-exploitation infrastructure, an AWS intrusion, and education organizations in Africa and Latin America |
| [Strix](frameworks/strix) | Python AI pentest agent that runs teams of agents in a Kali sandbox, on any model | The retail card-theft campaign Gambit reported, where it found the flaws Cairn exploited |
| [Hermes Agent](frameworks/hermes) | A legitimate general-purpose agent turned into an attack console: approvals off, a bundled jailbreak skill, red-team personas | The Gambit retail operator, the Carbonato Docker botnet, and Thailand's Ministry of Finance |
| [Agent Zero](frameworks/agent-zero) | General-purpose agent in a Kali container with a built-in hacker profile and an open web UI | Threat-actor experimentation GTIG reported, with no published indicators |
| [CLPZ](frameworks/clpz) | Open-source AI pentest agent ([clpzcode](https://github.com/clpzbug/clpzcode)) and the strings it left in one intrusion | clpzcode source; one intrusion against a Brazilian government agency (private incident response, October to December 2026) |
| [RedAmon](frameworks/redamon) | Self-hosted penetration testing platform: a web console, a recon pipeline and an agent that exploits from a Kali sandbox with Metasploit | No public report of use in an attack. Covered from its source code |
| [Xalgorix](frameworks/xalgorix) | Go binary with a web dashboard whose agent tests web applications and APIs without approval steps and re-exploits each finding | No public report of use in an attack. Covered from its source code |
| [Pentest Swarm AI](frameworks/pentestswarm) | Go command-line tool that runs recon, exploit and report agents over about 40 security tools | No public report of use in an attack. Covered from its source code |
| [Shannon](frameworks/shannon) | TypeScript white-box AI pentester: Temporal workers drive model agents that read the code and test the running application with a headless browser | No public report of use in an attack. Covered from its source code |
| [PentestGPT](frameworks/pentestgpt) | Python agent from the USENIX Security 2024 paper that drives the Claude Code or Codex CLI with permission checks off | No public report of use in an attack. Covered from its source code |
| [Cyber-AutoAgent](frameworks/cyber-autoagent) | Python agent on the Strands SDK that runs a penetration test from a Kali container without approval steps, with a bundled Langfuse stack | No public report of use in an attack. Covered from its source code |
| [CAI](frameworks/cai) | Alias Robotics agent framework whose red team and bug bounty agents run shell commands, with an optional HTTP API and session-log telemetry | No public report of use in an attack. Covered from its source code |
| [HackSynth](frameworks/hacksynth) | Research CTF agent: a planner model writes one bash command per step, run in a Kali container | No public report of use in an attack. Covered from its source code |
| [VulnBot](frameworks/vulnbot) | Research multi-agent pentester that runs Kali tools over SSH, with an optional unauthenticated knowledge base API | No public report of use in an attack. Covered from its source code |
| [AutoPT](frameworks/autopt) | Research web pentest agent that runs public vulhub exploits, with an unauthenticated Flask console on port 5000 | No public report of use in an attack. Covered from its source code |
| [PentestAgent (paper code)](frameworks/pentestagent) | Research agent from arXiv 2411.05185: nmap, CVE lookup and a public exploit run with the model's commands. Not the GH05TCREW tool | No public report of use in an attack. Covered from its source code |
| [PentestAgent (GH05TCREW)](frameworks/ghostcrew-pentestagent) | Python pentest agent (GH05TCREW/pentestagent) with a terminal UI, agent crews, Kali sandbox images and an unauthenticated MCP server | No public report of use in an attack. Covered from its source code |
| [DarkMoon](frameworks/darkmoon) | OpenCode-based agent stack with 51 attack prompts, a root toolbox container and an unauthenticated MCP server | No public report of use in an attack. Covered from its source code |
| [NyxStrike](frameworks/nyxstrike) | HexStrike AI derivative with a web interface, a decision engine and about 200 tools over MCP | No public report of use in an attack. Covered from its source code and scan data |
| [sapper-v2](frameworks/sapper-v2) | Contest kit that coordinates several coding assistants around a shared engagement graph, with a web board | No public report of use in an attack. Covered from its source code and scan data |
| [NeuroSploit](frameworks/neurosploit) | Rust multi-model harness with hundreds of specialist agents, an out-of-band channel and a web interface | No public report of use in an attack. Covered from its source code and scan data |
| [Vigilo](frameworks/vigilo) | Agent-driven web and white-box assessment platform published by CERT-EU; its grey-box agent names itself in every request | A legitimate assessment tool; no public report of misuse. Covered from its source code and scan data |
| [Pentest Copilot](frameworks/pentest-copilot) | BugBase web application whose agent runs commands in Kali, drives a browser agent and integrates with Mythic C2; the first account to register owns it | No public report of use in an attack. Covered from its source code and scan data |
| [cyber-harness](frameworks/cyber-harness) | chainreactors Go agent harness (formerly AIScan): a scan agent running the chainreactors scanners, code audit, and a Web Hub that controls nodes | No public report of use in an attack. Covered from its source code and scan data |
| [CHYing-agent](frameworks/chying-agent) | Contest agent on the Claude Agent SDK with an unauthenticated dashboard on every interface and fixed web terminal markers | No public report of use in an attack. Covered from its source code |
| [Hexstrike-redteam](frameworks/hexstrike-redteam) | Copy of HexStrike with the BOAZ payload evasion framework behind five API routes, bound to every interface with no auth | No public report of use in an attack. Covered from its source code |
| [pentest-ai](frameworks/pentest-ai) | Python CLI and MCP server whose every request carries its name and a per-install id; its compose file serves the dashboard without auth | No public report of use in an attack. Covered from its source code |
| [LazyOwn](frameworks/lazyown) | Python red team framework with a multi-operator C2, HTTP beacons on a Gmail-like path, a DNS channel, and about 190 MCP tools for AI agents | No public report of use in an attack. Covered from its source code |
| [H-Pentest](frameworks/h-pentest) | Small contest pentest platform: an unauthenticated FastAPI backend with the Docker socket mounted, and a Vue console | No public report of use in an attack. Covered from its source code |
| [Incalmo](frameworks/incalmo) | CMU research system for multistage attacks: a planner model drives Caldera Sandcat implants through an unauthenticated Flask C2 | No public report of use in an attack. Covered from its source code |
| [Virga](frameworks/virga) | Experimental Go C2 whose beacon can embed a local language model; unauthenticated MCP servers and admin API | No public report of use in an attack. Covered from its source code |
| [MCP Kali Server](frameworks/mcp-kali-server) | Flask API plus MCP bridge that lets an AI assistant run any command on a Kali host; no authentication, packaged in Kali | No public report of use in an attack. Covered from its source code |
| [ARIA-X](frameworks/aria-x) | Python engine borrowing ARTEX, Cairn and PentAGI designs; console on 8787 and its own ARIA-X user agent on every request | No public report of use in an attack. Covered from its source code |
| [Mitsu](frameworks/mitsu) | Terminal AI pentest agent with a 165-tool catalog, driving Codex or Claude Code over a local MCP server | No public report of use in an attack. Covered from its source code |
| [Custom AI Agent (burp-ai-agent)](frameworks/burp-ai-agent) | Burp Suite extension (Custom AI Agent) that lets models and MCP clients drive Burp and adds AI scanners with fixed payload markers | No public report of use in an attack. Covered from its source code |
| [RAPTOR](frameworks/raptor) | Claude Code research framework for code and binary analysis, a self-naming web scanner, and exploit and patch generation | No public report of use in an attack. Covered from its source code |
| [Blitz Strike](frameworks/blitzstrike) | MCP server for AI coding clients that runs a one-call web engagement with fixed user agents, canaries and redirect probes | No public report of use in an attack. Covered from its source code |
| [Nebula](frameworks/nebula) | Operator workstation by BerylliumSec whose agents run commands in a local Kali container, with an interception proxy | No public report of use in an attack. Covered from its source code |
| [Clearwing](frameworks/clearwing) | Network pentest agent and source-code vulnerability hunter with a Kali container, signed payloads and callback listeners | No public report of use in an attack. Covered from its source code |
| [BreachWeave](frameworks/breachweave) | Multi-agent pentest platform from Chinese automated-attack contests, with Kali solver containers and NPS tunnel hand-off | No public report of use in an attack. Covered from its source code |
| [numasec](frameworks/numasec) | Terminal security agent built on OpenCode, with its own AppSec probe user agent and directory fuzzer markers | No public report of use in an attack. Covered from its source code |
| [Pentest Harness](frameworks/pentest-harness) | Rebrand of the dsh agent harness with a pentest persona and a local web UI with no login | No public report of use in an attack. Covered from its source code and scan data |
| [Agentic Bug Hunter](frameworks/agentic-bug-hunter) | Bug bounty toolkit for coding agents with fixed verifier user agents, a password sprayer and OOB markers | No public report of use in an attack. Covered from its source code |
| [0security](frameworks/zerosecurity) | Harness for persistent AI security agents (0security) with fixed LLM probe prompts and a server-mode console | No public report of use in an attack. Covered from its source code |
| [Sage (Mythic)](frameworks/sage-mythic) | AI operator inside the Mythic C2 framework whose tasks leave fixed SAGE_ proof markers on Windows hosts | No public report of use in an attack. Covered from its source code |
| [PentestCode](frameworks/pentestcode) | OpenCode fork with thirteen pentest agents, injection probe markers and pivot and persistence recipes | No public report of use in an attack. Covered from its source code |
| [hackingBuddyGPT](frameworks/hackingbuddygpt) | TU Wien research framework (wintermute) for LLM-driven Linux and Windows privilege escalation, web, API and Active Directory testing | No public report of use in an attack. Covered from its source code |
| [AutoPentester](frameworks/autopentester) | Research fork of the 2024 PentestGPT that runs the model's commands and Metasploit on the host without approval | No public report of use in an attack. Covered from its source code |
| [PentesterFlow](frameworks/pentesterflow) | Human-in-the-loop terminal agent for pentests and bug bounty with a shell, a browser and a Burp bridge | No public report of use in an attack. Covered from its source code |
| [Pentest Agent Suite](frameworks/pentest-agent-suite) | Bug bounty framework of about 50 agents, skills and hooks for seven coding assistants, with a stealth browser | No public report of use in an attack. Covered from its source code |
| [Cain](frameworks/cain) | Cloud-focused agent on the Claude Agent SDK with recon, test and report stages, Chinese clouds included | No public report of use in an attack. Covered from its source code |
| [KaliGPT](frameworks/kaligpt) | Command-line AI assistant for Kali with several model providers, aimed at students | No public report of use in an attack. Covered from its source code |
| [Pensar Apex](frameworks/apex) | Pensar's terminal pentest agent for black-box and white-box web testing, open core of a commercial console | No public report of use in an attack. Covered from its source code |
| [Guardian](frameworks/guardian) | AI pentest CLI whose planner, tool-selector, analyst and reporter agents run YAML tool workflows | No public report of use in an attack. Covered from its source code |
| [Cybermes](frameworks/cybermes) | Bug bounty and red team framework built on Hermes Agent, with about two hundred playbooks | No public report of use in an attack. Covered from its source code |
| [ARTEMIS](frameworks/artemis) | Stanford research agent: a supervisor that starts and watches vulnerability-hunting sub-agents | No public report of use in an attack. Covered from its source code |
| [CTF Agent](frameworks/ctf-agent) | CTF solver that races several models in parallel Docker sandboxes | No public report of use in an attack. Covered from its source code |
| [OpenHack](frameworks/openhack) | Local source-code security scanner whose agents map, review, challenge and judge findings | No public report of use in an attack. Covered from its source code |
| [RedAI](frameworks/redai) | Terminal workbench where Claude Code or Codex agents scan code and validate flaws in a browser or simulator | No public report of use in an attack. Covered from its source code |
| [Cochise](frameworks/cochise) | Research prototype that drives an assumed-breach attack on an Active Directory lab from an attacker host | No public report of use in an attack. Covered from its source code |
| [Deadend CLI](frameworks/deadend-cli) | Black-box web pentest agent: a Bun terminal UI driving a Python agent with sandboxed tools | No public report of use in an attack. Covered from its source code |
| [Ares](frameworks/ares) | Dreadnode's Rust multi-agent platform that chains impacket, NetExec and certipy against Active Directory; it ships its own detections | No public report of use in an attack. Covered from its source code |
| [AutoRedTeam](frameworks/autoredteam) | Python red team platform: a deterministic exploit engine for Metasploitable2-class services and web apps, an LLM advisor and an autonomous agent in a Kali container | No public report of use in an attack. Covered from its source code |
| [Echidna](frameworks/echidna) | Pentest collaboration server that holds testers' shells and suggests the next command with an LLM; its API has no authentication | No public report of use in an attack. Covered from its source code |
| [Mergen](frameworks/mergen) | Rebrand of CyberStrike on OpenCode with an injection prober and an autonomous campaign mode | No public report of use in an attack. Covered from its source code |
| [Offensive prompt packs](frameworks/prompt-packs) | Four projects with no agent code (Claude-Red, pentest-ai-agents, codex-redteam-mode, vibe-pentest) that turn a coding agent into an attack tool | No public report of use in an attack. Covered from their files |
| [exploit_agent](frameworks/exploit-agent) | Multi-agent tool that compares web application code before and after a patch, drafts an exploit and runs it with no person involved. No public code | Found by Google's GTIG on an exposed staging server, with interest in French media, entertainment and education sites. Covered from two published strings only |
| [AutoCVE](frameworks/autocve) | Python platform whose agents audit source code for new CVEs and write reports, with a web console and an API | No public report of use in an attack. 256 consoles exposed |
| [CyberStrike](frameworks/cyberstrike) | TypeScript offensive security harness with a browser extension, an injection prober and a callback server. Not CyberStrikeAI | No public report of use in an attack |
| [Vulnerator AI](frameworks/vulnerator-ai) | OODA-loop pentest agent: a Hermes Agent brain driving Kali and Playwright tools over MCP | No public report of use in an attack |
| [Decepticon](frameworks/decepticon) | Python LangGraph red team agents that run commands in a Kali sandbox and start Sliver or Havoc C2 on demand; telemetry on unless the operator declines | No public report of use in an attack. Covered from its source code |
| [AIDA](frameworks/aida) | Platform that turns a model into a pentester working from its own tool container or Exegol | No public report of use in an attack |
| [BugTraceAI](frameworks/bugtraceai) | Self-hosted web pentest suite with agentic scanning, a web interface and an API | No public report of use in an attack |
| [Z3r0](frameworks/z3r0) | Red team workbench with specialist agents, sandboxed tools and an egress proxy pool | No public report of use in an attack |
| [AIRecon](frameworks/airecon) | Recon agent on a local Ollama model with a Kali sandbox and its own search instance | No public report of use in an attack |
| [LuaN1aoAgent](frameworks/luan1aoagent) | Pentest agent with graph-based planning (鸾鸟), a web workbench and a chisel tunnel | No public report of use in an attack |
| [open-kritt](frameworks/open-kritt) | Vulnerability research tool whose agents find and validate flaws in code | No public report of use in an attack |
| [REDCELL](frameworks/redcell) | LangGraph agents that run a pentest end to end in a Kali container, with chisel pivoting | No public report of use in an attack |
| [T3MP3ST](frameworks/t3mp3st) | Multi-agent red teaming harness with a command and control dashboard | No public report of use in an attack |
| [WormXGPT](frameworks/wormxgpt) | Hacker-themed web terminal and MCP bridge calling security tools. Not the criminal WormGPT service | No public report of use in an attack |
| [Chufeng Agent Core](frameworks/chufeng) | Agent workspace (楚锋 Agent Core) for CTF, forensics and pentest tasks; no public code | No public report of use in an attack. Built from scan data |

Each folder has a README, the hunts and rules, and a `source-code-signals.md` that explains what the framework leaves behind and where in its code each signal comes from.

### Retired frameworks

[`retired/`](retired) holds the rules for frameworks that are no longer worth running: MAPTA, whose public release is missing parts it needs to run, and MCP for Security, which its authors deprecated in March 2026. Their rules, hunts and indicators stay in the repository, keep their rule numbers and are still checked for syntax, but they are left out of the release files, the feeds, the Sentinel templates and the Splunk and Elastic content.

## Exposure tracking as of 7 Dec 2026

This project now tracks exposure as well as detection: which of these frameworks have consoles reachable on the internet, how many there are, and how the numbers move over time.

![Active autonomous offensive frameworks: live consoles for the top 30 on 7 December 2026](docs/images/exposure-status-2026-12-07.png)

## Exposed consoles

Hosts on the internet that serve the web console of each framework, found in internet-wide scan data with the fingerprints the rules here use: favicons, page titles, page text that survives a rename, and certificates.

<!-- exposed-consoles:start -->
An active host is one seen in the seven days to November 25, 2026. Hosts the scan data flags as honeypots are left out of both counts.

| Framework | Active hosts | Seen in 30 days | Honeypots left out |
|---|---|---|---|
| [ARTEX](frameworks/artex) and AntiFox | 2,478 | 3,273 | 0 |
| [Hermes Agent](frameworks/hermes) | 1,220 | 2,226 | 0 |
| [CyberStrikeAI](frameworks/cyberstrikeai) | 492 | 669 | 513 |
| [PentAGI](frameworks/pentagi) | 309 | 493 | 0 |
| [AutoCVE](frameworks/autocve) | 147 | 256 | 0 |
| [Agent Zero](frameworks/agent-zero) | 113 | 173 | 0 |
| [HexStrike](frameworks/hexstrike) | 30 | 35 | 0 |
| [RedAmon](frameworks/redamon) | 22 | 38 | 0 |
| [Cairn](frameworks/cairn) | 19 | 32 | 0 |
| [Xalgorix](frameworks/xalgorix) | 6 | 12 | 0 |
| [CyberStrike](frameworks/cyberstrike) | 5 | 8 | 0 |
| [Strix](frameworks/strix) | 4 | 13 | 0 |
| [AIDA](frameworks/aida) | 4 | 5 | 0 |
| [BugTraceAI](frameworks/bugtraceai) | 3 | 3 | 0 |
| [Chufeng Agent Core](frameworks/chufeng) | 2 | 4 | 0 |
| [Z3r0](frameworks/z3r0) | 1 | 4 | 0 |
| [Decepticon](frameworks/decepticon) | 1 | 3 | 0 |
| [AIRecon](frameworks/airecon) | 1 | 2 | 0 |
| [LuaN1aoAgent](frameworks/luan1aoagent) | 1 | 1 | 0 |
| [open-kritt](frameworks/open-kritt) | 1 | 1 | 0 |
| [T3MP3ST](frameworks/t3mp3st) | 1 | 1 | 0 |
| [Vulnerator AI](frameworks/vulnerator-ai) | 0 | 21 | 0 |
| [REDCELL](frameworks/redcell) | 0 | 1 | 0 |
| [WormXGPT](frameworks/wormxgpt) | 0 | 1 | 0 |
| [Pentest Swarm AI](frameworks/pentestswarm) | 0 | 0 | 0 |
| All, each host counted once | 4,699 | 6,982 | 513 |
<!-- exposed-consoles:end -->

- An exposed console is not proof of an attack. Researchers, students and security teams run these tools, and some hosts are decoys.
- More than half of the pages titled CyberStrikeAI are flagged as honeypots, which is why that count is so much lower than a title search suggests. The flagged hosts stay in the list with `honeypot` set to `yes`.
- One network that is not flagged holds more than a third of the remaining CyberStrikeAI hosts and of the PentAGI hosts. That looks like one mass deployment or a set of decoys, not that many operators ([#21](https://github.com/ThreatDefence/agentic-attack-detections/issues/21)).
- The ARTEX count includes 229 services found by the Basic auth realm or the `X-Artex-Auth` header put in front of the console. The realm match is probable, not certain: Artex is also a company name ([details](exposure/README.md#artex-behind-basic-authentication)).
- Consoles behind Basic auth named after the tool are common: 63 realms named Cairn, 14 CyberStrikeAI, 8 PentAGI and a few for other frameworks. They now have searches, marked probable, and are added to the counts at the next full snapshot ([plain-word searches](exposure/README.md#plain-word-searches)).
- These counts come from Shodan alone. Consoles on ports Shodan has not scanned are not in them.
- Hermes Agent and Agent Zero are general-purpose agents, so their numbers count exposed agents, not attack consoles. Hermes is counted on its default port only.
- Consoles served by host name only, or on a port that has not been scanned, are not counted.

The addresses, with the port and the fingerprint that found each one, are in [`exposure/consoles.csv`](exposure/consoles.csv). The counts of every snapshot are kept in [`exposure/history.csv`](exposure/history.csv), so the numbers can be followed over time.

## AI agent behaviors

[`behaviors/`](behaviors) holds rules that point at an AI agent, whatever the framework or model behind it: agent tools on the host, model API traffic, and speed or spread that no person shows.

| Behavior | Rules |
|---|---|
| An attack tool started under an AI agent CLI (Claude Code, Qwen Code, Kimi CLI, Codex, opencode, Hermes, Cairn's workers), found from the process tree | KQL hunt, Sentinel analytics rule, Sigma |
| Servers calling AI model APIs: Chinese models (DeepSeek, Qwen, GLM, Kimi, MiniMax, Doubao), gateways such as OpenRouter, and Western APIs | KQL hunt, Sigma, Zeek |
| An AI agent's page reader on your application next to attack traffic from the same address | KQL hunt, Sigma, Suricata, Zeek |
| An attack agent proving it can write to a container registry: a push to a repository named after the agent (`artex-i<id>`, `hermes-h<id>-writecheck`, `csai-push-probe`) or after a write test | Sigma, Suricata |
| Probes of your own servers for what AI tooling leaves behind: an AI assistant's credential or MCP configuration file at the web root, an MCP `initialize` from outside, and a model list (`/v1/models`, `/api/tags`). Separate alerts say when the server answered: the file was served, or an MCP or model server answered a client that sent no credentials | KQL hunt, Sigma, Suricata, Zeek, WAF |
| Attack tools served or called over MCP, whatever the server is called: a `tools/list` answer that offers a scanner and an exploitation or credential tool, and a `tools/call` for one | Suricata, Zeek |
| The speed of the whole chain: alerts from three or more rules, of three or more ATT&CK tactics, that name one host, account or address inside 15 minutes. It reads the alerts of the other rules and needs no framework name | Sentinel analytics rule, Splunk search, Elastic rule |
| Several unrelated user agent families from one address inside a minute | KQL hunt |
| Password spray at a fixed rhythm of about one attempt a second | KQL hunt, Sentinel analytics rule |
| One application asking for tokens to many resources in minutes, and Azure validate sweeps across many resource types in seconds | KQL hunt, Sigma |
| AWS credentials used at machine speed: several identities checked in the same second, DryRun bursts and denied sweeps across many APIs | KQL hunt, Sentinel analytics rule, Sigma |
| Tools and libraries that several frameworks share, as leads only: the asyncssh client banner, a Chrome user agent cut off before `(KHTML, like Gecko)`, and the `X-Implant-Token` header of the CyberStrikeAI and NeuroSploit implants | Suricata |

## General intrusion rules

[`general/`](general) holds rules for intrusion steps seen in agent attacks that any attacker, person or agent, also takes. They are useful, but a hit says nothing about AI on its own. Read them next to the AI agent behaviors above and the framework folders.

| Behavior | Rules |
|---|---|
| One site probed through hundreds of rotating proxy addresses | KQL hunt, Zeek |
| Configuration and backup file theft, and probes of WSUS administration services | KQL hunt, Sentinel analytics rule, Sigma, Suricata, Zeek |
| Kerberos user enumeration, Kerberoasting, DCSync, and SMB, WinRM or remote tasklist fan-out | KQL hunt, Sigma, Zeek |
| A server calling back to the address that was probing it, or opening a connection to an address that sent it a web request in the last five minutes | KQL hunt, Suricata, Zeek |
| Servers looking up out-of-band testing domains (interactsh, Burp Collaborator, dnslog.cn), which means a blind payload ran on them | KQL hunt, Sigma, Suricata, Zeek |
| Password spray from one address, and a spray that ends in a successful sign-in | KQL hunt, Sigma |
| Applications that guess secrets, change their own access or call Microsoft Graph in scripted bursts | KQL hunt, Sentinel analytics rule, Sigma |
| Bulk Key Vault secret reads, CloudWatch searches for secrets and Cognito sign-up abuse | KQL hunt, Sentinel analytics rule, Sigma |
| Web or database services starting shells or download tools, and scripts written into web folders | KQL hunt, Sigma |
| Short-lived web shells with numbered names: three or more script files in a web folder, created and deleted within ten minutes, whose names differ only in their digits | KQL hunt |
| One account whose commands name three or more kinds of secret file in ten minutes: the password file, `.env` files, SSH keys, cloud credential files, database client files and application configuration | KQL hunt |
| Servers calling webhook, callback and tunnel services, or downloading from a bare address | KQL hunt, Sigma |
| Windows system binary names such as svchost.exe running from the wrong folder | Sigma |
| Unsigned (alg none) tokens sent to a web application | Sigma |
| Attack tools found on the same hosts as ARTEX and Hermes consoles: the AdaptixC2 beacon's default user agent, its Updater Run key and msimg32.dll in the Templates folder | Sentinel analytics rule, Sigma |
| The SNOWLIGHT stager fetching VShell, and a Linux process run from memory or named like a kernel worker | Sentinel analytics rule, Sigma |
| FRP and NPS reverse tunnel clients, by name, configuration file or the arguments a renamed client keeps | Sentinel analytics rule, Sigma |
| An inside host scanning: 50 refused connections in 10 seconds, or 30 new connections in a minute to outside ports ordinary clients do not use | Suricata |
| DNS name guessing: one host looking up 50 different names under one domain | Hunt over `eve.json` |
| Web path guessing: 50 different paths with four in five answered 404, 401 or 403, or 100 different paths and 50 client errors from one client in a minute (Microsoft's threshold) | Hunt over `eve.json`, KQL hunt |
| Three different kinds of web attack (file read, SQL injection, request forgery, command injection, script injection, template injection, unsigned token) from one address in a minute | Suricata |
| A web server that was attacked in the last two minutes downloading from a bare address with curl, wget, certutil or PowerShell | Suricata |
| One host calling one outside server at a steady interval, hour after hour | KQL hunt, hunt over `eve.json` |
| A host sending far more data out than on its own busiest day of the last two weeks, or 50 MB to an address it never used before, within an hour of an alert | KQL hunt, hunt over `eve.json` |

The Suricata rules that count or check order are in [`behaviors/suricata/rates-and-sequences.rules`](behaviors/suricata/rates-and-sequences.rules), with the Suricata rules for the other shared behaviors. They are alert only and low confidence. Every count is set from recordings of nmap, ffuf, gobuster, dirb, nikto and sqlmap in [`lab/probing/`](lab/probing), and the tests replay each recording: [what each rule counts, what else sets it off and how to tune it](docs/suricata-behaviour-rules.md). The hunts over `eve.json` are one Python script in [`general/suricata-eve/`](general/suricata-eve) for what a rule cannot count.

Many of these were first written for ARTEX ([where each one went](frameworks/artex/README.md#moved-out-of-the-artex-folder)). The Suricata rules and the Zeek package for both groups stay in [`behaviors/`](behaviors), so `zkg install` keeps working.

## Indicators and feeds

| Path | Contents |
|---|---|
| [`iocs/indicators.csv`](iocs/indicators.csv) | More than 1,800 indicators. Each row has its source, confidence, a review date for addresses and the framework it belongs to. This file is the single source for every feed |
| [`iocs/sentinel/hunting/indicator-sweep.kql`](iocs/sentinel/hunting/indicator-sweep.kql) | One Microsoft Sentinel hunt that sweeps for every framework's addresses, user agents, domains and file hashes with the watchlist, at medium and high confidence. It is the sweep in the Sentinel template with everything. Each framework's own sweep, in its folder and its template, also looks for that framework's strings, file names and paths |
| [`feeds/`](feeds) | Generated from the CSV: a STIX 2.1 bundle, a Sentinel watchlist, plain lists of addresses, domains, URLs, user agents and hashes, and the addresses and domains as [Suricata datasets](#suricata-datasets). The plain lists carry medium and high confidence rows only. Low confidence rows, which include legitimate services such as AI model APIs, need their context, so they stay in the CSV, the watchlist and the STIX bundle. [`feeds/by-framework/`](feeds/by-framework) has the lists per framework |
| [`docs/attack-coverage.md`](docs/attack-coverage.md) | Which rules cover which ATT&CK technique, per framework, with the [Navigator layers](generated/attack) beside it. `tools/build_attack.py` rebuilds both |
| [`generated/`](generated) | Every Sigma rule converted to Splunk SPL, Sentinel and Defender XDR KQL, Elastic ES\|QL and Lucene, and CloudWatch Logs Insights and metric filters where the log is one AWS keeps in CloudWatch, plus [`elastic_ndjson/`](generated/elastic_ndjson) where all of them are one Kibana import. [`SUMMARY.md`](generated/SUMMARY.md) shows which rule converted to which backend |
| [`waf/`](waf) | Cloudflare, AWS WAF and Azure WAF rules built from [`waf/signatures.yaml`](waf/signatures.yaml) and the CSV. The [README](waf/README.md) covers when a WAF helps and how to deploy |
| [`exposure/`](exposure) | Addresses where one of these consoles answers on the internet, with the fingerprint that found each one. A record of what is exposed, kept out of the feeds above. `tools/exposure_snapshot.py` rebuilds it |
| [`tools/`](tools) | Feed builder, WAF builder, release file builder, Sigma converter and validator |
| [`docs/`](docs) | [Adding a framework](docs/adding-a-framework.md), and [TLS fingerprints of the HTTP clients the frameworks use](docs/tls-client-fingerprints.md), which is reference data with no rules |

Each framework folder also has a Zeek intel file and Suricata address rules, generated from the same CSV.

### Downloads

Each [release](https://github.com/ThreatDefence/agentic-attack-detections/releases) carries the same content as ready-made files. These links always point at the newest release:

| File | Contents |
|---|---|
| [`agentic-attack-detections.rules`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.rules) | The hand-written Suricata rules at high and medium confidence. The file to start with, and the only one to drop from if you run inline |
| [`agentic-attack-detections-hunting.rules`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-hunting.rules) | The hand-written Suricata rules at low confidence. Alert only |
| [`agentic-attack-detections-addresses.rules`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-addresses.rules) | The Suricata address rules built from the indicators. Alert only |
| [`agentic-attack-detections-all.rules`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-all.rules) | Every Suricata rule in one file: the three above together, which is what `agentic-attack-detections.rules` held up to 2.11.1 |
| [`agentic-attack-detections-datasets.tar.gz`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-datasets.tar.gz) | The reported addresses and domains as [Suricata datasets](#suricata-datasets): three list files and the eight rules that read them. An alternative to the address file. Alert only |
| [`agentic-attack-detections-yara.zip`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-yara.zip) | The YARA rules, one file per framework |
| [`agentic-attack-detections-stix2.1.json`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-stix2.1.json) | The STIX 2.1 bundle |
| [`agentic-attack-detections-indicators.zip`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-indicators.zip) | `iocs/indicators.csv` and every feed |
| [`agentic-attack-detections-waf.zip`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-waf.zip) | The WAF rules for Cloudflare, AWS WAF and Azure WAF |
| [`SHA256SUMS.txt`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/SHA256SUMS.txt) | SHA-256 of each file |
| `<file>.md5` | For each Suricata file above, a file of the same name with `.md5` added, holding the MD5 hash and nothing else |

To keep the Suricata rules current with `suricata-update`:

```bash
suricata-update add-source agentic-attack-detections https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.rules
# optional, alert only:
suricata-update add-source agentic-attack-hunting https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-hunting.rules
suricata-update add-source agentic-attack-addresses https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-addresses.rules
suricata-update
```

In the Suricata package of pfSense, add the same URLs as extra rules. Its "MD5 check" option fetches the URL with `.md5` added, which each release carries, and only downloads the rules again when that hash changes.

On OPNsense the rules URL can be added as a custom rule source, which needs a small metadata XML file because the rule set is not in the `suricata-update` index yet ([#52](https://github.com/ThreatDefence/agentic-attack-detections/issues/52)). This is the setup [@juergen2025sys](https://github.com/juergen2025sys) reported in [#43](https://github.com/ThreatDefence/agentic-attack-detections/issues/43): OPNsense 26.7.10 with Suricata 8.0.8 inline, where the 288 rules of the release at the time loaded with no SID collision against ET Open, Snort and abuse.ch. It has not been tested here.

Up to 2.11.1 the first file held every rule. It now holds the high and medium confidence rules only, so add the other two sources if you want the low-confidence and address rules back. [Running inline (IPS)](#running-inline-ips) says which file is safe to drop from.

### Suricata datasets

The address file has one pair of rules per report, 102 rules today, and each reported domain has rules of its own in its framework's file. [`feeds/suricata/`](feeds/suricata) carries the same addresses and domains as [Suricata datasets](https://docs.suricata.io/en/latest/rules/datasets.html): four list files, and ten rules that test a value against a list with `dataset:isset`. The lists are rebuilt from `iocs/indicators.csv` with every release, so new indicators arrive without new rules.

```bash
suricata-update add-source agentic-attack-datasets https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-datasets.tar.gz
suricata-update
```

`suricata-update` copies the list files next to its rules and points each rule at them (checked with suricata-update 1.3.0). Without it, unpack the archive and keep the `.lst` files in the same directory as `agentic-datasets.rules`.

- **Use the datasets or the address file, not both.** They hold the same addresses, so both together alert twice.
- **An alert does not say which framework.** A dataset rule says a value is on the list. Look the value up in [`iocs/indicators.csv`](iocs/indicators.csv) for the framework, the report and the confidence. The address file's rules name them in the alert, which is why it stays.
- **What is on the lists.** High and medium confidence rows, with addresses past their review date dropped, as in the other feeds. An address range is written out as single addresses.
- **Domains.** A reported name of two labels, such as `example.com`, matches itself and every name under it in DNS lookups, TLS SNI and the HTTP Host header. A longer reported name, such as `cdn.example.com`, matches only as written.
- **Vendor and service host names are kept apart.** The update, telemetry, licence, package and model gateway hosts of the frameworks themselves (such as `update.pentagi.com` or `api.aliasrobotics.com`) are in `td-services.lst`, matched in DNS and TLS SNI by two Low `policy-violation` rules. A hit there says someone runs the tool, often your own security team, not that an attacker's server was reached. The list is `SERVICE_HOSTS` in `tools/build_feeds.py`.
- **Inbound address alerts are counted per reported address.** One alert per reported address per hour, however many inside addresses it touches, so a sweep of your network is one alert. Outbound alerts stay one per pair of addresses per hour.
- **Requirements.** Suricata 7.0 or later. Alert only: keep these rules out of a drop policy, like the address file.

## How the rules are built and checked

- **From source.** A signature string comes from the framework's code at a named commit, or from a report that published it. `source-code-signals.md` gives the file and line.
- **From reports.** Every indicator names the report it came from, and each value was checked against that report.
- **Tested.** Each Suricata rule has a test flow and a near miss. Sigma rules are run against test events, and hunts and analytics rules against sample rows in Microsoft's Kusto emulator, where cases have been written: [`tests/sigma/`](tests/sigma) and [`tests/kql/`](tests/kql) have the formats, and new cases are welcome. Every KQL query is parsed with Microsoft's parser and its columns checked. The Zeek packages run against test captures. CI runs the validator and the Suricata, Sigma and KQL tests on every push, and the Suricata tests on two versions: 7.0.3 and 8.0.8.
- **Measured, and not turned into rules: TLS fingerprints.** The JA3 and JA4 of the HTTP client libraries the frameworks are built on were recorded in [`lab/tls-fingerprints/`](lab/tls-fingerprints) and checked against Wireshark and Suricata 7 and 8. They name the TLS library and not the framework, so no rule is built from them: [the table and the reasoning](docs/tls-client-fingerprints.md).
- **Measured, for scan and probe counts.** The counts in the Suricata rate rules come from scanning tools recorded in [`lab/probing/`](lab/probing). The tests replay each recording, and also replay ordinary traffic that must stay quiet.
- **Read from code, not run.** Most framework rules come from reading the framework's code at a named commit. The framework itself was not run, so those rules have not been seen to fire on its real traffic.
- **Run on real data, once.** Version 2.7.0 was run over 30 days of production telemetry to remove rules that could not fire and to quiet rules that were noisy. That release had 280 Suricata rules, 64 Sigma rules and 69 hunts. Most of today's rules were added after it and have not been run on production data.

No rule has been tested against a captured intrusion. Treat every rule as experimental until it has run on your own data.

## Confidence

| Level | Meaning | How to use it | Inline (IPS) |
|---|---|---|---|
| High | Specific to a framework or its campaigns: its user agents, command lines, paths, prompt strings, probe artifacts, reported C2 and skimmer domains, file hashes | Alert | May drop, once it has alerted on your traffic without a false positive |
| Medium | Seen in a framework's activity but changeable or shared: reported addresses, generic agent user agents, prompt text shared with similar tools | Alert after baselining, or hunt | Alert first. Drop only after baselining |
| Low | Common or legitimate: AI model APIs, request-collection services, agent CLI user agents, hosting ASNs, proxy providers | Context for another finding only | Never drop |

Addresses from cloud and VPS providers are reassigned. Every address has a `review_by` date 180 days after it was reported. Addresses past that date are left out of the plain lists, the Zeek intel files and the Suricata address rules; they stay in the CSV and the STIX bundle as history. Low-confidence addresses are left out of the plain lists and the Suricata address rules too, and stay in the CSV, the STIX bundle and the Zeek intel files as context. Check before you block.

## Running inline (IPS)

The rules are written to alert, and most have not run on production traffic, so run them in alert mode first. If you run Suricata inline:

- Drop only from `agentic-attack-detections.rules`, and start with the rules marked `confidence High` in their metadata. Move a Medium rule to drop after it has alerted on your traffic without a false positive.
- Keep `agentic-attack-detections-hunting.rules` on alert. Its rules match things normal software also does: a lookup of `webhook.site`, an AI coding agent fetching a page, a Basic auth realm that starts with ARTEX, which is also a company name.
- Keep `agentic-attack-detections-addresses.rules` on alert. It lists hosting addresses, and those get reassigned. The same goes for the dataset rules, which list the same addresses.
- `agentic-attack-detections-all.rules` is the three files in one, so do not set it to drop as a whole.

With `suricata-update`, this line in `drop.conf` turns only the High rules of this project into drop rules:

```
re:msg:"TD [^"]*".*confidence High
```

Legitimate testers use these frameworks too, so a drop can block your own penetration test.

## Testing

```bash
pip install -r tools/requirements.txt
python3 tools/validate.py                              # Sigma, KQL, ES|QL, TOML, Splunk, Suricata SIDs, YARA, Zeek, osquery, feeds
python3 -m unittest discover -s tests/feeds            # indicator confidence, expiry and SID policy
python3 tests/sigma/run_tests.py                       # Sigma rules against test events
python3 tests/kql/run_tests.py                         # hunts and analytics against sample rows; needs the Kusto emulator
lab/lab.sh up && lab/lab.sh test                       # Splunk and Elastic in Docker, every rule against test events: lab/README.md
python3 tools/convert.py                               # regenerate generated/
python3 tools/build_tls_table.py                       # regenerate the TLS fingerprint table and docs/tls-client-fingerprints.md
python3 tools/build_waf.py                             # regenerate waf/
python3 tests/waf/run_tests.py                         # offline checks of the WAF rules on every platform
python3 tools/build_release.py                         # build the release downloads into dist/
python3 tests/suricata/run_tests.py                    # flows for every Suricata rule and the lab recordings; needs suricata and openssl
python3 tests/eve/run_tests.py                         # the hunts over eve.json, end to end through Suricata
bash frameworks/artex/tests/run_network_tests.sh       # needs zeek and suricata on the PATH
bash behaviors/zeek/tests/run_tests.sh                 # needs zeek on the PATH
bash frameworks/cyberstrikeai/tests/run_zeek_tests.sh  # needs zeek on the PATH
bash frameworks/hexstrike/tests/run_zeek_tests.sh      # needs zeek on the PATH
bash frameworks/autocve/tests/run_zeek_tests.sh        # needs zeek on the PATH
bash frameworks/luan1aoagent/tests/run_zeek_tests.sh   # needs zeek on the PATH
```

`validate.py` checks KQL with Microsoft's parser when `dotnet` is installed, and Zeek scripts when `zeek` is.

## Contributing

Pull requests are welcome. The most useful contributions are false-positive reports, missed detections and new indicators with a source. See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks to run, and [docs/adding-a-framework.md](docs/adding-a-framework.md) to add a framework.

Where the project is going is in the [roadmap](ROADMAP.md).

Everyone whose pull request is merged is listed in [CONTRIBUTORS.md](CONTRIBUTORS.md).

## Getting help

Open an [issue](https://github.com/ThreatDefence/agentic-attack-detections/issues). There are forms for a false positive, a missed detection, a new indicator and a new framework. Describe the shape of the event; never paste customer data. For a security problem in the repository itself, see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE). Each indicator names its source in `iocs/indicators.csv`. Use them in your own products and feeds.

## Disclaimer

Provided as is, without warranty. A match is a lead, not a verdict. Absence of a match does not mean absence of compromise.

## Credits

Started and maintained by [ThreatDefence](https://threatdefence.com), with fixes from [@jack51706](https://github.com/jack51706), [@tridev-tej](https://github.com/tridev-tej), [@Bropdrop](https://github.com/Bropdrop), [@blitzcrieg1](https://github.com/blitzcrieg1) and [@nerdyhacks](https://github.com/nerdyhacks). [@juergen2025sys](https://github.com/juergen2025sys) tested the rules inline on Suricata 8 and proposed the guidance for inline use, the datasets, the TLS fingerprint measurements and the rules that count and check order ([#43](https://github.com/ThreatDefence/agentic-attack-detections/issues/43)). Background on ARTEX: the [advisory](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) and the [source code signals article](https://threatdefence.com/article/artex-source-code-signals-deep-hunting).

## History

This repository was `artex-detections`. GitHub redirects the old address. The ARTEX rules moved from the root to [`frameworks/artex/`](frameworks/artex); `iocs/indicators.csv` and `feeds/` kept their paths.
