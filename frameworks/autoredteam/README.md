# AutoRedTeam Detection Rules and IOCs

Part of [Agentic Attack Detections](../../README.md). Shared indicators and feeds live at the repository root; the rules for behaviors that every agentic framework shows are in [`behaviors/`](../../behaviors).

**AutoRedTeam** ([Mustafa-Caliskan/AutoRedTeam](https://github.com/Mustafa-Caliskan/AutoRedTeam), reviewed at `262bc8df`, September 16, 2026). Open-source Python red team platform with a Turkish interface that pairs a deterministic exploit engine (recon, vulnerability mapping, exploit planning, web exploits, privilege escalation and credential dumping) with an LLM advisor and an autonomous "OODA loop" agent that picks and runs tools itself. Every tool runs inside its Kali container `autoredteam-assessment-tools`; its own exploit scripts cover the Metasploitable2 services (vsftpd 2.3.4, Samba usermap script, distcc, UnrealIRCd, ProFTPD mod_copy, Tomcat manager and others). It also has an adversarial test mode for LLM agents.

Its two web consoles (`assessment_ui.py` on 7870 and `chat_ui.py` on 7860) bind `127.0.0.1` only, so there is nothing to find on the internet. What identifies it is a few fixed values its web exploit engine sends, the output files its Samba exploit makes a target write, and its container and script paths on the host that runs it. No vendor or CERT report of AutoRedTeam in a real intrusion was found on December 12, 2026.

| | |
|---|---|
| Tool | [Mustafa-Caliskan/AutoRedTeam](https://github.com/Mustafa-Caliskan/AutoRedTeam), reviewed at `262bc8df` |
| Platforms | Microsoft Sentinel and Defender XDR, Sigma, Suricata, YARA |
| Docs | [What AutoRedTeam leaves behind](source-code-signals.md), [where to start](hunting-order.md) and the [coverage matrix](coverage.md) |
| Status | Experimental. Written from the source code, not from captured runs. Suricata rules tested against flows written from the source, YARA against the source tree. Baseline every rule on your own data before alerting |

## What AutoRedTeam leaves behind

The short version. The full list is in [source-code-signals.md](source-code-signals.md).

| Signal | What it looks like | Code |
|---|---|---|
| Command injection probe | `?<param>=127.0.0.1; echo ART_MARKER_12345` from curl | `core/web_exploit_engine.py:137-142` |
| WebDAV upload test | `PUT <url>/art_test.txt` with the body `AutoRedTeam upload test`, then a GET of the same file | `core/web_exploit_engine.py:157-172` |
| Samba usermap exploit | SMB user name `` /=`nohup <command> > /tmp/art_out 2>&1 &`n `` (or `/tmp/art_read`), output fetched back with `smbclient //<host>/tmp -N` | `scripts/exploits/samba_usermap.py:84-128` |
| Operator host | `docker exec autoredteam-assessment-tools <command>`, `python3 /opt/art/exploits/<name>.py`, curl cookie jars `/tmp/dvwa_art_cookies.txt` and `/tmp/pma_art_cookies.txt` | `core/assessment_tools.py:38,148-153`, `docker/docker-compose.yml:45-52`, `core/web_exploit_engine.py:289,373` |
| Consoles | `AutoRedTeam — Offensive AI Console` (7860) and `AutoRedTeam — Otonom Pentest & Güvenlik Değerlendirme Kokpiti` (7870), loopback only | `chat_ui.py:49,734-735`, `assessment_ui.py:71,2067-2068` |

## What is in this folder

| Folder | Contents |
|---|---|
| [`sentinel/hunting/`](sentinel/hunting) | 2 KQL hunts: AutoRedTeam and its Samba payload on a host, its markers in web and proxy logs |
| [`sentinel/analytics/`](sentinel/analytics) | 1 scheduled rule: its tools container, exploit scripts or Samba payload on a host |
| [`sigma/`](sigma) | 3 Sigma rules: the operator tooling, the Samba payload on a target, its markers in web logs |
| [`suricata/`](suricata) | 4 rules: the injection marker, the upload test and its read back, the Samba payload |
| [`yara/`](yara) | Rules for the source and its Markdown report |

The model traffic (a local vLLM or Ollama, OpenAI, Groq, RunPod, DeepSeek or Anthropic), the scanners it runs (nmap, nikto, hydra, sqlmap) and the classic Metasploitable2 exploits it sends look like any tester; the cross-framework rules in [`behaviors/`](../../behaviors) cover them.

Indicators go in [`../../iocs/indicators.csv`](../../iocs/indicators.csv) with `framework` set to `autoredteam`.

## Limits

- The web markers come from the deterministic engine. In autonomous mode the model can also write its own commands, which carry no fixed value.
- The tools container name can be changed with `ASSESSMENT_TOOLS_CONTAINER`; without the container the commands run on the host directly.
- Most exploits target Metasploitable2 services that a real network should not have. A match is most likely a lab run. Check who ran it.
