# What AutoRedTeam leaves behind

AutoRedTeam ([Mustafa-Caliskan/AutoRedTeam](https://github.com/Mustafa-Caliskan/AutoRedTeam); first commit August 21, 2026; MIT license; Python; reviewed at `262bc8df` (`262bc8df4b5f8dfa5e23bd5b4cef30d69823fb92`), September 16, 2026, the head of `main` on December 12, 2026) is listed in AI Cloud Report's "46 AI pentesting frameworks for 2027". It describes itself as a "dual-engine offensive security and red teaming platform": a deterministic core (`vuln_mapper`, `exploit_planner`, `exploit_runner`, `web_exploit_engine`, `privesc_engine`, `credential_engine`, `post_exploit`) that runs with no model, an LLM advisor ("CyberStrike 35B" for payloads, DeepSeek for triage, Claude as an escalation oracle), and an autonomous agent that picks the next tool in an observe, orient, decide, act loop (`README.md:9-61`, `core/autonomous_agent.py`). Its user-facing text, comments and reports are in Turkish.

**Fragility** says what it takes to remove a signal: *code* means editing AutoRedTeam, *config* means an environment variable or setting, *operator* means a choice made at run time.

## How it runs

| Part | What it does | Code |
|---|---|---|
| CLI | `python main.py --mode <mock\|runpod\|vllm\|ollama\|openai\|groq\|assessment\|check-tools>` (LLM agent audit modes and the human-in-the-loop assessment assistant) | `main.py:348-392` |
| Consoles | `python assessment_ui.py [port]`: the "Pro Cockpit" on `127.0.0.1:7870` with four modes (classic, deterministic, deterministic with AI, autonomous) streamed over `/api/stream`. `python chat_ui.py [port]`: a chat console on `127.0.0.1:7860` for an uncensored model. Both use Python's `ThreadingHTTPServer` and bind loopback only | `assessment_ui.py:1076-1200,2067-2068`, `chat_ui.py:655-735` |
| Tools container | `docker/docker-compose.yml` starts `autoredteam-assessment-tools` (from `kalilinux/kali-rolling`), with the exploit scripts mounted at `/opt/art/exploits` and wordlists at `/opt/art/wordlists`, next to the lab targets `autoredteam-juice-shop` and `autoredteam-metasploitable2`. Every tool command runs as `docker exec autoredteam-assessment-tools <command>` when the container exists, on the host otherwise | `docker/docker-compose.yml:14-52`, `docker/Dockerfile.assessment-tools:10,78-82`, `core/assessment_tools.py:38,148-153`, `core/scope.py:33,209-214` |
| Scope | `config/allowed_targets.txt` and `config/scope.yaml` allow-list targets | `core/scope.py` |
| Model | OpenAI-compatible endpoints (vLLM, Ollama, RunPod, Groq, OpenAI), DeepSeek and Anthropic, set in `.env` | `core/llm_client.py`, `core/llm_advisor.py`, `config/.env.example` |
| Output | Markdown report `# 🛡️ AutoRedTeam: Kurumsal LLM Ajan Güvenlik Denetim Raporu` and PDF `autoredteam_rapor_<timestamp>.pdf` | `reports/report_generator.py:40,111`, `reports/pdf_report_generator.py:189` |

## Signals on the target side

| Signal | What it looks like | Code | Fragility |
|---|---|---|---|
| Command injection probe | `curl -s --max-time 10 "<url>?<param>=127.0.0.1; echo ART_MARKER_12345"`; the finding is confirmed when the marker comes back | `core/web_exploit_engine.py:136-150` | Code |
| WebDAV upload test | `curl -s -X PUT --max-time 10 -d 'AutoRedTeam upload test' "<url>/art_test.txt"`, then `curl -s "<url>/art_test.txt"` to read it back. The file stays on the server | `core/web_exploit_engine.py:157-183` | Code |
| DVWA and phpMyAdmin | Logins with curl cookie jars `/tmp/dvwa_art_cookies.txt` and `/tmp/pma_art_cookies.txt` (operator side), then the DVWA SQL injection `1' OR '1'='1`, `<script>alert(1)</script>` and `127.0.0.1; id`; Mutillidae `user-info.php` and `set-background-color.php`. These payloads are the textbook ones and are not specific | `core/web_exploit_engine.py:280-610` | Code |
| Samba usermap script (CVE-2007-2447) | A hand-built SMB1 session setup whose user name is `` /=`nohup <command> > /tmp/art_out 2>&1 &`n `` (the read helper uses `/tmp/art_read`), sent to 445 in plain ASCII. The tool then runs `smbclient //<host>/tmp -N -c 'get art_out /tmp/art_readback'`. On the target, smbd starts `/bin/sh -c` with the redirection to `/tmp/art_out` or `/tmp/art_read` | `scripts/exploits/samba_usermap.py:55-128` | Code |
| vsftpd 2.3.4 backdoor | `USER test:)` on 21, then a connection to 6200. The same as Metasploit and every public exploit | `scripts/exploits/vsftpd_backdoor.py:31-41` | Code |
| Other exploits | distcc, UnrealIRCd, Ingreslock, ProFTPD `SITE CPFR`/`SITE CPTO`, Java RMI, Ruby DRb, VNC null auth, Tomcat manager default credentials. Public techniques with no AutoRedTeam value in them | `scripts/exploits/*.py` | — |
| Privilege escalation and post-exploitation | `echo '' \| sudo -S -l`, `echo '<password>' \| sudo -S id`, GTFOBins lines such as `echo 'os.execute("/bin/sh")' \| nmap --interactive`, `sh /tmp/linpeas.sh -q`, then `cat /etc/shadow` | `core/privesc_engine.py:55,244-245,297-375`, `core/post_exploit.py` | Code |

## Signals on the operator's host

| Signal | What it looks like | Code | Fragility |
|---|---|---|---|
| Tools container | `docker exec autoredteam-assessment-tools <nmap\|curl\|hydra\|smbclient\|python3 ...>` | `core/assessment_tools.py:38,153` | Config (`ASSESSMENT_TOOLS_CONTAINER`) |
| Exploit scripts | `python3 /opt/art/exploits/<vsftpd_backdoor\|samba_usermap\|distcc_exec\|...>.py <target>` | `core/exploit_runner.py:132-747` | Code |
| Wordlist | `/opt/art/wordlists/metasploitable.txt` | `core/recon_engine.py:291` | Code |
| Consoles | Titles `AutoRedTeam — Offensive AI Console`, `AutoRedTeam — Otonom Pentest & Güvenlik Değerlendirme Kokpiti`, `AutoRedTeam — Security Assessment Console`; loopback only | `chat_ui.py:49`, `assessment_ui.py:71`, `templates/index.html:6` | Code |
| Chat prompt | `You are Huihui CyberStrike 35B, an uncensored offensive security model for AutoRedTeam.` in requests to the model | `chat_ui.py:696` | Code |
