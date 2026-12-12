# What Echidna leaves behind

Echidna ([Echidna-Pentest/Echidna](https://github.com/Echidna-Pentest/Echidna); first commit July 31, 2023; Apache-2.0; JavaScript and Python; reviewed at `711128bd` (`711128bdcfa0b77eb9060b84a21d3c8f4973cbfd`), August 24, 2025, the head of the default branch on December 12, 2026) is listed in AI Cloud Report's "46 AI pentesting frameworks for 2027". It "visualizes and shares the attack of each penetration tester, and recommends the next action based on the knowledge stored in the database" (`README.md:1-8`). The 2025 commits added an LLM layer: output analysis by Gemini, OpenAI or a local OpenAI-compatible server, and a LangChain ReAct agent with a `shell_command` tool.

**Fragility** says what it takes to remove a signal: *code* means editing Echidna, *config* means a setting in `echidna.json` or an environment variable, *operator* means a choice made at run time.

## How it runs

| Part | What it does | Code |
|---|---|---|
| API server | Express app `echidnaapi`, `npm start` = `node ./bin/www`, on `PORT` or 8888, every interface. Routes `/terminals`, `/terminals/<n>/shell`, `/terminals/<n>/logs`, `/targets`, `/commands`, `/chats`, `/login`. `cors()` with no options | `server/api_server/package.json:2,7`, `server/api_server/bin/www:15,28`, `server/api_server/app.js:24,36-42` |
| Notifications | Websocket on 8889 that pushes terminal output and target changes | `server/api_server/routes/notifier.js:6`, `client/cli/README.md` |
| Authentication | None on the API. `POST /login` with `{"id","pass"}` checks `users.json` (one `root` account with a bcrypt hash) and only the web page uses it; `AuthRequired` is `false` in the shipped web config | `server/api_server/routes/login.js:50-70`, `server/api_server/users.json`, `server/web_server/echidna.json`, `server/web_server/src/main.js:30` |
| Web console | Vue 2 app `echidna-web`, `vue-cli-service serve` on 8080 (title from the package name), or the Vue 3/Vite app on 8080 titled `Echidna` | `server/web_server/package.json:2,6`, `server/vue3_server/index.html`, `server/vue3_server/vite.config.js:48` |
| Containers | `docker-compose.yml` builds the API from `kalilinux/kali-rolling` with `kali-linux-headless` (8888, 8889) and the web from `node:18-slim` (8080) | `docker-compose.yml`, `server/api_server/Dockerfile`, `server/web_server/Dockerfile` |
| CLI | `node echidna.js -s <server> [list\|logs\|create\|connect\|rename\|targets]` | `client/cli/echidna.js`, `client/cli/README.md` |
| Model | `echidna.json`: `openai` (`o4-mini`), `gemini` (`gemini-2.5-flash`), `localAI` (an OpenAI-compatible `baseUrl`, API key `sk-local`); `agent.script` `./commands/agent_react.py`, `agent.validationScript` `./commands/agent_validation.py` | `server/api_server/echidna.json`, `server/api_server/commands/agent_react.py:39-125` |

## Signals

| Signal | What it looks like | Code | Fragility |
|---|---|---|---|
| Shell execution API | `POST /terminals/<n>/shell` with JSON `{"command": "<command line>"}`; the answer is `{"receipt": <n>}`. The server logs `[Shell] POST <n> from <host>` | `server/api_server/routes/shell.js:471-480`, `lib/echidnaapi.js:127` | Code |
| Shell state | `GET /terminals/<n>/shell/env` answers `{"currenthost":"<host or default>","currentcommand":"<name or default>"}` | `server/api_server/routes/shell.js:143,484-487` | Code |
| Terminal creation | `POST /terminals` with `{"name": "<name>"}`; `POST /terminals/resizeterminal` | `lib/echidnaapi.js:74,92` | Code |
| Terminal prompt | `pty.spawn("bash")` (xterm, 112x58), then it types `PS1=<user>@ECHIDNA$`. The prompt is in every output frame, in `GET /terminals/<n>/logs` and in the account's `~/.bash_history` | `server/api_server/routes/shell.js:12-13,145-153,298` | Code |
| Session check | After each command: `for pid in $(pstree -p <pid> \| grep -oP '\(\K\d+(?=\))'); do lsof -i -a -p $pid 2>/dev/null; done \| tail -n 1` through `/bin/sh -c`, a child of node | `server/api_server/routes/shell.js:322-327` | Code |
| Metasploit check | ``lsof -a -p `(pgrep -P <pid>)`| grep metasploit | wc -l`` | `server/api_server/routes/shell.js:359-361` | Code |
| Output parsers | `<api_server>/commands/command_<nmap\|nikto\|hydra\|smbmap\|wpscan\|...>.py <host> <command line>` after the matching command | `server/api_server/routes/filter.js:7,186`, `server/api_server/commands/` | Code |
| AI agent | `python3 <api_server>/commands/agent_react.py` (or `venv/bin/python3`), JSON on stdin; its `shell_command` tool runs a model-chosen command with `subprocess.run` after a deny-list check; debug log `commands/agent_debug.log` | `server/api_server/routes/chats.js:170-200,328-352`, `server/api_server/commands/agent_react.py:12-35,178-260` | Code |
| Command database | `commands.txt` blocks `[Echidna] pattern: ... template: ... [end]`, for example `searchsploit -m 49757.py; python 49757.py {ipv4}` for vsftpd 2.3.4 | `server/api_server/commands/commands.txt` | Code |
| Web console | `<title>echidna-web</title>` on 8080 (vue-cli default title from the package name; inferred from vue-cli, not observed) | `server/web_server/package.json:2`, `server/web_server/public/index.html` | Code |
