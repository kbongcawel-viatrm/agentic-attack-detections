# Recording real framework runs and replaying them through the rules

This folder records the host side of a framework run, and replays a recording through a shipped rule with the repository's own matcher.

Runs use **lab-owned targets only** (OWASP Juice Shop and a local nginx) on an isolated bridge with no internet
egress, so everything on the wire and on the host comes from the framework's own code. The framework is driven by a
scripted stand-in for the model that issues the tool calls an assistant would, so the run is deterministic and no
autonomous agent is let loose.

## Tools

| Script | Input | Output |
|---|---|---|
| `strace2events.py` | `strace -f -ttt -e trace=execve,clone,clone3,fork,vfork,chdir` of the framework | process-creation events (Sigma field names: `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `CurrentDirectory`) |
| `inotify2events.py` | `inotifywait -m --timefmt %s --format '%T\|%e\|%w\|%f'` of the folders it writes | file events (`TargetFilename`, `EventType`) |
| `replay_sigma.py` | a rule and an events file | how many events the rule matches, using `tests/sigma/run_tests.py`'s evaluator |

`replay_sigma.py` imports the repository's Sigma evaluator, so a match here means the shipped rule fires on the
recording, by the same matching the CI Sigma test uses. Run it with the Python that has pySigma installed
(`pip install -r tools/requirements.txt`):

```bash
python3 lab/recordings/strace2events.py run.trace --user root --host attacker > process.jsonl
python3 lab/recordings/replay_sigma.py frameworks/hexstrike/sigma/process_creation/proc_creation_lnx_hexstrike_server_or_mcp_client.yml process.jsonl
```
