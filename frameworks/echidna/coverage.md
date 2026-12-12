# Coverage

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA |
|---|---|---|---|---|---|---|
| API server helper commands and AI agent scripts | EDR (Linux) | S | N, A | | | |
| API listening on 8888/8889, reached from a public address | EDR, firewall | | N | | | |
| Command sent to a terminal over the API | Network, proxy | | N | N | | |
| Shell state answer and terminal prompt in API answers | Network | | | N | | |
| Web console page | Network | | | N | | |
| Terminal prompt in shell history | Disk | | | | | Y |
| Source on disk | Disk | | | | | Y |
| Tools the testers run | Network, EDR | behaviors | behaviors | behaviors | behaviors | |

S = Sigma rule, N = hunting query or Suricata rule, A = analytics rule, Y = YARA rule.
