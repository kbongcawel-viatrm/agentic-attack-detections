# Coverage

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA |
|---|---|---|---|---|---|---|
| Mergen CLI (campaign, hackbrowser, verify) on a host | EDR | S | N, A | | | Y |
| Engagement files (`.mergen/firewall-audit.jsonl`, PoC exports) | EDR, disk | S | N | | | Y |
| Template injection probes (`7919191\|add:6841`; `7919*6841` shared with PentestCode) | Web, WAF, proxy, network | | N | N, pentestcode | | |
| XSS tag probes (`data-p=m<hex>`) | Web, WAF, proxy, network | | N | N | | |
| Its own user agents (`mergen`, `mergen/...`) | Proxy, network | | N | N | | |
| Client header to a Mergen server, API-only answer, console page | Network | | | N | | |
| Exposed console on the internet | Internet scan | | | | | cyberstrike exposure search |
| Model traffic and tools the model runs | Proxy, TLS, EDR | behaviors | behaviors | behaviors | behaviors | |

S = Sigma rule, N = hunting query or Suricata rule, A = analytics rule, Y = YARA rule.
