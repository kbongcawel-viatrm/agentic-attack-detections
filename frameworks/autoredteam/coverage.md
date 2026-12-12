# Coverage

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA |
|---|---|---|---|---|---|---|
| Tools container, exploit scripts and cookie jars on the operator host | EDR (Linux) | S | N, A | | | Y |
| Samba usermap payload on a target (`/tmp/art_out`, `/tmp/art_read`) | EDR (Linux), network | S | N, A | N | | |
| Command injection marker `ART_MARKER_12345` | Web, WAF, proxy, network | S | N | N | | |
| WebDAV upload test `art_test.txt` | Web, WAF, proxy, network | S | N | N | | |
| Report files | EDR, disk | | N | | | Y |
| Scanners, brute force and public Metasploitable2 exploits | Network, EDR | behaviors | behaviors | behaviors | behaviors | |
| Model traffic from the operator host | Proxy, TLS | behaviors | behaviors | | behaviors | |

S = Sigma rule, N = hunting query or Suricata rule, A = analytics rule, Y = YARA rule.
