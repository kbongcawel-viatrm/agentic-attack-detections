# Probing lab

Records what real scanning tools put on the wire, so the rules in
[`behaviors/suricata/rates-and-sequences.rules`](../../behaviors/suricata/rates-and-sequences.rules) are set from measurements
and tested against them. [`docs/suricata-behaviour-rules.md`](../../docs/suricata-behaviour-rules.md) explains the rules.

Nothing leaves the machine: the tools are pointed at a web server and a DNS server that the script starts on `localhost`, and
nmap scans loopback addresses.

```bash
sudo apt-get install tshark nmap ffuf gobuster dirb nikto sqlmap
sudo python3 lab/probing/record.py             # all three recordings, about ten minutes
sudo python3 lab/probing/record.py --only web  # or: scans, dns
python3 tests/suricata/run_tests.py            # replay every recording against the rules
```

Root is needed to capture packets and to add, for the length of the run, two iptables rules that drop TCP to `127.0.0.9` and
`127.0.9.0/24`. Those addresses stand in for hosts behind a firewall that answers nothing.

| File | What it holds |
|---|---|
| [`record.py`](record.py) | The web server, the DNS server, the list of tools and scans, and the recording |
| [`scans.jsonl`](scans.jsonl) | One line per nmap scan: the command, and every SYN with its time in milliseconds, the target, the port, and whether it was refused |
| [`web-requests.jsonl`](web-requests.jsonl) | One line per tool: totals for the whole run, and the first 400 requests (1,000 for nikto) with time, request line, user agent, body and the status returned |
| [`dns-lookups.jsonl`](dns-lookups.jsonl) | gobuster guessing subdomains: totals, and the first 400 lookups with the answer code |

## What was recorded

On 2026-12-01, on Ubuntu 24.04, with the tool versions Ubuntu packages.

**nmap 7.94** against loopback addresses:

| Scan | SYNs | Most in 10 s | Most in 60 s | Refused |
|---|---|---|---|---|
| One host, closed ports, default scan (`-sS`) | 1,000 in under a second | 1,000 | 1,000 | 1,000 |
| One host, closed ports, connect scan (`-sT`) | 1,000 in under a second | 1,000 | 1,000 | 1,000 |
| One host, closed ports, polite timing, 100 ports (`-T2`) | 100 in 40 s | 25 | 100 | 100 |
| One host that drops, default scan | 890 in 89 s | 100 | 600 | 0 |
| One host that drops, connect scan | 936 in 89 s | 110 | 640 | 0 |
| One host that drops, aggressive timing (`-T4`) | 1,780 in 90 s | 200 | 1,200 | 0 |
| 256 hosts that drop, ports 22, 445, 3389 and 5985 | 900 in 89 s | 100 | 600 | 0 |
| 256 hosts, closed ports, the same four ports | 1,024 in under a second | 1,024 | 1,024 | 1,024 |

Scans of hosts that drop were stopped after 90 seconds. The finding that shaped the rules: against a host that answers
nothing, nmap slows itself to about 10 SYNs a second, so a rule that waits for hundreds of connections in a few seconds does
not fire on the most common scan there is.

**Web tools** against a site with seven pages, one password-protected folder and 404 for everything else:

| Tool | Requests | Time | Most in 60 s | Answered 404 | Kinds of attack in the requests |
|---|---|---|---|---|---|
| ffuf 2.1.0 (40 threads, its default) | 4,614 | 5 s | 4,614 | 99% | none |
| gobuster 3.6 (10 threads, its default) | 4,615 | 20 s | 4,615 | 99% | none |
| dirb 2.22 (one at a time) | 4,656 | 205 s | 1,364 | 98% | none |
| nikto 2.1.5 (stopped after two minutes) | 2,755 | 121 s | 1,372 | 96% | file read, script injection, command injection, SQL injection |
| sqlmap 1.8.4 (one parameter, level 2) | 379 | 1 s | 379 | 0% | SQL injection, and one request that carries three kinds at once |

ffuf, gobuster and dirb read paths from dirb's `common.txt`. nikto reaches its third kind of attack about half a minute into
its run.

**gobuster dns** against a DNS server that knows three names: 9,102 lookups in under a second, 9,096 of them answered NXDOMAIN.

## Limits

- Everything ran over loopback, where nothing slows a tool down. Over a real network the same tools are slower, by how much
  depends on the path. The rule counts are set well below the slowest tool recorded for that reason.
- One version of each tool, with default settings. A person can slow any of them below any count.
- These are scanning tools, not agent frameworks. Frameworks run tools like these, and also send requests one at a time
  between model calls, which is slower than any tool here.
