# Hunts over Suricata's own log

[`eve_hunts.py`](eve_hunts.py) reads `eve.json` and looks for four behaviours that a Suricata rule cannot count, because they
need hours of history or a count of different values. It needs Python 3.8 or later and nothing else.

```bash
python3 eve_hunts.py /var/log/suricata/eve.json            # all four hunts
python3 eve_hunts.py --hunt beacon eve.json eve.json.1.gz  # one hunt over several files
python3 eve_hunts.py --json eve.json                       # one JSON object per finding
python3 eve_hunts.py --help                                # every setting
```

| Hunt | Finds | Reads | Also returns |
|---|---|---|---|
| `beacon` | One inside host connecting to one outside address and port at a steady interval: at least 20 connections, a median gap of 30 seconds or more, and gaps that vary by no more than a fifth | flow events | Software that polls on a timer: update checks, monitoring agents, mail clients |
| `upload` | A flow that sent 50 MB or more from an inside host to an outside address the host had not used before, starting within an hour after one of this repository's rules alerted on that host | alert and flow events | A backup or a software upload that happens to follow an alert |
| `subdomains` | One inside host looking up 50 or more different names under one parent domain | dns events | Content delivery and tracking domains that give each visitor a name of its own, and endpoint protection that looks up file hashes over DNS |
| `probing` | One client requesting 50 or more different paths from a web server, with 80% or more of the answers 404, 401 or 403 | http events | A search engine crawling a site with many dead links |

Every finding is a lead to read, not an alert. `--home-net` sets the inside networks (the private ranges by default), and
each number above has a setting.

What it cannot see: anything Suricata did not log. Flow events appear when a connection ends, so a connection still open is
missing. "Had not used before" means not in the files you gave it, so give it as many days as you keep. The `probing` hunt
reads HTTP status codes, so it sees plain HTTP only.

[`tests/eve/run_tests.py`](../../tests/eve/run_tests.py) tests the hunts end to end: it writes packets, lets Suricata turn
them into `eve.json`, runs the hunts over that file and checks each of 18 cases. CI runs it on Suricata 7.0.3 and 8.0.8.

The same ideas for Microsoft Sentinel and Defender are hunts
[17](../sentinel/hunting/17-one-host-calling-one-outside-server-at-a-steady-interval.kql) and
[18](../sentinel/hunting/18-outbound-volume-far-above-a-hosts-own-baseline.kql) in `general/sentinel/hunting/`.
