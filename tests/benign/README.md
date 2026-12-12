# Benign corpus

Benign traffic and logs that the detections must stay quiet on. `tools/noise_check.py`
replays every hand-written Suricata rule over the captures here and runs every
Sigma rule over the events here, and records, per rule, how often it fired on
benign data — the noise figure in [`lab/noise/noise-figure.md`](../../lab/noise/noise-figure.md).
CI runs it with `--check`, so a rule that starts firing on benign data, or a
report left stale, fails the build.

## Layout

- `network/*.pcap` — real benign captures. Each may have a sibling
  `<name>.pcap.home-net` giving the HOME_NET to replay it under (for example
  `172.17.0.3/32` when the capture is a visitor browsing a home web server), so
  direction-sensitive rules are judged realistically. A capture with no sidecar
  runs under `HOME_NET=any`, the strictest content-only setting.
- `events/*.jsonl` — benign host, web, proxy, DNS and registry events, one JSON
  object per line, each using the field names the rules use (`Image`,
  `CommandLine`, `c-useragent`, `QueryName`, `TargetObject`, …). These are normal
  activity that resembles but is not the malicious patterns.
- `allow.yml` — the few rules allowed to fire on benign data, each with a ceiling
  and a reason. Empty means every rule is expected to be silent.

## Growing it

Add a capture or an events file, then run `python tools/noise_check.py` to
refold the report and commit it. The corpus starts small and is meant to grow:
the more varied the benign data, the stronger the noise figure.

- `benign-baseline.pcap` — a real browser session against a web app
  (OWASP Juice Shop), captured in the lab.
