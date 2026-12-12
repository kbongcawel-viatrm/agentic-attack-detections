# TLS fingerprint lab

Records the TLS ClientHello that real HTTP client libraries send, and computes JA3 and JA4 from the recorded bytes. The results feed
[`docs/tls-client-fingerprints.md`](../../docs/tls-client-fingerprints.md), which is reference data: no rule is built from it, and that page says why.

Nothing leaves the machine: the clients connect to a TLS server that the script starts on `localhost`.

```bash
python3 lab/tls-fingerprints/capture.py                   # run every client, write captures.jsonl (about ten minutes the first time)
python3 lab/tls-fingerprints/capture.py --only "go "      # re-run only the clients whose name starts with this text
python3 lab/tls-fingerprints/verify.py                    # check every JA3 and JA4 against Wireshark and Suricata
python3 tools/build_tls_table.py                          # rebuild fingerprints.csv and docs/tls-client-fingerprints.md
```

| File | What it is |
|---|---|
| [`capture.py`](capture.py) | The TLS server and the list of clients and versions (`PYTHONS`, `PY_CLIENTS`, `GO`, `NODE`). It keeps the first TLS record of each connection, then completes the handshake and reads the request, so the user agent is stored next to the fingerprint |
| [`clients/`](clients) | One small program per runtime that makes a single HTTPS request with default settings |
| [`ja.py`](ja.py) | JA3 and JA4 computed from the raw ClientHello, with no dependency |
| [`verify.py`](verify.py) | Replays the recordings into a pcap and compares: JA3 with Wireshark and with a Suricata `ja3.hash` rule, JA4 with Wireshark and, when the Suricata on the PATH is version 8, with a `ja4.hash` rule |
| [`captures.jsonl`](captures.jsonl) | One line per client and fingerprint: what ran, the versions it reported, how many connections produced it, and the ClientHello in hex |
| [`fingerprints.csv`](fingerprints.csv) | The table built from the recordings: client, versions, TLS library, ALPN, user agent, JA4, JA3 and the cipher list family |

## What it needs

- [`uv`](https://docs.astral.sh/uv/), which downloads each Python version and builds one environment per client and version under the temp directory.
- Go 1.21 or later (older and newer toolchains are fetched through `GOTOOLCHAIN`), Node.js with `npx`, and curl.
- Playwright with its Chromium, for the browser recordings.
- `openssl` for the server certificate. `verify.py` also needs `scapy`, `tshark` and `suricata`.

A client that cannot be installed or does not reach the server is printed as `SKIP` with the reason and left out. Nothing is filled in by hand.

## Adding a client

Add it to the lists at the top of `capture.py`, or add a program under `clients/` and a line in `matrix()`. Run the capture for it with `--only`,
then `verify.py` and `tools/build_tls_table.py`. If the new recording has a cipher list that is in no family, the table build stops and prints the
list: add it to `CIPHER_LISTS` in `tools/build_tls_table.py`.

The recordings depend on the versions the package indexes serve on the day, so a later run adds rows for newer releases. Keep the old rows:
they are still what those versions send.
