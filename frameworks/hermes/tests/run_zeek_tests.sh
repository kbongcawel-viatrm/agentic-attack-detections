#!/usr/bin/env bash
# Run the Hermes Zeek package against tests/hermes-sample.pcap: every notice must fire and the near misses must stay quiet.
# Rebuild the capture with: python3 tests/make_pcap.py
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$work" && zeek -C -r "$OLDPWD/tests/hermes-sample.pcap" "$OLDPWD/zeek/hermes" >/dev/null 2>stderr.txt)
log="$work/notice.log"
fail=0
# expect <notice> <client>: a line of that notice type for the request from that client. quiet <what> <client>: no notice line holds it.
expect() { if ! { grep "Hermes::$1" "$log" 2>/dev/null || true; } | grep -qF -- "$2"; then echo "MISSING: $1 for $2"; fail=1; fi; }
quiet() { if grep -qF -- "$2" "$log" 2>/dev/null; then echo "UNEXPECTED: $1"; fail=1; fi; }

if [ -s "$work/stderr.txt" ]; then echo "UNEXPECTED: zeek wrote to stderr"; cat "$work/stderr.txt"; fail=1; fi
expect Console_Page 10.0.0.20   # dashboard
expect Console_Page 10.0.0.21   # sign-in page
expect Console_Page 10.0.0.22   # Chinese sign-in page
expect Console_Page 10.0.0.23   # WebUI Server header
quiet "a blog post about Hermes Agent" 10.0.0.40
quiet "a page titled Hermes Agent" 10.0.0.41
quiet "another Hermes product" 10.0.0.42

if [ "$fail" -eq 0 ]; then echo "PASS"; else echo "FAIL"; exit 1; fi
