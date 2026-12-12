#!/usr/bin/env bash
# Run the Cairn Zeek package against tests/cairn-sample.pcap: every notice must fire and the near misses must stay quiet.
# Rebuild the capture with: python3 tests/make_pcap.py
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$work" && zeek -C -r "$OLDPWD/tests/cairn-sample.pcap" "$OLDPWD/zeek/cairn" >/dev/null 2>stderr.txt)
log="$work/notice.log"
fail=0
# expect <notice> <client>: a line of that notice type for the request from that client. quiet <what> <client>: no notice line holds it.
expect() { if ! { grep "Cairn::$1" "$log" 2>/dev/null || true; } | grep -qF -- "$2"; then echo "MISSING: $1 for $2"; fail=1; fi; }
quiet() { if grep -qF -- "$2" "$log" 2>/dev/null; then echo "UNEXPECTED: $1"; fail=1; fi; }

if [ -s "$work/stderr.txt" ]; then echo "UNEXPECTED: zeek wrote to stderr"; cat "$work/stderr.txt"; fail=1; fi
expect Console_Page 10.0.0.20   # stock page
expect Console_Page 10.0.0.21   # renamed Zero, beacon animation behind nginx
expect Console_Page 10.0.0.22   # renamed, scripts served by uvicorn
expect Console_Page 10.0.0.23   # Chinese name 衍迹
expect Server_Exposed 10.0.0.24 # OpenAPI description
expect Server_Exposed 10.0.0.25 # project list
quiet "the vendored scripts behind another server" 10.0.0.40
quiet "another cytoscape app on uvicorn" 10.0.0.41
quiet "the animation name in a blog post" 10.0.0.42
quiet "the Chinese name in a page body" 10.0.0.43
quiet "an ordinary project list" 10.0.0.44

if [ "$fail" -eq 0 ]; then echo "PASS"; else echo "FAIL"; exit 1; fi
