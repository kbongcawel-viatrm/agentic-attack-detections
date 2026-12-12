#!/bin/sh
# Runs Suricata from a container image, so the tests can use a version the system does not package.
# Install it as "suricata" ahead of any other on PATH:
#   install -m 755 tests/suricata/suricata-in-container.sh ~/bin/suricata
#   SURICATA_IMAGE=jasonish/suricata:8.0.8 python3 tests/suricata/run_tests.py
# The tests write their packets and rules under /tmp and pass absolute paths, so /tmp and the repository are mounted at
# the same paths inside the container.
repo=$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null || echo "$PWD")
exec docker run --rm --entrypoint suricata -v /tmp:/tmp -v "$repo:$repo" -w "$PWD" "${SURICATA_IMAGE:-jasonish/suricata:8.0.8}" "$@"
