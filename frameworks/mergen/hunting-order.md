# Where to start

1. **Check your web and proxy logs** with hunt 02 for `7919191|add:6841`, `7919*6841` and `data-p=m<10 hex>` in query values, and for the user agents `mergen` and `mergen/...` leaving your network. Suricata 3817361 to 3817365 see the same on the wire.
2. **Check the hosts that may run it** with hunt 01: `mergen campaign`, `mergen hackbrowser`, `~/.mergen/bin/mergen`, and `.mergen/firewall-audit.jsonl` or `.mergen/findings/<session>/poc/` in a project folder. The PoC scripts show what was found and against which host.
3. **Look for a Mergen server** on your network: `x-mergen-directory` in requests (3817366), and the API-only answer or console page (3817367, 3817368) on 4096. Without `MERGEN_SERVER_PASSWORD` anyone who reaches it can drive the agent.
4. **Check for model traffic from servers** (behaviors hunt 02), which catches Mergen whatever model it uses.
