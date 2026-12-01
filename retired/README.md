# Retired frameworks

Part of [Agentic Attack Detections](../README.md).

Rules for frameworks that are no longer worth running. A framework moves here when its code no longer runs or its project has been closed, and no public report shows it used in an attack.

| Framework | Retired | Why |
|---|---|---|
| [MAPTA](mapta) | December 1, 2026 | The public release is sanitised and is missing a module it imports, so it does not run as published. No public report of use in an attack |
| [MCP for Security](mcp-for-security) | December 1, 2026 | Deprecated by its authors in March 2026 in favour of another product. No public report of use in an attack |

What retiring changes:

- The folder keeps its rules, hunts, YARA and documentation as they were, and its Suricata rule numbers stay reserved.
- Its indicators move out of [`iocs/indicators.csv`](../iocs/indicators.csv) into `indicators.csv` in the folder, so they leave the feeds, the STIX bundle and the Sentinel watchlist. The folder's watchlist sweep hunt finds nothing unless you load that file yourself.
- Its rules leave the release files, the Sentinel templates, the Splunk app, the Elastic import and the ATT&CK coverage pages.
- The validator still parses everything here, and the Suricata and Sigma tests still run, so the rules keep loading for anyone who uses them.

To bring a framework back, move its folder to `frameworks/`, add its rows back to `iocs/indicators.csv`, restore its entries in `tools/build_feeds.py` and `tools/build_splunk.py`, and run the build tools.
