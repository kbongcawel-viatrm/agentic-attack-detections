# Roadmap

Attack frameworks change their names and strings easily. What an attacking AI agent does is harder to hide: it works at machine speed, tries many tools in minutes and leaves files behind. So more of the work here now goes into rules for that behavior, and into proving that every rule works.

There are no dates. This page is updated with each release.

## Now

- **Behavior rules.** Machine-speed activity in Azure, Entra and Microsoft 365. Many attack tools on one host within minutes. Agent work folders and reports left on disk.
- **Proof.** Test events for every Sigma rule, Zeek tests in CI, and a sample log for each hunt.
- **Decoys.** Bait that an agent takes and a person doesn't, rolled fresh for every install: Entra ID, Microsoft 365, Azure Key Vault, storage and SQL, canary secrets in real vaults, and AWS keys so far, with rules for Microsoft Sentinel, Splunk and Elastic, in [`decoys/`](decoys). Planting works without Sentinel, with the decoys' logs sent to an event hub for Splunk and Elastic.

## Next

- **More log sources.** Google Cloud, Okta, Kubernetes and build pipelines.
- **More decoys.** Kubernetes decoys, decoy files for SSH, kubeconfig and MCP settings, and decoy web, MCP and model endpoints inside a network.
- **Easier setup.** One-step deployment for Microsoft Sentinel, Splunk and Elastic content for every framework. Issues: [Sentinel](https://github.com/ThreatDefence/agentic-attack-detections/issues/23), [Splunk](https://github.com/ThreatDefence/agentic-attack-detections/issues/24), [Elastic](https://github.com/ThreatDefence/agentic-attack-detections/issues/25).

## Later

- A safe kit that reproduces a framework's traces, so you can test your own pipeline.
- Notes for each behavior on what to check when a rule fires.

Want something added or moved up? Open an issue. A false positive report, a public sighting or sample events all help.
