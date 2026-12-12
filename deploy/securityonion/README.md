# Security Onion

Security Onion's Detections module can load this repository's Suricata, Sigma and YARA rules directly. Each one is a setting under **Administration > Configuration > soc > config > server > modules**. Turn on **Show advanced settings** to see them. The settings are lists: keep the entries that are already there and add the ones below.

## Suricata

Setting: `suricataengine > rulesetSources`. Add:

```yaml
- name: Agentic-Attack-Detections
  description: Rules for AI agent attack frameworks, high and medium confidence
  enabled: true
  sourceType: url
  sourcePath: https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.rules
  urlHash: https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.rules.md5
  license: MIT
  readOnly: true
  deleteUnreferenced: true
```

The URL always serves the latest release, and the `.md5` file lets Security Onion skip the download when nothing changed. The rules use SIDs 3800000 to 3819999, a block allocated on [sidallocation.org](https://sidallocation.org). The low-confidence hunting rules and the address rules are separate files in the same release: `agentic-attack-detections-hunting.rules` and `agentic-attack-detections-addresses.rules`. Add either as an entry of its own if you want it.

## Sigma

Setting: `elastalertengine > rulesRepos`. Add:

```yaml
- repo: https://github.com/ThreatDefence/agentic-attack-detections
  license: MIT
  folder: generated/securityonion/sigma
  community: true
  rulesetName: agentic-attack-detections
```

[`generated/securityonion/sigma/`](../../generated/securityonion/sigma) holds every active Sigma rule in the repository, one folder per framework plus `behaviors` and `general`. `tools/build_securityonion.py` copies it from the rule folders, and CI fails if it is out of date.

Rules from a new repository are imported disabled. To turn them on by level, add an entry to `elastalertengine > enabledSigmaRules`:

```yaml
- ruleset: ["agentic-attack-detections"]
  level: ["critical", "high"]
  product: ["*"]
  category: ["*"]
  service: ["*"]
```

## YARA

Setting: `strelkaengine > rulesRepos`. Add:

```yaml
- repo: https://github.com/ThreatDefence/agentic-attack-detections
  license: MIT
  folder: generated/securityonion/yara
  community: true
  rulesetName: agentic-attack-detections
```

Strelka scans the files Security Onion extracts from network traffic with these rules.

## Updates

New settings apply within 15 minutes. Security Onion then pulls the repositories on its schedule (every 24 hours by default). To pull now: **Detections > Options > Suricata, ElastAlert or Strelka > Full Update**.
