# ARTEX Detection Rules and IOCs

Part of [Agentic Attack Detections](../../README.md). Shared indicators and feeds live at the repository root; the rules for behaviors that every agentic framework shows are in [`behaviors/`](../../behaviors).

Detection rules, hunting queries and indicators for **ARTEX**, the open-source agentic AI penetration testing framework that state-aligned and criminal groups have used in real intrusions since August 2026. Includes its renamed builds and forks: ScopeWeaver, LUCK, Guanlan SEC, AntiFox and ARTEX PRO.

Maintained by [ThreatDefence](https://threatdefence.com). The full advisory, with how ARTEX works, who uses it and what each hunt looks for, is at
**https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting**

| | |
|---|---|
| Actors | Storm-0940, Storm-3358, VAPOR PANDA, an unattributed actor targeting South Korean finance, and financially motivated operators. Microsoft's report of November 25, 2026 adds Onyx Sleet, Pearl Sleet, Crystal Typhoon and Salt Typhoon as actors that have added ARTEX to their tooling, without naming victims |
| Targets | Microsoft 365 and Entra ID, Okta, AWS, Azure, web applications, Active Directory |
| Platforms | Sigma, Microsoft Sentinel and Defender XDR, Splunk, Elastic, Zeek, Suricata, YARA, osquery, STIX 2.1 |
| Status | Experimental. Tested for syntax, conversion and against a synthetic pcap. Baseline every rule on your own data before alerting |

## Microsoft's report of November 25, 2026

Microsoft's [second ARTEX report](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) names more actors (the table above), says ThreatBook (微步在线) claimed ownership of ARTEX in November 2026 and sells access to "ARTEX Pro" next to CyberStrikeAI Enterprise Edition, and publishes six hunts with thresholds. Where each one lives here:

| Microsoft's hunt | Threshold it gives | Here |
|---|---|---|
| Web server processes running bursts of shell commands | 10 different command lines in 5 minutes | [General hunt 12](../../general/sentinel/hunting/12-web-and-database-services-starting-shells-and-download-tools.kql) (5 in 10 minutes) and the Sigma rules for a web service starting a shell |
| Script files written to web folders by web or database server processes | Any write by a database process, or 3 files in 10 minutes | [General hunt 13](../../general/sentinel/hunting/13-scripts-written-into-web-directories.kql), and [general hunt 20](../../general/sentinel/hunting/20-short-lived-web-shells-with-numbered-names.kql) for the "short-lived web shells with incrementing names" the report describes |
| Commands that read several kinds of credential and secret files | 3 kinds in 10 minutes | [General hunt 19](../../general/sentinel/hunting/19-commands-reading-several-kinds-of-secret-files.kql) |
| Service principal sign-ins for several applications from one IP address | 3 applications in an hour, with failures and a success | [General hunt 07](../../general/sentinel/hunting/07-service-principal-secret-failures-then-success.kql) |
| Machine-speed web request bursts and default ARTEX user agents | 100 different paths and 50 client errors in a minute | [General hunt 21](../../general/sentinel/hunting/21-one-client-sweeping-many-paths-in-a-minute.kql). The user agents (`artex-enrich/*`, `norma/*`) are in [hunt 23](sentinel/hunting/23-norma-page-reads-and-the-enrichment-probe.kql), the user agent Sigma rules and the indicators |
| Application credential changes and role assignments by the same identity | Both within an hour | [General hunt 08](../../general/sentinel/hunting/08-applications-changing-their-own-access.kql) and the analytics rule for a service principal assigning itself a role |

The report's own summary is speed: "an AI agent went from searching GitHub for client secrets to taking data from Azure Key Vault in five minutes." The rule for [three ATT&CK tactics on one entity in 15 minutes](../../behaviors/sentinel/analytics/three-attack-tactics-on-one-entity-in-15-minutes.yaml) is built on that. Microsoft Defender Antivirus reports ARTEX activity as `Behavior:Win64/ArtexAI`.

## AntiFox (added in 2.6.0)

AntiFox ([AntiFox-AI/antifox](https://github.com/AntiFox-AI/antifox)) is ARTEX 0.1.1 renamed and maintained as its own project, so every ARTEX rule applies to it. Arctic Wolf Labs tied AntiFox consoles on Alibaba Cloud to intrusions in which an IIS web shell read `web.config` secrets and stolen AWS keys were used for broad enumeration that read a production secret. **Hunt 31** covers that sequence. The indicators add the two Arctic Wolf addresses, exposed AntiFox consoles, the console title, image `ghcr.io/antifox-ai/antifox`, its `antifox-enrich/1.0` and `antifox-selfupdate` user agents, its unauthenticated recording proxy on 8788 and the web shell file patterns.

## What's new in 1.1.0

Version 1.1.0 adds detections drawn from the ARTEX source code itself, not only from reported intrusions. [`docs/source-code-signals.md`](source-code-signals.md) lists every signal with the file it comes from, the log source that sees it and how easily an operator can remove it. The article that explains them is at **https://threatdefence.com/article/artex-source-code-signals-deep-hunting**.

- **Hunts 23 to 30:** norma page reads and the Go enrichment probe, the ARTEX container toolchain seen from one source, request rates that match the ARTEX noise profiles, headless browser sign-ins and relayed MFA, accounts registered while probing, ARTEX running on a monitored host, console traffic in proxy logs, and bracketed-paste bytes in shell input.
- **Two analytics rules:** ARTEX code-default user agents, and the ARTEX agent shell or proxy credential on a host.
- **31 indicators** with the source file for each, and corrected context for `norma/0.4` and the `spa-api-recon` user agents.

The branded user agents, markers and file paths in the 1.0.0 indicators (for example `artex-pentest/1.0`, `X-ARTX-KEY` and `C:\ProgramData\artx5v\`) do not appear in the public ARTEX code. They come from reporting on intrusions, where the agents chose them at run time, and each one now names the publication it first appeared in ([where the branded strings come from](source-code-signals.md#where-the-branded-strings-come-from)). Keep hunting for them, and expect a careful operator to look like the signals in 1.1.0.

See [`CHANGELOG.md`](../../CHANGELOG.md) for the full list.

## What is in the repository

| Folder | Contents |
|---|---|
| [`iocs/indicators.csv`](../../iocs/indicators.csv) | 215 indicators: user agents, request artifacts, host artifacts, strings from the ARTEX source code, hashes, favicon hashes, domains, URLs and addresses. Each row has its source, confidence and a review date for addresses. This file is the single source for every feed |
| [`feeds/`](../../feeds) | Generated from the CSV: STIX 2.1 bundle, Sentinel watchlist and plain lists of addresses, domains, URLs, user agents and hashes |
| [`sigma/`](sigma) | 16 Sigma rules for web, proxy, process, file, DNS, AWS, Entra ID and Okta logs. The general ones moved out ([where to](#moved-out-of-the-artex-folder)) |
| [`generated/`](../../generated) | The Sigma rules converted to Splunk SPL, Sentinel ASIM KQL and Elastic ES\|QL and Lucene. [`SUMMARY.md`](../../generated/SUMMARY.md) shows which rule converted to which backend |
| [`sentinel/hunting/`](sentinel/hunting) | 15 KQL hunts for Microsoft Sentinel and Defender XDR advanced hunting. Hunts 23 to 30 come from a review of the ARTEX source code ([`docs/source-code-signals.md`](source-code-signals.md)) |
| [`sentinel/analytics/`](sentinel/analytics) | 3 scheduled analytics rules in the Sentinel template format. Four more moved out ([where to](#moved-out-of-the-artex-folder)) |
| [`splunk/`](splunk) | Eight hand-written Splunk searches that no Sigma rule can express (bursts, rhythms, sprays and the 30-day indicator sweep), and their macros. They ship in the [Splunk app](../../deploy/splunk) with the searches built from Sigma for ARTEX and every other framework |
| [`elastic/`](elastic) | 9 ES\|QL hunts, and the EC2 DryRun burst rule in the Elastic detection-rules TOML format. Every other ARTEX rule for Elastic is built from the Sigma rules into the [Kibana import](../../generated/elastic_ndjson) |
| [`zeek/`](zeek) | A detection script that raises notices for ARTEX traffic, and an Intel framework file |
| [`suricata/`](suricata) | 27 rules for user agents, probe artifacts, console pages, C2 domains and toolkit payload hosts, plus generated address rules |
| [`yara/`](yara) | 4 rules for ARTEX binaries, console assets, the backdoored console and probe files |
| [`osquery/`](osquery) | A pack for probe files and accounts, web service child shells, listening consoles and container images |
| Docs | [Where to start](hunting-order.md), the [coverage matrix](coverage.md) and the [signals in the ARTEX source code](source-code-signals.md) |
| [`tools/`](../../tools) | Feed builder, Sigma converter and validator |
| [`tests/`](tests) | A synthetic pcap and the Zeek and Suricata tests |

## Moved out of the ARTEX folder

Many of the ARTEX rules never looked for ARTEX itself. They look for things any agent does with stolen access: password sprays, cloud permission sweeps, web services starting shells, Kerberoasting. They now run for every framework. Those whose speed or spread points at an AI agent sit in [`behaviors/`](../../behaviors). The rest are steps any attacker takes and sit in [`general/`](../../general). All keep their ids, so a redeploy updates them in place. This folder keeps the rules that need ARTEX's own names, files, traffic or code.

| Was here | Now |
|---|---|
| Hunt 02, `02-password-spray-at-a-fixed-rhythm.kql` | [AI agent hunt 05](../../behaviors/sentinel/hunting/05-password-spray-at-a-fixed-rhythm.kql) |
| Hunt 03, `03-a-spray-that-ends-in-a-successful-sign-in.kql` | [General hunt 06](../../general/sentinel/hunting/06-a-spray-that-ends-in-a-successful-sign-in.kql) |
| Hunt 05, `05-applications-changing-their-own-access.kql` | [General hunt 08](../../general/sentinel/hunting/08-applications-changing-their-own-access.kql) |
| Hunt 06, `06-scripted-microsoft-graph-bursts-by-an-application.kql` | [General hunt 16](../../general/sentinel/hunting/16-scripted-microsoft-graph-bursts-by-an-application.kql) |
| Hunt 07, `07-bulk-key-vault-secret-reads.kql` | [General hunt 09](../../general/sentinel/hunting/09-bulk-key-vault-secret-reads.kql) |
| Hunt 08, `08-cloudwatch-log-searches-with-a-stolen-aws-key.kql` | [General hunt 10](../../general/sentinel/hunting/10-cloudwatch-log-searches-with-a-stolen-aws-key.kql) |
| Hunt 09, `09-cognito-sign-up-abuse-and-the-discovery-sweep-after-it.kql` | [General hunt 11](../../general/sentinel/hunting/11-cognito-sign-up-abuse-and-the-discovery-sweep-after-it.kql) |
| Hunt 11, `11-web-and-database-services-starting-shells-and-download-tools.kql` | [General hunt 12](../../general/sentinel/hunting/12-web-and-database-services-starting-shells-and-download-tools.kql) |
| Hunt 12, `12-servers-calling-webhook-and-tunnel-services-or-downloading-f.kql` | [General hunt 14](../../general/sentinel/hunting/14-servers-calling-webhook-and-tunnel-services.kql) |
| Hunt 13, `13-scripts-written-into-web-directories.kql` | [General hunt 13](../../general/sentinel/hunting/13-scripts-written-into-web-directories.kql) |
| Hunt 14, `14-aws-permission-testing-and-the-foothold-that-follows.kql` | [AI agent hunt 09](../../behaviors/sentinel/hunting/09-aws-permission-testing-and-the-foothold-that-follows.kql) |
| Hunt 15, `15-azure-capability-checks-validate-sweeps-and-kudu-sign-ins.kql` | [AI agent hunt 07](../../behaviors/sentinel/hunting/07-azure-capability-checks-validate-sweeps-and-kudu-sign-ins.kql) |
| Hunt 16, `16-kerberoasting-dcsync-and-winrm-fan-out.kql` | [General hunt 15](../../general/sentinel/hunting/15-kerberoasting-dcsync-and-winrm-fan-out.kql) |
| Hunt 17, `17-user-agent-family-burst-from-one-source.kql` | [AI agent hunt 04](../../behaviors/sentinel/hunting/04-user-agent-family-burst-from-one-source.kql) |
| Hunt 18, `18-service-principal-secret-failures-then-success.kql` | [General hunt 07](../../general/sentinel/hunting/07-service-principal-secret-failures-then-success.kql) |
| Hunt 19, `19-one-application-hitting-many-resources.kql` | [AI agent hunt 06](../../behaviors/sentinel/hunting/06-one-application-hitting-many-resources.kql) |
| Analytics rule `artex-cloudwatch-secret-search.yaml` | [General: `cloudwatch-secret-search.yaml`](../../general/sentinel/analytics/cloudwatch-secret-search.yaml) |
| Analytics rule `artex-ec2-dryrun-burst.yaml` | [AI agent: `ec2-dryrun-burst.yaml`](../../behaviors/sentinel/analytics/ec2-dryrun-burst.yaml) |
| Analytics rule `artex-fixed-rhythm-password-spray.yaml` | [AI agent: `fixed-rhythm-password-spray.yaml`](../../behaviors/sentinel/analytics/fixed-rhythm-password-spray.yaml) |
| Analytics rule `artex-service-principal-self-role-assignment.yaml` | [General: `service-principal-self-role-assignment.yaml`](../../general/sentinel/analytics/service-principal-self-role-assignment.yaml) |
| Sigma: AWS access denied sweep and EC2 DryRun burst correlations, with their base rules | AI agent: [`behaviors/sigma/correlations/`](../../behaviors/sigma/correlations), [`behaviors/sigma/cloud/aws/`](../../behaviors/sigma/cloud/aws) |
| Sigma: Azure validate sweep correlation and its base rule | AI agent: [`behaviors/sigma/correlations/`](../../behaviors/sigma/correlations), [`behaviors/sigma/cloud/azure/`](../../behaviors/sigma/cloud/azure) |
| Sigma: Entra ID password spray and remote tasklist fan-out correlations, with their base rules | General: [`general/sigma/correlations/`](../../general/sigma/correlations) |
| Sigma: CloudWatch secret search, application credential added, role assigned to a service principal | General: [`general/sigma/cloud/`](../../general/sigma/cloud) |
| Sigma: web or database service starts a shell (Linux, Windows, SQL Server), svchost and system binaries in the wrong folder | General: [`general/sigma/process_creation/`](../../general/sigma/process_creation) |
| Sigma: callback services in DNS | General: [`general/sigma/dns_query/`](../../general/sigma/dns_query) |
| Sigma: unsigned (alg none) token probe | General: [`general/sigma/web/`](../../general/sigma/web) |

The ARTEX hunts that stayed keep their numbers, so the gaps in the numbering are the hunts that moved.

## Quick start

**Microsoft Sentinel.** Upload `feeds/sentinel-watchlist.csv` as a watchlist with the alias `AGENTIC_IOCs` and the search key `value`, then run `sentinel/hunting/21-watchlist-indicator-sweep.kql` (it filters the watchlist to ARTEX rows). Import the analytics rules from `sentinel/analytics/` and the rules that moved out from [`behaviors/sentinel/`](../../behaviors/sentinel) and [`general/sentinel/`](../../general/sentinel), or deploy them all with the [Sentinel templates](../../deploy/sentinel). The hunts also run in Defender XDR advanced hunting where the tables exist.

**Splunk.** Install the [Splunk app](../../deploy/splunk) from the latest release. It has the ARTEX searches, every other framework's, and the indicator lookups. Point the `aad_indexes` macro at your indexes, run each saved search over 30 days, then enable it.

**Elastic.** Paste the ES|QL hunts into Discover. Load the TOML rules with Elastic's detection-rules tooling, or recreate them in Kibana from the query and settings in each file. Fields follow ECS and the AWS, Azure and Elastic Defend integrations.

**Zeek.** Add `@load /path/to/zeek/artex` to `local.zeek`, and load `zeek/intel/artex.intel` through the Intel framework (see [`zeek/README.md`](zeek/README.md)).

**Suricata.** Add `suricata/artex.rules` and `suricata/artex-ip.rules` to your rule files. HTTP rules need cleartext or decrypted traffic. DNS and TLS SNI rules work on encrypted traffic.

**Sigma.** Convert with `sigma convert -t <backend> -p <pipeline> sigma/`, or use the conversions in `generated/`.

**Threat intelligence platforms.** Import `feeds/stix2.1-bundle.json`.

## Confidence

| Level | Meaning | How to use it |
|---|---|---|
| High | Specific to ARTEX: a user agent naming it, its probe artifacts, reported C2 domains, file hashes | Alert |
| Medium | Seen in ARTEX activity but changeable or shared: reported addresses, generic agent SDK user agents, community-reported markers | Alert after baselining, or hunt |
| Low | Legitimate services ARTEX uses: webhook.site, DNS log services, geolocation and AI model APIs | Context for another finding only |

Addresses from cloud and VPS providers are reassigned. Every address has a `review_by` date 180 days after it was reported. Check before you block.

## Testing

```bash
pip install -r tools/requirements.txt
python3 tools/validate.py                              # from the repository root
python3 tools/convert.py
python3 frameworks/artex/tests/make_pcap.py            # regenerate the synthetic pcap
bash frameworks/artex/tests/run_network_tests.sh       # needs zeek and suricata on the PATH
```

Last run: Suricata 8.0.8 and Zeek 9.0.1, all expected alerts and notices, no hit on the benign traffic in the pcap.

The pcap is synthetic. No rule in this repository has been tested against a captured ARTEX intrusion, so treat every rule as experimental until it has run on your own data.

## Contributing

Pull requests are welcome. Add new indicators to `iocs/indicators.csv` with their source, run `python3 tools/build_feeds.py` and `python3 tools/validate.py`, and commit the regenerated files. Report false positives as issues, with the rule name and the shape of the event (no customer data).

## License

MIT. See [LICENSE](../../LICENSE). Each indicator names its source in `iocs/indicators.csv`. Use them in your own products and feeds.

## Disclaimer

Provided as is, without warranty. A match is a lead, not a verdict. Absence of a match does not mean absence of compromise.
