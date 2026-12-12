# Splunk app

One app with the searches for every framework and the shared behaviors, the indicator lookups and the Agentic Attack Activity dashboard. Built by `tools/build_splunk.py`; do not edit by hand.

Download `agentic-attack-detections-splunk.tgz` from the [latest release](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-splunk.tgz) and install it with **Apps > Manage Apps > Install app from file**, or copy [`TA-agentic-attack-detections/`](TA-agentic-attack-detections) into `$SPLUNK_HOME/etc/apps/`. The app replaces the ARTEX-only app of the same name.

## Set up

1. **Settings > Advanced search > Search macros**: point `aad_indexes` at the indexes that hold your endpoint, web, DNS and cloud logs. It ships as `index=*`.
2. The data source macros find events by CIM tags and sourcetypes, so data from a CIM-compliant add-on needs no change. Edit a macro if your data is tagged differently.
3. Every search ships disabled. Run one over 30 days to baseline it, then enable it.
4. Enabled searches write their results to the `summary` index and to Triggered Alerts. The dashboard reads the summary index.

| Macro | Finds | Default |
| --- | --- | --- |
| `aad_process` | Process starts | `tag=process tag=report` |
| `aad_file` | File creation | `tag=endpoint tag=filesystem` |
| `aad_registry` | Registry writes | `tag=endpoint tag=registry` |
| `aad_dns` | DNS queries | `tag=network tag=resolution tag=dns` |
| `aad_proxy` | Outbound proxy logs | `tag=web tag=proxy` |
| `aad_web` | Your web server, load balancer and WAF logs | `tag=web NOT tag=proxy` |
| `aad_aws_cloudtrail` | AWS CloudTrail | `sourcetype=aws:cloudtrail` |
| `aad_azure_signin`, `aad_azure_audit`, `aad_azure_activity` | Entra ID sign-ins and audit log, Azure activity log | the Microsoft add-on sourcetypes |
| `aad_azure_keyvault`, `aad_azure_storage` | Azure Key Vault audit log, Azure Storage resource logs | `azure:keyvault`, `azure:storage`, or Event Hub (`mscs:azure:eventhub`) by `category` |
| `aad_okta` | Okta system log | `sourcetype=OktaIM2:log` |

## Searches

- Every Sigma rule in the repository, converted to SPL on CIM field names: `process`, `process_path`, `parent_process_path`, `file_path`, `registry_path`, `query`, `url`, `url_domain`, `uri_path`, `uri_query`, `http_method`, `http_referrer` and `http_user_agent`. Cloud rules keep the JSON field names the AWS, Microsoft and Okta add-ons extract.
- Eight hand-written searches from the ARTEX folder that no Sigma rule can express: the ARTEX user agent in any sourcetype, the fixed-rhythm spray, the spray that ends in a sign-in, the user agent family burst, the Cognito sign-up burst, a service principal assigning a role to itself, bulk Key Vault secret reads and the ARTEX indicator sweep over 30 days.
- Indicator searches for reported addresses, domains (and their subdomains), file hashes and user agents, matched against lookups built from `iocs/indicators.csv`. Indicators past their review date are skipped. So are low-confidence ones, mostly mainstream model APIs such as `api.openai.com`, `api.anthropic.com`, `openrouter.ai` and Bedrock, which match on every machine where AI tools are allowed. To include them, set `aad_indicator_confidence` to `search *`.

Each search runs hourly over the hour that ended ten minutes earlier, so a hit is written to the summary index once. The exceptions are the daily ARTEX indicator sweep, which reads 30 days, and the search over the others, which reads four hours.
- One search over the results of the others, `AI agent behaviors - Three ATT&CK tactics on one entity in 15 minutes`. It reads the summary index and fires when three or more searches, of three or more ATT&CK tactics, named the same `aad_entity` with events inside one 15-minute window. The lookup `aad_search_tactics` gives it each search's tactics: the ones the rule names, or its technique's only tactic. It only sees searches that are enabled, runs hourly like the rest, and reports a chain in the run after its newest result was written.

Each search has its ATT&CK techniques in `action.correlationsearch.annotations`, which Splunk Enterprise Security shows. The search over the others has none of its own.

## Tuning a search

Every search has its own filter macro, `aad_filter_<search name>` in lowercase with underscores, for example `aad_filter_ai_agent_behaviors_aws_access_denied_sweep_across_many_apis`. It sits right after the base search, where the event fields are still there, and ships as `search *`. To exclude your own roles or narrow a slow search, override only the macro in `local/macros.conf`:

```
[aad_filter_ai_agent_behaviors_aws_access_denied_sweep_across_many_apis]
definition = search NOT userIdentity.arn IN ("arn:aws:sts::111122223333:assumed-role/scanner/*")
```

Don't copy the search text into `local/savedsearches.conf`. The copy would hide every later upstream change to the search.

## Updating

Install the new package over the old one with **Install app from file** and **Upgrade app** checked, or push it from your deployment server. Your `local/` settings are kept. Search names stay the same between releases, so searches you enabled by name in `local/savedsearches.conf` stay enabled. The build fails on a rename unless the old name is listed in `RENAMED` in `tools/build_splunk.py`. Any listed rename appears in the app's `README.txt` and in the changelog. Every name the app has shipped is in [`shipped-search-names.txt`](shipped-search-names.txt).

The indicator searches read `lookups/aad_indicators.csv` and `lookups/aad_ioc_*.csv`. To get new indicators between app updates, copy those files from a newer package into the installed app. The next run uses them.

## Splunk Enterprise Security

Every search is a correlation search: it carries `action.correlationsearch.enabled`, `action.correlationsearch.label` and `action.correlationsearch.detection_type = ebd` (which ES 8 needs to list it under **Detections**), its notable has an ES 8 drilldown (`drilldown_searches`), and the app shares its saved searches to all apps (`export = system` in `metadata/default.meta`), so they appear under **Configure > Content > Content Management** in ES. Once enabled, each one raises a notable event (title `<search> on <entity>`, severity from the rule level, security domain from its data source, suppressed per `aad_entity`) and a risk event on `aad_entity` as a `system` object, scored 10, 25, 50, 75 or 100 for informational to critical. Without ES, results still go to the summary index and Triggered Alerts, but Splunk logs `Alert action "notable" not found` and the same for `risk` in `_internal` each time an enabled search fires. To keep the log clean on a Splunk without ES, clear the two actions in a `local/savedsearches.conf` (`action.notable = 0`, `action.risk = 0` under `[default]`). Each one adds `aad_framework` and `aad_entity` (the source address for web, sign-in and cloud events, the machine for endpoint events) to its results.

## Dashboard

**Agentic Attack Activity** has a card for each framework: hosts and addresses with a result in the time range, results per day, how many of them first appeared in the last seven days, the count for all time, and the framework's usual console port. Below the cards is a table of the latest results.
