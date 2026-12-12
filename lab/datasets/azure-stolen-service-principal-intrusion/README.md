# Azure intrusion with a stolen service principal: anonymised sample

727 events from one Azure estate during a real intrusion: Key Vault audit events, App Service HTTP logs and a few
Activity log events. Every event carries a `label`, so a rule run over the file shows both what it catches and what it
fires on that it should not. The Azure and web rules that came from this intrusion are checked against it:

- `general/sigma/cloud/azure/azure_keyvault_*.yml` and `general/sigma/correlations/azure_keyvault_*.yml`
- `general/sigma/web/web_nextjs_revalidate_or_draft_post.yml`, `web_ssrf_cloud_metadata_in_parameter.yml` and
  `web_encoded_path_traversal.yml`

The Activity log rules from the same intrusion (`azure_activity_*`) are not in the sample, because the victim's Activity
log export had stopped during the attacker's second visit. The staff events are there to show near misses.

```bash
python3 lab/datasets/azure-stolen-service-principal-intrusion/replay.py       # hits per rule, split by label
python3 lab/datasets/azure-stolen-service-principal-intrusion/replay.py -v    # and the first five events each rule matched
```

`replay.py` runs every Key Vault, Activity log and web server Sigma rule in the repository through the CI evaluator in
[`tests/sigma/run_tests.py`](../../../tests/sigma/run_tests.py). App Service HTTP log fields are renamed to the W3C names
the web server rules use. It also evaluates the `value_count` and `event_count` correlations over a sliding window per
group.

## What happened

- The attacker scanned the public website and then went straight to the web app's `azurewebsites.net` name, which
  bypassed the application gateway and its WAF. Over two days, from one address, it:
  - pointed the Next.js image optimiser at the Azure and AWS metadata services and at loopback;
  - enumerated `/api` routes;
  - sent dozens of POSTs to `/api/revalidate`;
  - tried `..%5C` and `%u005c` traversal;
  - left ARTEX-style probe paths and the user agent `ARTEX-9848`.
- It then took a content management system on its default host name, found a storage account key, and downloaded
  infrastructure-as-code state that held deployment service principal secrets.
- Days later it used one of those service principals from three addresses outside Azure. It read Key Vault with curl,
  python-requests and Python-urllib, which no legitimate caller in the estate used. It read 53 secrets, over a hundred
  secret versions, in 25 minutes. It was refused on five other vaults, and probed a secret name it made up.

## Labels

| `label` | Events | What it is |
|---|---:|---|
| `attacker` | 692 | The attacker's web requests (543) and Key Vault calls with the stolen service principal (149) |
| `responder` | 17 | The incident responders' application reading Key Vault with curl during the response |
| `staff` | 18 | Staff locking down storage accounts and rotating keys during the response (Activity log) |

## Replay result

```
rule                                                                            hits  by label
general/sigma/cloud/azure/azure_keyvault_access_denied_app.yml                    22  {'attacker': 21, 'responder': 1}
general/sigma/cloud/azure/azure_keyvault_scripted_client.yml                     166  {'attacker': 149, 'responder': 17}
general/sigma/cloud/azure/azure_keyvault_secret_read_by_app.yml                  145  {'attacker': 144, 'responder': 1}
general/sigma/web/web_encoded_path_traversal.yml                                   3  {'attacker': 3}
general/sigma/web/web_nextjs_revalidate_or_draft_post.yml                         47  {'attacker': 47}
general/sigma/web/web_ssrf_cloud_metadata_in_parameter.yml                        19  {'attacker': 19}

correlation                                                                    groups  labels in firing windows
general/sigma/correlations/azure_keyvault_denied_across_vaults.yml                  1  {'attacker': 3}
general/sigma/correlations/azure_keyvault_secret_harvest.yml                        1  {'attacker': 25}
```

Both correlations fire on the attacker only. The scripted-client rule also fires on the responders, who used curl. That
rule lists responders as a false positive and says to allow them by application id and address together. The base
rules for the correlations are informational and are not meant to alert on their own.

## How it was anonymised

Each field is kept only if it is on a list, and anything else is dropped. What is kept is rewritten:

- **Addresses**: the attacker's addresses are `203.0.113.N`, the responders' are `198.51.100.N` and staff addresses are
  `192.0.2.N` (RFC 5737 documentation ranges).
- **Names**: subscriptions are `00000000-0000-0000-0000-0000000000NN`. Resource groups, vaults, storage accounts and apps
  are `rg-NN`, `kv-NN`, `stNN` and `app-NN`. Secrets are `secret-NN`, and secret versions are keyed hashes. The web
  host is `www.example.com` or `app-01.azurewebsites.net`. Names the attacker made up (probe paths, a missing secret
  name) are kept.
- **Application ids** are keyed hashes in GUID form. The key was random and was thrown away. The same value always maps
  to the same replacement inside the file.
- **Web paths**: path segments common to any Next.js site or API, and segments the attacker made up, are kept. Every
  other segment is `page-NN`, `chunk-NN.js` or `build-01`. Query strings keep only the image optimiser's `url`, `w` and
  `q`. A `url` pointing anywhere other than a metadata, loopback or example address is replaced with
  `cdn.example.net/image-NN.png`, and any other query is `redacted`.
- **Clients**: curl, Python, Go, Azure SDK, browser and ARTEX user agents are kept, and anything else is
  `redacted-client`.
- **Times** are shifted by a whole number of weeks, so the day of the week and the time of day are unchanged.
- The Activity log export kept only the caller's name, so staff events carry `identity.claims.idtyp: user` in its place.

Requests that returned customer data were left out.
