# Decoys

Bait for Microsoft Entra ID, Microsoft 365, Azure Key Vault, Azure Storage, Azure SQL and AWS, with a Microsoft Sentinel, Splunk, Elastic and OpenSearch (ElastAlert) rule for every bite. An attacking agent that reads a credentials file and tries what is in it tells you it is there.

Nothing here is a fixed decoy. `decoy.py` rolls a set that is unique to you: names, job titles, file names, file contents and document dates come from word pools and a seed, and it can copy the naming pattern of your own users. The rules match a list of the planted decoys that the script fills (a Sentinel watchlist, a Splunk lookup or an Elasticsearch lookup index), so no rule depends on a name. ElastAlert has no lookup, so for OpenSearch the script writes your decoys into the rules themselves.

## What a set holds

| Decoy | What it is | What raises the alert |
|---|---|---|
| Honey user | A disabled Entra account that nothing uses | Any sign-in attempt on it |
| Honey application | An app registration with a real client secret and no permissions | Any sign-in as it, successful or not |
| Honey document | A credentials sheet (xlsx, csv or txt) that holds both, among filler rows | Any open, preview, download, sync, copy, move or rename in SharePoint or OneDrive |
| Honey AWS key (optional) | An IAM user in your own AWS account with an access key and an inline policy that denies everything | Any call with the key, including `sts get-caller-identity`, which key scanners use to test a find |
| Decoy files (optional) | `.env`, AWS `credentials`, `terraform.tfvars` or `appsettings.json` files holding the application secret, the vault address and an AWS key, for you to leave on hosts and in repositories | The use of anything inside them |
| Decoy key vault (optional) | A Key Vault in a resource group of its own, holding made-up connection strings and keys. The honey application can read it, and the document names it | Any request to the vault, from any identity |
| Canary secret (optional) | One bait secret written into each of your own, real key vaults that you name, named in the style of the secrets already there. Its value is the decoy SQL or storage connection string when the set has one | Any read of that secret, by any identity |
| Decoy SQL server (optional) | An Azure SQL server in a resource group of its own, open to any address and audited, whose admin password is thrown away at creation. The vault's SQL secret, the document and the decoy files hold a login and password for it that do not work | Any login attempt on the server, and any try of the bait login on an audited SQL server |
| Decoy storage (optional) | A storage account in a resource group of its own, with terraform state, an export or a `.env` in its containers. Its account key is in the vault's storage secret, the document and the decoy files, and the honey application can read its blobs | Any blob request, with the key or as any identity, and any listing of its keys |

The pieces form a chain. Someone opens the document, then tries the user or the application secret, then follows the application into the vault: that is up to four alerts in four log sources, joined by the same `ChainId`. A storage secret in the vault holds the decoy storage account's real key, so the chain goes on one more step. A SQL secret in the vault points at the decoy SQL server the same way.

A fourth rule fires when a honey user or application is changed: enabled, given a new password or secret, given a role, or deleted.

## Run it

Open [Azure Cloud Shell](https://shell.azure.com) (Bash). Nothing needs installing: the script uses the Python standard library and the `az` command, acts under your own sign-in and sends nothing anywhere else.

```bash
curl -sLO https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/decoys/decoy.py
```

```bash
python3 decoy.py roll --learn
```

`roll` changes nothing. With `--learn` it reads up to 300 user names to find your domain, how you write person names and whether service accounts carry a prefix. It prints the set and saves it to `decoy-plan.json`. Run it again for another set, or edit the file.

Add `--aws-keys 1` for a honey AWS key and `--files 2` for decoy files. Files take the AWS keys in turn, so with as many keys as files each file has its own key, and the alert names the file that leaked. Use your own AWS account, not a canary service: key scanners can read the account number out of a key offline and skip known canary accounts.

Add `--vaults 1` for a decoy key vault. With `--learn` the script also reads the resource group and vault names in the subscription, copies whether you write `rg-name` or `name-rg` and `kv-` or `-kv`, uses your most common region, and avoids every existing name. Each roll picks a workload word, the environment word you use, and three to six secrets of familiar shapes. Secret values are new on every roll, like passwords.

Add `--canary-vaults kv-prod-app,kv-shared` to put one canary secret in each of those real vaults. With `--learn` the script reads the names (never the values) of the secrets already there, copies dashes or underscores and avoids every existing name. Pair it with `--sql 1` or `--storage 1` and the canary's value leads to that decoy.

Add `--storage 1` for a decoy storage account. `--learn` reads the storage account names too and copies whether yours start with `st`. Each roll picks one or two containers (such as `tfstate`, `backups` or `config`) and one or two blobs in each: terraform state that holds the application secret and the AWS key, a user export that lists the honey user, or a `.env`.

```bash
python3 decoy.py plant --workspace <workspace> --resource-group <resource group>
```

For Splunk, Elastic or OpenSearch, send the decoys' logs to the event hub your add-on, integration or pipeline reads instead of, or as well as, a workspace (see [Splunk and Elastic](#splunk-and-elastic)):

```bash
python3 decoy.py plant --event-hub <namespace>/<event hub>
```

`plant` shows the set, asks for a yes, then:

1. Creates the honey user (disabled) and the honey application with its secret.
2. With `--aws-keys`: creates each IAM user with a deny-all inline policy and an access key, using the `aws` command (in Azure Cloud Shell: `pip install --user awscli`, then `aws configure`).
3. With `--storage`: creates the resource group and the account (shared-key access on, public blob access off), sends its blob logs to the workspace or event hub, creates the containers through the resource manager, uploads the blobs under a short-lived Storage Blob Data Contributor role of your own, then removes that role and gives the honey application Reader on the resource group and Storage Blob Data Reader on the account. Storage and SQL are planted before the vault, so the vault's storage and SQL secrets lead to them.
4. With `--sql`: creates the resource group and the server with an admin password that is made and thrown away in the same step, opens its firewall to any address (a login attempt has to reach the server to be audited), turns on server auditing to the workspace or event hub, and gives the honey application Reader on the resource group. It creates the database named in the bait connection string on Azure's free offer (serverless, paused when the monthly free limit is used), because a failed login to a missing database is not audited. With no free offer left in the subscription, the connection string names no database and logins go to `master`, which is audited. Since no login works, nobody can create more databases.
5. With `--canary-vaults`: checks that each vault's audit log reaches the workspace and the event hub and adds a diagnostic setting called `decoy-audit` only for a destination it does not reach, then writes the canary secret with your own access. It grants itself nothing in your vaults: if you cannot write secrets there, it stops and says so.
6. With `--vaults`: creates the resource group and the vault, sends its audit logs to the workspace or event hub, writes the secrets under a short-lived role of your own, then removes that role and gives the honey application Reader on the resource group and Key Vault Secrets User on the vault. It leaves no deployment record and no tags.
7. Writes the honey documents to the `bait` folder and the decoy files to `bait/files`.
8. Fills the `DECOY_ASSETS` watchlist (with a workspace), and writes `decoy_assets.csv` and `decoy-assets.ndjson` for Splunk and Elastic (with an event hub).
9. Deploys the rules in [`deploy/sentinel.json`](deploy/sentinel.json), enabled (with a workspace).

Add `--dry-run` to see every command without running any.

Then upload the files in `bait` to the SharePoint library or OneDrive folder where an intruder would look. Keep the file names, because the document rule matches them. Download the files from Cloud Shell with the upload and download button in its toolbar.

## Test it

- Open an uploaded document once. The upload is ignored; the open raises "Honey document opened, downloaded or copied".
- Open it in the browser (Excel or Word for the web). An open in the desktop app of a synced copy is not logged.
- In a private browser window, try to sign in as the honey user. That raises "Sign-in attempt on a honey user". A disabled account with the right password returns error 50057.
- Sign in as the honey application with the secret from `decoy-state.json` and list the vault's secrets. That raises "Sign-in as a honey application" and "Request to a decoy Key Vault".
- An hour after planting (the rule ignores the planter for the first hour), read a canary secret: `az keyvault secret show --vault-name <vault> -n <canary>`. That raises "Canary secret read in a key vault".
- Connect to the decoy SQL server with the connection string from the vault's SQL secret or a decoy file (`sqlcmd -S <server>.database.windows.net -U <login> -P <password>`). The login fails, and that raises "Login attempt on a decoy SQL server".
- List the decoy storage account's blobs, either as the honey application or with the account key from the vault's storage secret (`az storage blob list --account-name <account> -c <container> --account-key <key>`). That raises "Request to a decoy storage account".

Give the watchlist about 15 minutes after planting. The rules run every 15 minutes, look back an hour (six for Microsoft 365, whose logs arrive late) and keep only rows that arrived since the last run, so one touch raises one incident. The vault and storage rules ignore the account that planted them for the first hour, which covers the script's own writes.

## Splunk and Elastic

The same ten rules come as a Splunk app and as Kibana Security rules. They match the same list of decoys, which `export` writes from `decoy-state.json` after `plant`:

```bash
python3 decoy.py export --splunk decoy_assets.csv --elastic decoy-assets.ndjson
```

Run `export` again after every `plant` or `remove`.

**Splunk.** Install [`splunk/TA-decoys`](splunk/TA-decoys) (`python3 decoys/build.py --package .` writes `TA-decoys.tgz`). Put `decoy_assets.csv` in the app's `lookups` folder over the empty one (on Splunk Cloud, upload it in Settings > Lookups > Lookup table files with the destination app TA-decoys and share it with all apps). Point the `decoys_indexes` macro at the indexes that hold your Entra ID, Azure, Microsoft 365 and CloudTrail data. The searches read:

| Data | Sourcetype |
|---|---|
| Entra ID sign-ins and audit log | `azure:aad:signin` and `azure:aad:audit` (Splunk Add-on for Microsoft Azure), or `mscs:azure:eventhub` (diagnostic settings to an event hub, Splunk Add-on for Microsoft Cloud Services) |
| Key Vault, storage and SQL audit logs, Azure activity log | `mscs:azure:eventhub` with categories `AuditEvent`, `StorageRead`/`StorageWrite`/`StorageDelete`, `SQLSecurityAuditEvents` and `Administrative` |
| Microsoft 365 | `o365:management:activity` (Splunk Add-on for Microsoft Office 365) |
| CloudTrail | `aws:cloudtrail` (Splunk Add-on for AWS) |

If yours differ, change the data source macros in `macros.conf`. Each search runs every 15 minutes over the events indexed in the 15 minutes before, whenever they happened, so a late event is read once. They ship enabled; an empty lookup keeps them silent. Results go to Triggered Alerts and the summary index, and in Enterprise Security each is a correlation search.

**Elastic.** The rules read the data streams of the Azure Logs, AWS and Microsoft 365 integrations (`logs-azure.signinlogs-*`, `logs-azure.auditlogs-*`, `logs-azure.activitylogs-*`, `logs-azure.platformlogs-*`, `logs-aws.cloudtrail-*`, `logs-o365.audit-*`) and are tested on Elastic 9.5 (they use ES|QL `LOOKUP JOIN` and `SET unmapped_fields`, so older versions refuse them). Create the lookup index, load the decoys, then import the rules:

```bash
curl -u elastic -H 'Content-Type: application/json' -X PUT "$ES/decoy-assets" --data-binary @elastic/decoy-assets-index.json
curl -u elastic -H 'Content-Type: application/x-ndjson' -X POST "$ES/_bulk?refresh=true" --data-binary @decoy-assets.ndjson
```

Then import [`deploy/elastic-rules.ndjson`](deploy/elastic-rules.ndjson) in Security > Rules > Import rules. Each document's id is its kind and key, so loading a new export updates rows in place; delete the index's documents before loading if you removed decoys. The rules run every 15 minutes over events ingested in the last 15 minutes (`event.ingested`).

**Where the logs go.** Splunk and Elastic read Azure logs from an event hub: the Splunk Add-on for Microsoft Cloud Services and the Elastic Azure Logs integration both consume one. Give `plant` that hub with `--event-hub <namespace>/<event hub>` (or the hub's resource id) and it needs no Sentinel workspace: the decoy vault's audit log, the decoy storage account's blob logs and the canary vaults' audit logs go to the hub through diagnostic settings, and the decoy SQL server is audited to it. No watchlist is filled and no Sentinel rule deployed; instead `plant` writes `decoy_assets.csv` and `decoy-assets.ndjson` next to `decoy-state.json`. Give `-w` and `-g` as well and every log goes to both.

- Azure sends a resource's logs only to an event hub namespace in the same region, so the decoys are made in the hub's region. A canary vault in another region whose audit log does not already reach the hub stops the run with a message.
- The diagnostic settings use the namespace's `RootManageSharedAccessKey` rule unless you give `--event-hub-rule`. You need the right to list that rule's keys (Owner or Contributor on the namespace does it).
- If you run `plant` with neither, it stops and names the hubs your Entra ID diagnostic settings already stream to, which is usually the one to use.
- Honey users, applications, documents and AWS keys need nothing extra: their events come through the tenant-wide Entra ID, Microsoft 365 and CloudTrail feeds you already collect.

## OpenSearch with ElastAlert

The same ten rules come as [ElastAlert 2](https://github.com/jertel/elastalert2) rules for OpenSearch. ElastAlert cannot join a lookup, so `export` writes the decoys into the rules: one rule file for each decoy and rule, named `decoys-<rule>-<decoy id>.yaml`, whose query names that decoy and whose alerts carry its id and chain (as `rule_param_decoy_id` and `rule_param_chain_id`, through `include_rule_params_in_matches`).

```bash
python3 decoy.py export --elastalert rules/
python3 decoy.py export --elastalert rules/ --elastalert-settings my-opensearch.json
```

Copy the files into ElastAlert's `rules_folder`; ElastAlert loads new and changed rule files without a restart. Run `export` again after every `plant` or `remove`: it rewrites the folder's `decoys-*.yaml` files and deletes those of removed decoys, and leaves every other file alone.

**Settings.** The rules name what they read in words of their own (`category`, `signin_upn`, `caller` and so on). [`elastalert/settings.json`](elastalert/settings.json) turns those words into index patterns and field names, and gives the options every rule gets, such as `alert` and `realert`. Its defaults read the records as the sources write them, with dynamic mapping: Entra ID, Azure resource and activity logs as diagnostic settings write them to an event hub, one record per document, CloudTrail as in its S3 files and Microsoft 365 audit records as the Management Activity API returns them, in `azure-*`, `cloudtrail-*` and `o365-*`, with the time of the record in `@timestamp`. If your pipeline renames fields, uses other indexes or sends alerts somewhere other than ElastAlert's log, write a file with only the keys that differ and pass it with `--elastalert-settings`. A field may be one name or a list of names, any of which can match. That file changes when you add or move a log source, never when a decoy is added.

- Every match ignores case, as in the other rule sets, so it needs keyword fields: `keyword_suffix` (default `.keyword`, the sub-field dynamic mapping makes) is added to every field name. Set it to `""` if your mapping makes the fields keywords themselves.
- The rules need OpenSearch 2 or later (for `case_insensitive` on term, prefix and wildcard queries).
- `timestamp_field` is the field ElastAlert reads time from. If your pipeline records when it ingested each record, use that: Microsoft 365 records can arrive hours late, behind ElastAlert's window.
- `realert` (default 15 minutes) is per rule and source address, so one intruder touching one decoy raises one alert per quarter hour.

**Where the logs go.** As for Splunk and Elastic: give `plant` the event hub your pipeline reads with `--event-hub`.

## What you need

- In Entra ID: the right to create users and app registrations (User Administrator and Application Administrator are enough).
- In Azure: Microsoft Sentinel Contributor on the workspace's resource group. For a decoy vault, storage account or SQL server also Owner (or Contributor and User Access Administrator) on the subscription, to create the resource group and the role assignments.
- In AWS, for honey keys: the right to create IAM users, policies and access keys, and CloudTrail management events sent to Microsoft Sentinel with the Amazon Web Services S3 connector (`AWSCloudTrail`).
- In Microsoft Sentinel: the Microsoft Entra ID connector with sign-in, service principal sign-in and audit logs, and the Microsoft 365 connector with SharePoint.

## Change the content

```bash
python3 decoy.py pools > pools.json
```

Edit the lists (service account roles, application names, document names, filler systems, notes) and pass the file back with `roll --pools pools.json`. Words from your own environment make better bait than the built-in ones.

Other options: `--users`, `--apps` and `--documents` set how many of each; `--seed` repeats an earlier roll (passwords are always new); `--domain` sets the domain without `--learn`.

## Remove it

```bash
python3 decoy.py remove --workspace <workspace> --resource-group <resource group>
python3 decoy.py remove                                  # a set planted with only --event-hub
```

This deletes the honey users and applications, the honey AWS users and keys, the canary secrets (purged where the vault allows it, and the `decoy-audit` setting if the script added it), the decoy vaults, storage accounts and SQL servers with their resource groups (the vault is purged so its name is free again), and their watchlist rows, using `decoy-state.json`. Delete the uploaded documents yourself. The rules stay and are silent with an empty watchlist.

## Good to know

- **`decoy-state.json` holds the bait credentials.** They open nothing, but anyone who has the file knows which accounts are decoys. Keep it with your other detection content, not on a shared drive.
- **The honey user is disabled**, which is the safe choice: it cannot be used even if everything else fails. A careful intruder who looks the account up can see that it is disabled. If you want it to look live, enable it and block it with a Conditional Access policy of your own.
- **Password sprays find honey users too.** A spray built from a directory listing will try the honey user and raise the alert. That is a real finding; the source address is the place to start.
- **Your own tools can take the bait.** Data loss prevention scanners, backup products and your own AI assistants may open the document. Exclude their accounts in the document rule once you know them.
- **The hunt needs Microsoft Graph activity logs**, which many tenants do not collect.
- **A federated domain cannot hold a honey user.** `--learn` skips federated domains; if all yours are federated it falls back to `onmicrosoft.com`, or give `--domain`.
- **Storage needs shared-key access.** The decoy account key only works if no Azure Policy denies shared-key access in that subscription. If one does, the honey application's blob reads still raise the alert.
- **Configuration loaders read every secret.** An application that loads a whole vault at start (such as `AddAzureKeyVault` in .NET or Spring Cloud Azure's Key Vault property source) reads the canary too. Put canaries in vaults whose readers ask for secrets by name, or exclude the loader's identity in the canary rule once you see it.
- **The decoy SQL server is open to the internet**, as a honeypot has to be. No login works on it, its one database is empty, and the admin password exists nowhere. Internet scanners that try `sa` or `admin` do not raise the alert unless they hit the server's address; the bait login is what proves a stolen secret.
- **A decoy vault, storage account or SQL server looks new.** Azure creation times cannot be backdated, and a resource with no history is a tell to a careful intruder. The secrets inside are what an agent wants, and most do not check.

## Files

| Path | Contents |
|---|---|
| [`decoy.py`](decoy.py) | Roll, plant and remove |
| [`sentinel/analytics/`](sentinel/analytics) | The analytics rules: honey user, honey application, honey object changed, honey document, decoy key vault, decoy storage, decoy SQL server, canary secret read, honey AWS key used, honey AWS user changed |
| [`sentinel/hunting/`](sentinel/hunting) | Microsoft Graph reads of the honey objects |
| [`splunk/searches/`](splunk/searches), [`splunk/TA-decoys/`](splunk/TA-decoys) | The Splunk searches, one per Sentinel rule, and the app built from them (macros, lookup definition, saved searches) |
| [`elastic/esql/`](elastic/esql), [`elastic/decoy-assets-index.json`](elastic/decoy-assets-index.json) | The ES\|QL queries, one per Sentinel rule, and the mapping of the lookup index |
| [`build.py`](build.py) | Builds `deploy/`, the Splunk app's saved searches and `TA-decoys.tgz` from the rule sources; `--check` fails if any built file is stale |
| [`tests/`](tests) | Offline tests of `decoy.py` and the rules, and the Splunk and Elastic runs over raw records |
| [`deploy/elastic-rules.ndjson`](deploy/elastic-rules.ndjson) | The Kibana Security rules, built by `decoys/build.py`, for one import |
| [`deploy/sentinel.json`](deploy/sentinel.json) | The rules as one template, built by `decoys/build.py`. To deploy the rules alone (`plant` does it for you): [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FThreatDefence%2Fagentic-attack-detections%2Fmain%2Fdecoys%2Fdeploy%2Fsentinel.json) |

Tests: `python3 decoys/tests/run_tests.py` (no sign-in and no network). `decoys/tests/run_splunk.py` and `decoys/tests/run_elastic.py` send raw Entra ID, Azure, Microsoft 365 and CloudTrail records to a Splunk or Elastic (start one with `lab/lab.sh up`) and check every rule finds its hits and none of the near misses. In Elastic the records go through the integrations' own ingest pipelines.
