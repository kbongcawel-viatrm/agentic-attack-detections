# CLPZ coverage

What the rules in this folder see, per platform, and the ATT&CK techniques of the campaign they map to. The kit's post-exploitation steps are covered by the [`general/`](../../general) and [`behaviors/`](../../behaviors) rules, not by strings with its name.

## By platform

| Platform | What to look for | Rules |
|---|---|---|
| Web server logs (Apache, IIS, load balancers) | User agents starting `CLPZ-` or `clpz-`, or naming `github.com/clpzbug/clpzcode`; `clpzhost=` query parameter; any `/clpz-` path; clpzcode probe markers (`clpztest1`, `clpzcloak=`, `clpzPP9x`, `clpzPlainChallenge…`, `clpzXX7k`) | [Sigma user agents](sigma/web/web_clpz_user_agents.yml), [Sigma URI markers](sigma/web/web_clpz_uri_markers.yml), [Sigma probe markers](sigma/web/web_clpz_clpzcode_probe_markers.yml), [hunt 01](sentinel/hunting/01-clpz-user-agents.kql), [hunt 02](sentinel/hunting/02-clpz-uri-and-route-markers.kql) |
| Proxy and SIEM (CEF) | The same markers in `RequestClientApplication` and `RequestURL` | [hunt 01](sentinel/hunting/01-clpz-user-agents.kql), [hunt 02](sentinel/hunting/02-clpz-uri-and-route-markers.kql), [analytics rule](sentinel/analytics/clpz-user-agents-or-route-markers.yaml) |
| Gateway config dumps | Routes named `clpz-*` pointing at internal services | Manual review; route names in [source-code-signals.md](source-code-signals.md) |
| Database host | Role `clpz_svc`; `/tmp/clpz_tar`; `clpz_<hex>.out` files; `.clpzbkp` backups; `su` bursts | [general hunt 12](../../general/sentinel/hunting/12-web-and-database-services-starting-shells-and-download-tools.kql) for the execution itself |
| Application server logs | `__clpz_missing_` / `__clpz_negative_` marker names in resource-handler requests; the kit's user agents in error logs | [Sigma user agents](sigma/web/web_clpz_user_agents.yml) |

## ATT&CK techniques of the campaign

| Technique | Where it showed | Covered by |
|---|---|---|
| T1595.002 Active Scanning: Vulnerability Scanning | Reconnaissance of the public service; inclusion-endpoint probing with marker names | The user-agent and URI rules here |
| T1190 Exploit Public-Facing Application | The file-inclusion foothold; the exposed gateway admin API the kit reconfigured | General rules for the inclusion flaw itself; gateway admin logs in host review |
| T1078 Valid Accounts | The kit's fraud automation used the public service as a logged-in user with forged or stolen sessions | URI markers (the automation's `clpzhost=` tag) |
| T1059 Command and Scripting Interpreter | Shell commands run through the database engine's superuser account | [general hunt 12](../../general/sentinel/hunting/12-web-and-database-services-starting-shells-and-download-tools.kql) |
| T1005 Data from Local System / T1041 Exfiltration Over C2 Channel | Collection of files under `/tmp`, exfiltration through a planted gateway route | Stage markers (`/tmp/clpz_tar`, `clpz_<hex>.out`) in host review; no dedicated rule |
| T1552.001 Credentials in Files | Secret files read during collection | [general hunt 19](../../general/sentinel/hunting/19-commands-reading-several-kinds-of-secret-files.kql) |

Techniques with no dedicated rule here are covered by the `general/` and `behaviors/` rules linked above, or are host-review findings; the table says which.
