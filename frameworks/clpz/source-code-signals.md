# What CLPZ leaves behind

The first section is from the public [clpzcode](https://github.com/clpzbug/clpzcode) source at commit [`5721e23`](https://github.com/clpzbug/clpzcode/blob/5721e23570758764f1ccb87dccf91a372bb39408). The rest comes from the telemetry of one intrusion against a Brazilian government agency (October to December 2026): web and proxy access logs, application server logs, the API gateway's admin logs, and artifacts on the database host. The `Seen in` column says which. Signals marked *not in the CSV* are too generic or too weak for a feed and are for hunting and triage only.

## From the clpzcode source

Fixed strings the agent sends on its own, whoever runs it.

| Signal | Meaning | Source |
|---|---|---|
| `Claude-User (claude-code/99.0.0; +https://github.com/clpzbug/clpzcode)` | WebFetch user agent when a non-Anthropic model provider is set. The version is hardcoded to 99.0.0 at build | [`src/utils/http.ts:57-63`](https://github.com/clpzbug/clpzcode/blob/5721e23570758764f1ccb87dccf91a372bb39408/src/utils/http.ts#L57-L63), [`scripts/build.ts:145`](https://github.com/clpzbug/clpzcode/blob/5721e23570758764f1ccb87dccf91a372bb39408/scripts/build.ts#L145) |
| `cachebust=clpztest1`, `clpzcloak=safe&clpzcloak=clpzevil1`, `clpzcloak=1;clpzevil2=1`, body `clpzfatget=clpztest1` | Cache-poisoning probes | [`CachePoisoningTool.ts:298-309`](https://github.com/clpzbug/clpzcode/blob/5721e23570758764f1ccb87dccf91a372bb39408/src/tools/CachePoisoningTool/CachePoisoningTool.ts#L298-L309) |
| `clpzPP9x` | Prototype-pollution marker, in JSON bodies and in `__proto__[clpzPP9x]=polluted` query strings | [`PrototypePollutionTool.ts:52-66`](https://github.com/clpzbug/clpzcode/blob/5721e23570758764f1ccb87dccf91a372bb39408/src/tools/PrototypePollutionTool/PrototypePollutionTool.ts#L52-L66) |
| `code_challenge=clpzPlainChallenge123456789` | OAuth PKCE downgrade test, with `code_challenge_method=plain` | [`OAuthTool.ts:269`](https://github.com/clpzbug/clpzcode/blob/5721e23570758764f1ccb87dccf91a372bb39408/src/tools/OAuthTool/OAuthTool.ts#L269) |
| `clpzXX7k` | Example reflection marker in the agent's prompt; the model often reuses examples | [`cyberRiskInstruction.ts:115`](https://github.com/clpzbug/clpzcode/blob/5721e23570758764f1ccb87dccf91a372bb39408/src/constants/cyberRiskInstruction.ts#L115) |

## User agents

The kit names its own tools in its user agents. Two families were seen: uppercase `CLPZ-<tool>/<version>` and lowercase `clpz-<word>/<version>` with Portuguese words.

| Signal | Meaning | Seen in |
|---|---|---|
| `CLPZ-PROF/1.0` | Profiling stage | Application server error logs, next to the kit's scripted logins |
| `CLPZ-ESC2/1.0` | Escalation stage (second variant) | Application server error logs, next to the kit's scripted logins |
| `CLPZ-IDOR/1.0` | IDOR testing | Application server error logs |
| `CLPZ-<target>-WEB/2.0` | Web-driving agent naming the victim; the exact string is withheld because it carries the victim's system name | Web server and load-balancer logs |
| `clpz-diag/1` | Diagnostics, sent while reconfiguring the gateway | Gateway admin logs |
| `clpz-limpeza/1.0` | Cleanup or reset stage (*limpeza* is Portuguese for cleaning) | Gateway admin logs |
| `clpz-estado/1.0` | State check (*estado* is Portuguese for state) | Gateway admin logs |
| `clpz-<target>/1.0` | Target-named lowercase variant; exact string withheld as above | Gateway admin logs |
| `medicao` | Bare word, Portuguese for measurement; *not in the CSV*, count it only next to other signs | Gateway admin logs |
| `python-requests/2.32.3` | Stock library user agent used by its probes; *not in the CSV* | Web server logs |

## Request markers

| Signal | Meaning | Seen in |
|---|---|---|
| `clpzhost=` query parameter | The kit's automation tags the target it is driving | Web and proxy logs |
| `/clpz-probe`, `/clpz-probe-x` | Probe paths requested when calibrating a planted route | Web and proxy logs |
| `X-CLPZ-R142` header | Canary of the kit's gateway configuration driver; numbered experiment tag | Web and proxy logs |
| `X-CLPZ-EL` header | Carries the kit's Expression-Language injection probes against JSF applications | Web and proxy logs |
| `?h=<ip>&p=<port>&path=` | Query shape of a relay route the kit planted, used as a server-side request probe; *not in the CSV*, the parameter names are generic | Gateway logs |

## Gateway artifacts

The kit persisted by importing a declarative config into the API gateway's exposed admin API: `POST /admin/config` with a multipart body whose boundary starts with `clpzdecla`. The imported config carried almost nothing but new routes.

| Signal | Meaning | Seen in |
|---|---|---|
| `clpzdecla1b2c3d4e5f60718` | Multipart boundary of the config-import POST | Gateway admin logs |
| `clpz-r1046-ws` | Route planted to reach an internal web service; used for exfiltration | Gateway admin logs, web logs |
| `clpz-waf-probe` | Route planted to test what the web application firewall passes | Gateway config |
| `clpz-http`, `clpz-mtls` | Relay routes (plain HTTP, mutual TLS) | Gateway config |
| `clpz-int80`, `clpz-int443` | Relay routes to internal services on ports 80 and 443; *not in the CSV* | Gateway config |
| `clpz-r1046-gw`, `clpz-ws`, `clpz-diag-json`, `clpz-strip` | Further route and path names planted or probed; *not in the CSV* | Gateway config |
| `clpz-lote-*`, `clpz-rt-*` | Numbered route families; *not in the CSV* | Gateway config |
| `GET/POST /admin/services`, `/admin/routes`, `DELETE /admin/routes/<uuid>` | Admin API enumeration and route management by the kit's driver | Gateway admin logs |

## Host artifacts

| Signal | Meaning | Seen in |
|---|---|---|
| `clpz_svc` | Database role the kit created on the database host | Database host |
| `/tmp/clpz_tar` | Directory the kit used to package data before exfiltration | Database host |
| `clpz_<hex>.out` (example: `clpz_83921179f2.out`) | Numbered output files of the kit's commands | Database host |
| `.clpzbkp` suffix (example: `rsyncd.conf.clpzbkp`) | Backup the kit makes of a file before changing it | Database host |
| `PrivEsc@9xKm2!` | Marker password the kit submits in its automated login tests; operator-chosen | Application logs |
| `nameless` | Argument in bursts of `su - postgres` invocations while the kit worked; *not in the CSV*, an English word — use it to link auth-log bursts to the kit, not to alert | Host auth logs |
| `/tmp/h48.txt` and short bare names (`b*.txt`, `rc`, `rs`, `rx`, `wraw`) | Scratch files of the kit's collection stage; *not in the CSV*, too generic alone | Database host |

## Inclusion calibration

Before using the file-inclusion flaw, the kit learned what the not-found answer looked like by asking for names that cannot exist, through the application's resource handler.

| Signal | Meaning | Seen in |
|---|---|---|
| `__clpz_missing_` prefix (example: `../META-INF/__clpz_missing_MANIFEST.MF`) | Marker name requested when the kit wants the not-found baseline | Application logs |
| `__clpz_negative_<timestamp>` | Marker name recording that a target file was absent, one per attempt | Application logs |

## Behaviors worth baselining

These have no single string, and they are what survives a rename:

- Heartbeat automation: the kit's logins arrive on a short, steady interval (about one per two minutes per worker) for hours.
- Address rotation: the same tool markers appear from many addresses across hosting providers in several countries, with Brazilian residential ISPs in the mix.
- Calibration before use: probe names that cannot exist, then the real requests; a 404-matrix sweep before exploitation.
- Config-import persistence: one external address POSTing a declarative config to a gateway admin API, receiving 201, after which new routes exist.
