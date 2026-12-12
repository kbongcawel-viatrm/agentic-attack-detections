Agentic Attack Detections for Splunk, version 2.16.0

https://github.com/ThreatDefence/agentic-attack-detections

409 saved searches, all disabled, and the Agentic Attack Activity dashboard.

Searches per framework:
  ARTEX: 26
  CyberStrikeAI: 7
  PentAGI: 3
  Cairn: 3
  Hermes Agent: 3
  Strix: 3
  HexStrike: 3
  Agent Zero: 1
  RedAmon: 3
  Xalgorix: 3
  Pentest Swarm AI: 3
  Shannon: 3
  PentestGPT: 3
  Cyber-AutoAgent: 8
  CAI: 6
  HackSynth: 4
  VulnBot: 3
  AutoPT: 4
  PentestAgent (paper): 3
  PentestAgent (GH05TCREW): 3
  Dark Moon: 4
  Decepticon: 6
  sapper-v2: 3
  NyxStrike: 4
  NeuroSploit: 9
  H-Pentest: 3
  Hexstrike-redteam: 4
  Vigilo: 4
  CHYing-agent: 3
  Incalmo: 5
  Pentest Copilot: 4
  Virga: 4
  pentest-ai: 5
  cyber-harness: 4
  LazyOwn: 5
  MCP Kali Server: 5
  ARIA-X: 4
  Mitsu: 7
  Custom AI Agent (burp-ai-agent): 5
  RAPTOR: 4
  Blitz Strike: 5
  Nebula: 5
  Clearwing: 5
  BreachWeave: 5
  numasec: 5
  Pentest Harness: 4
  Agentic Bug Hunter: 6
  0security: 7
  Sage (Mythic): 7
  PentestCode: 6
  hackingBuddyGPT: 5
  AutoPentester: 2
  PentesterFlow: 4
  Pentest Agent Suite: 5
  Cain: 4
  KaliGPT: 7
  Pensar Apex: 5
  Guardian: 6
  Cybermes: 5
  ARTEMIS: 6
  CTF Agent: 6
  OpenHack: 8
  RedAI: 2
  Cochise: 3
  Deadend CLI: 5
  Ares: 9
  CLPZ: 3
  AutoRedTeam: 3
  Echidna: 1
  Mergen: 2
  Offensive prompt packs: 4
  AI agent behaviors: 10
  General intrusion: 58
  Indicator searches: 4 (addresses, domains, file hashes, user agents)

Lookups: aad_indicators.csv has all 1986 rows of iocs/indicators.csv. aad_ioc_ip, aad_ioc_domain,
aad_ioc_hash and aad_ioc_user_agent hold the rows the indicator searches match on. aad_search_tactics.csv
has the ATT&CK tactics of each search, for the search that counts tactics per entity.

Set up:
  1. Install the app (Apps > Manage Apps > Install app from file).
  2. Settings > Advanced search > Search macros: point aad_indexes at your indexes. The data source macros
     (aad_process, aad_file, aad_registry, aad_dns, aad_proxy, aad_web, aad_aws_cloudtrail, aad_azure_*,
     aad_okta) use CIM tags and sourcetypes; change one if your data is tagged differently.
  3. Run a search over 30 days to baseline it, then enable it.
  4. Enabled searches write their results to the summary index; the dashboard reads them from there.

Tuning:
  Every search has its own filter macro, aad_filter_<search name>, right after its base search. It ships as
  search *. To exclude your own roles or add a pre-filter, override only that macro in local/macros.conf,
  for example definition = search NOT user IN ("svc-deploy"). Do not copy the search text into local/: the copy
  hides every later change to the search. The indicator searches skip low-confidence rows (mostly mainstream
  model APIs) through aad_indicator_confidence; set it to search * to include them.

Updating:
  Install the new package over the old one; settings in local/ are kept. Search names do not change between
  releases unless they are listed below, so searches enabled by name in local/ stay enabled. For new
  indicators between app updates, copy lookups/aad_indicators.csv and lookups/aad_ioc_*.csv from a newer
  package into the installed app: the searches read them on their next run.
