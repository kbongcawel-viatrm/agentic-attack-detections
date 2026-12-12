# The behavior checks only, without the framework scripts. Load agentic-attack-detections/behaviors instead of the
# whole package to leave the framework scripts out.
@load ./main
@load ./model-api-from-servers
@load ./page-reader-with-attack-traffic
@load ./rotating-proxy-probing
@load ./config-backup-and-wsus
@load ./kerberos-enum-and-fan-out
@load ./callback-to-prober
@load ./out-of-band-lookups
@load ./console-auth-realm
@load ./ai-stack-probes
