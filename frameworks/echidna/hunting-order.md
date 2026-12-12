# Where to start

1. **Look for an exposed API** with hunt 02: inbound connections to 8888 or 8889 from public addresses on a host that runs `node ./bin/www`, and `/terminals/<n>/shell` in proxy logs. An exposed Echidna API gives anyone a shell on that host.
2. **Find hosts that run it** with hunt 01 and the analytics rule: the `pstree`/`lsof` session check after every command and the agent scripts. Scan home folders with the YARA rule `Echidna_Shell_History` for `PS1=<user>@ECHIDNA$`.
3. **On the network**, Suricata 3817342 to 3817344 show an Echidna server answering; 3817341 shows who sends it commands.
