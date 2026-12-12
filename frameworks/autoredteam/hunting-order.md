# Where to start

1. **Check your Linux servers** with hunt 01 for a shell that writes to `/tmp/art_out` or `/tmp/art_read`. That is AutoRedTeam's Samba usermap exploit landing; treat it as a compromise. Suricata 3817324 sees the same payload on 445.
2. **Check your web and proxy logs** with hunt 02 for `ART_MARKER_12345` in a query and for `art_test.txt` uploaded by PUT. If the upload worked, the file is still on the server.
3. **Check the hosts that may run it** with hunt 01 for `docker exec autoredteam-assessment-tools` and `/opt/art/exploits/`. Its consoles listen on 127.0.0.1:7860 and 7870 only.
4. **Check for model traffic from servers** (behaviors hunt 02), which catches AutoRedTeam whatever model it uses.
