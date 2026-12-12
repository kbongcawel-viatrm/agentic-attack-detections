#!/usr/bin/env python3
"""Check the fingerprints in captures.jsonl against two other implementations.

    python3 lab/tls-fingerprints/verify.py

Every recorded ClientHello is replayed into a pcap, one TCP flow each. Wireshark (tshark) computes JA3 and JA4 from
it and Suricata computes JA3, and both are compared with the values ja.py produced. When the Suricata on the PATH is
version 8 or later, its JA4 is compared as well. Needs scapy, tshark and suricata.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ja  # noqa: E402


def flow(n, payload, mss=1400):
    src, dst, sport = f"10.9.{n // 250}.{n % 250 + 1}", "198.18.0.1", 20000 + n
    out, back = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02"), Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
    pkts = [out / IP(src=src, dst=dst) / TCP(sport=sport, dport=443, flags="S", seq=1000),
            back / IP(src=dst, dst=src) / TCP(sport=443, dport=sport, flags="SA", seq=5000, ack=1001),
            out / IP(src=src, dst=dst) / TCP(sport=sport, dport=443, flags="A", seq=1001, ack=5001)]
    seq = 1001
    for i in range(0, len(payload), mss):
        part = payload[i:i + mss]
        pkts.append(out / IP(src=src, dst=dst) / TCP(sport=sport, dport=443, flags="PA", seq=seq, ack=5001) / part)
        seq += len(part)
        pkts.append(back / IP(src=dst, dst=src) / TCP(sport=443, dport=sport, flags="A", seq=5001, ack=seq))
    return src, pkts


def main():
    for tool in ("tshark", "suricata"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is not on the PATH")
    rows = [json.loads(line) for line in (HERE / "captures.jsonl").read_text().splitlines()]
    work = Path(tempfile.mkdtemp(prefix="td-tls-verify-"))
    pkts, by_ip = [], {}
    for n, r in enumerate(rows):
        ip, p = flow(n, bytes.fromhex(r["hello"]))
        by_ip[ip] = r
        pkts += p
    for i, p in enumerate(pkts):
        p.time = 1795000000 + i * 0.001
    wrpcap(str(work / "hellos.pcap"), pkts)

    r = subprocess.run(["tshark", "-r", str(work / "hellos.pcap"), "-Y", "tls.handshake.type == 1", "-T", "fields",
                        "-e", "ip.src", "-e", "tls.handshake.ja3", "-e", "tls.handshake.ja4"], capture_output=True, text=True, check=True)
    wireshark = {a: (b, c) for a, b, c in (line.split("\t") for line in r.stdout.splitlines())}
    # Suricata: one rule per distinct JA3, so the check is the same match a shipped rule would make. The same for JA4 on
    # Suricata 8 and later, where the ja4.hash keyword exists.
    version = subprocess.run(["suricata", "-V"], capture_output=True, text=True).stdout.strip()
    ja4_too = int(re.search(r"version (\d+)\.", version).group(1)) >= 8
    sids = {h: 1000001 + i for i, h in enumerate(sorted({r["ja3"] for r in rows}))}
    rules = [f'alert tls any any -> any any (msg:"lab ja3 {h}"; flow:established,to_server; ja3.hash; content:"{h}"; sid:{sid}; rev:1;)' for h, sid in sids.items()]
    if ja4_too:
        sids.update({h: 2000001 + i for i, h in enumerate(sorted({r["ja4"] for r in rows}))})
        rules += [f'alert tls any any -> any any (msg:"lab ja4 {h}"; flow:established,to_server; ja4.hash; content:"{h}"; startswith; endswith; sid:{sid}; rev:1;)'
                  for h, sid in sids.items() if sid > 2000000]
    (work / "lab.rules").write_text("\n".join(rules) + "\n")
    r = subprocess.run(["suricata", "-r", str(work / "hellos.pcap"), "-S", str(work / "lab.rules"), "-l", str(work), "-k", "none", "--init-errors-fatal",
                        "--set", "unix-command.enabled=no"], capture_output=True, text=True)
    if r.returncode:
        sys.exit("suricata failed:\n" + r.stdout[-2000:] + r.stderr[-2000:])
    suricata = {}
    for line in (work / "fast.log").read_text().splitlines():
        m = re.search(r"\[1:(\d+):\d+\].*\} ([\d.]+):\d+ -> ", line)
        suricata.setdefault(m.group(2), set()).add(int(m.group(1)))

    bad = known = 0
    for ip, row in by_ip.items():
        hello = bytes.fromhex(row["hello"])
        ws_ja3, ws_ja4 = wireshark.get(ip, ("", ""))
        checks = [("wireshark ja3", row["ja3"], ws_ja3),
                  ("suricata ja3" + (" and ja4" if ja4_too else ""), {sids[row["ja3"]]} | ({sids[row["ja4"]]} if ja4_too else set()), suricata.get(ip, set()))]
        if any(ja.is_grease(x) for x in ja.parse(hello)["sigalgs"]) and ws_ja4 != row["ja4"]:
            # The JA4 specification says to ignore GREASE values wherever they appear. Wireshark 4.2.2 keeps one that sits
            # in the signature algorithm list (current Chromium sends one), so its last section differs there.
            known += 1
            checks.append(("wireshark ja4, first two sections", row["ja4"].rsplit("_", 1)[0], ws_ja4.rsplit("_", 1)[0]))
        else:
            checks.append(("wireshark ja4", row["ja4"], ws_ja4))
        for what, ours, theirs in checks:
            if ours != theirs:
                bad += 1
                print(f"MISMATCH {what}: {row['label']}: ja.py {ours}, other {theirs}")
    print(f"{len(rows)} recorded handshakes, {len({r['ja3'] for r in rows})} distinct JA3 and {len({r['ja4'] for r in rows})} distinct JA4: "
          f"JA3 checked against Wireshark and against a Suricata ja3.hash rule, JA4 against Wireshark"
          f"{' and against a Suricata ja4.hash rule' if ja4_too else ''}; {bad} mismatches")
    if known:
        print(f"{known} handshakes carry a GREASE value in the signature algorithm list; this Wireshark keeps it, so only the first two JA4 sections were compared for those")
    print(subprocess.run(["tshark", "--version"], capture_output=True, text=True).stdout.splitlines()[0])
    print(version)
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
