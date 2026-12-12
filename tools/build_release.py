#!/usr/bin/env python3
"""Build the files attached to each GitHub release, so the rules and indicators can be downloaded without cloning.

    python3 tools/build_release.py                    # version from the top entry in CHANGELOG.md, output in dist/
    python3 tools/build_release.py --version 2.8.0 --out dist

Writes:
    agentic-attack-detections.rules              the hand-written Suricata rules at high and medium confidence
    agentic-attack-detections-hunting.rules      the hand-written Suricata rules at low confidence: alert only
    agentic-attack-detections-addresses.rules    the Suricata address rules built from the indicators: alert only
    agentic-attack-detections-all.rules          every Suricata rule in one file (behaviors, then each framework)
    agentic-attack-detections-datasets.tar.gz    the reported addresses and domains as Suricata datasets, with their rules
    agentic-attack-detections-yara.zip           the YARA rules, one file per framework
    agentic-attack-detections-stix2.1.json       the STIX 2.1 bundle
    agentic-attack-detections.ndjson             every rule as one Kibana Security import (generated/elastic_ndjson/)
    agentic-attack-indicators.ndjson             the indicators for its indicator match rule, in _bulk format
    agentic-attack-detections-attack.zip         the ATT&CK Navigator layers, one per framework and one for everything
    agentic-attack-detections-indicators.zip     iocs/indicators.csv and everything under feeds/
    agentic-attack-detections-waf.zip            everything under waf/
    agentic-attack-detections-sentinel.json      the Microsoft Sentinel ARM template with everything (deploy/sentinel/)
    agentic-attack-detections-sentinel.zip       every Microsoft Sentinel template: everything, and one per framework
    agentic-attack-detections-splunk.tgz         the Splunk app (deploy/splunk/TA-agentic-attack-detections), installable as is
    <file>.md5                                   for each Suricata download above: its MD5, and nothing else, for pfSense
    SHA256SUMS.txt                               SHA-256 of each file above

The names carry no version, so https://github.com/<owner>/<repo>/releases/latest/download/<name> always points at
the newest release. The version is written inside each file instead. The output is reproducible: the same commit
and version give the same bytes. Standard library only.
"""
import argparse
import gzip
import hashlib
import io
import re
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/ThreatDefence/agentic-attack-detections"
NAME = "agentic-attack-detections"
FILES = "agentic-attack-*"  # every file above: NAME*, and agentic-attack-indicators.ndjson


def changelog_version():
    m = re.search(r"^## (\d+\.\d+\.\d+)", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
    if not m:
        raise SystemExit("no version heading in CHANGELOG.md")
    return m.group(1)


SURICATA_FILES = {
    # file name suffix: (what it holds, how to run it)
    "": ("hand-written rules at high and medium confidence",
         "Alert on these. Inline (IPS): drop only from this file, and start with the rules marked confidence High."),
    "-hunting": ("hand-written rules at low confidence",
                 "Alert only, never drop: these match things normal software also does. Use a hit as context for another finding."),
    "-addresses": ("address rules built from iocs/indicators.csv",
                   "Alert only, never drop: these are hosting addresses, which get reassigned. Check the report before you act."),
    "-all": ("every Suricata rule in one file",
             "The three files above in one, as releases up to 2.11.1 shipped it. Alert only: it holds the low-confidence and address rules."),
}


def suricata_rules(version):
    """{file name suffix: (text, number of rules)}, and the number of source files.

    Every rule goes to exactly one of the first three files, by where it comes from and the confidence in its
    metadata, and all of them go to -all. A rule that reads a flowbit must be in the same file as the rule that sets it.
    """
    files = sorted((ROOT / "behaviors" / "suricata").glob("*.rules")) + sorted((ROOT / "frameworks").glob("*/suricata/*.rules"))
    sids, parts = {}, {k: [] for k in SURICATA_FILES}
    for f in files:
        rel = f.relative_to(ROOT).as_posix()
        text = f.read_text(encoding="utf-8").rstrip("\n")
        parts["-all"].append((rel, text.splitlines()))
        split = {k: [] for k in ("", "-hunting", "-addresses")}
        for line in text.splitlines():
            m = re.search(r"\bsid:(\d+);", line)
            if not m or line.lstrip().startswith("#"):
                continue
            if m.group(1) in sids:
                raise SystemExit(f"duplicate sid {m.group(1)} in {rel} and {sids[m.group(1)]}")
            sids[m.group(1)] = rel
            level = re.search(r"\bconfidence (High|Medium|Low)\b", line)
            if not level:
                raise SystemExit(f"{rel}: sid {m.group(1)} has no confidence in its metadata, so it cannot be placed in a release file")
            where = "-addresses" if f.name.endswith("-ip.rules") else "-hunting" if level.group(1) == "Low" else ""
            split[where].append(line)
        for k, lines in split.items():
            if lines:
                parts[k].append((rel, lines))
    out = {}
    for k, (holds, how) in SURICATA_FILES.items():
        rules = [l for _, lines in parts[k] for l in lines if re.search(r"\bsid:\d+;", l) and not l.lstrip().startswith("#")]
        text = "\n".join(rules)
        missing = sorted(set(re.findall(r"(?:flow|x)bits:\s*isset,\s*([^;,\s]+)", text)) - set(re.findall(r"(?:flow|x)bits:\s*set,\s*([^;,\s]+)", text)))
        if missing:
            raise SystemExit(f"{NAME}{k}.rules reads flowbits no rule in it sets: {', '.join(missing)}")
        head = [f"# Agentic attack detections {version}: {holds}.",
                f"# {how}",
                f"# {REPO}#running-inline-ips",
                "# Built by tools/build_release.py from the files named below. Suricata 7 and 8."]
        if k != "-all":
            head.append("# Rules only: the comments that explain each rule are in the source files and in "
                        f"{NAME}-all.rules.")
        body = []
        for rel, lines in parts[k]:
            body += [f"# ---- {rel}", "", "\n".join(lines), ""]
        out[k] = ("\n".join(head + [""] + body), len(rules))
    if sum(out[k][1] for k in ("", "-hunting", "-addresses")) != out["-all"][1] or out["-all"][1] != len(sids):
        raise SystemExit("the three Suricata files do not add up to the file with everything")
    return out, len(files)


def write_zip(path, members, version):
    """members: (name in the archive, bytes). Fixed timestamps and order, so the archive is reproducible."""
    note = f"Agentic attack detections {version}\n{REPO}\n".encode()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in [("VERSION.txt", note)] + sorted(members):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return len(members)


SPLUNK_APP = "TA-agentic-attack-detections"


def splunk_app_files(version):
    """The committed Splunk app, with the release version written into app.conf and README.txt."""
    app = ROOT / "deploy" / "splunk" / SPLUNK_APP
    files = {p.relative_to(app).as_posix(): p.read_text(encoding="utf-8") for p in sorted(app.rglob("*")) if p.is_file() and p.name != ".DS_Store"}
    files["default/app.conf"] = re.sub(r"^(version = ).*$", rf"\g<1>{version}", files["default/app.conf"], flags=re.M)
    files["default/app.conf"] = re.sub(r"^(build = ).*$", rf"\g<1>{version.replace('.', '')}", files["default/app.conf"], flags=re.M)
    files["README.txt"] = re.sub(r"version \S+$", f"version {version}", files["README.txt"], count=1, flags=re.M)
    return files


def write_splunk_tgz(path, files, app=SPLUNK_APP):
    """files: {path inside the app: text}. Fixed times, owners and order, so the package is reproducible."""
    dirs = set()
    for n in files:
        parent = Path(app, n).parent
        while parent.as_posix() not in (".", ""):
            dirs.add(parent.as_posix())
            parent = parent.parent
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for d in sorted(dirs):
            info = tarfile.TarInfo(d)
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
            tar.addfile(info)
        for n in sorted(files):
            data = files[n].encode("utf-8")
            info = tarfile.TarInfo(f"{app}/{n}")
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    with open(path, "wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz:
        gz.write(buf.getvalue())
    return len(files)


def tree(folder):
    return [(p.relative_to(ROOT).as_posix(), p.read_bytes()) for p in sorted(folder.rglob("*")) if p.is_file() and p.name != ".DS_Store"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", default=None, help="release version, default: the top entry in CHANGELOG.md")
    ap.add_argument("--out", default="dist", help="output folder, default: dist")
    args = ap.parse_args()
    version = (args.version or changelog_version()).lstrip("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise SystemExit(f"version must look like 2.8.0, got {version!r}")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob(FILES):
        old.unlink()

    rules, n_files = suricata_rules(version)
    for suffix, (text, n_rules) in rules.items():
        (out / f"{NAME}{suffix}.rules").write_text(text, encoding="utf-8")
        print(f"{NAME}{suffix}.rules: {n_rules} rules from {n_files} files")

    yara = [(p.name, p.read_bytes()) for p in sorted((ROOT / "frameworks").glob("*/yara/*.yar"))]
    print(f"{NAME}-yara.zip: {write_zip(out / f'{NAME}-yara.zip', yara, version)} files")

    (out / f"{NAME}-stix2.1.json").write_bytes((ROOT / "feeds" / "stix2.1-bundle.json").read_bytes())
    print(f"{NAME}-stix2.1.json: copied from feeds/stix2.1-bundle.json")

    (out / f"{NAME}.ndjson").write_bytes((ROOT / "generated" / "elastic_ndjson" / f"{NAME}.ndjson").read_bytes())
    print(f"{NAME}.ndjson: copied from generated/elastic_ndjson/")
    (out / "agentic-attack-indicators.ndjson").write_bytes((ROOT / "generated" / "elastic_ndjson" / "agentic-attack-indicators.ndjson").read_bytes())
    print("agentic-attack-indicators.ndjson: copied from generated/elastic_ndjson/")
    print(f"{NAME}-attack.zip: {write_zip(out / f'{NAME}-attack.zip', tree(ROOT / 'generated' / 'attack'), version)} layers")

    indicators = [("iocs/indicators.csv", (ROOT / "iocs" / "indicators.csv").read_bytes())] + tree(ROOT / "feeds")
    print(f"{NAME}-indicators.zip: {write_zip(out / f'{NAME}-indicators.zip', indicators, version)} files")

    print(f"{NAME}-waf.zip: {write_zip(out / f'{NAME}-waf.zip', tree(ROOT / 'waf'), version)} files")

    sentinel = ROOT / "deploy" / "sentinel"
    (out / f"{NAME}-sentinel.json").write_bytes((sentinel / f"{NAME}.json").read_bytes())
    print(f"{NAME}-sentinel.json: copied from deploy/sentinel/{NAME}.json")
    print(f"{NAME}-sentinel.zip: {write_zip(out / f'{NAME}-sentinel.zip', tree(sentinel), version)} files")

    # The dataset rules load their lists from the directory they sit in, so they ship together in one archive. suricata-update
    # reads rules/*.rules from an archive and copies the list files each rule names.
    datasets = {p.name: p.read_text(encoding="utf-8") for p in sorted((ROOT / "feeds" / "suricata").iterdir()) if p.is_file()}
    datasets["agentic-datasets.rules"] = f"# Version {version}\n" + datasets["agentic-datasets.rules"]
    print(f"{NAME}-datasets.tar.gz: {write_splunk_tgz(out / f'{NAME}-datasets.tar.gz', datasets, app='rules')} files from feeds/suricata")

    n = write_splunk_tgz(out / f"{NAME}-splunk.tgz", splunk_app_files(version))
    print(f"{NAME}-splunk.tgz: {n} files from deploy/splunk/{SPLUNK_APP}")

    # The Suricata package of pfSense fetches <url>.md5 when its MD5 option is on, and compares the text in it with the
    # MD5 it computes itself, so the file holds the hash alone, with no file name after it.
    suricata = sorted(p for p in out.glob(f"{NAME}*") if p.name.endswith((".rules", "-datasets.tar.gz")))
    for p in suricata:
        (out / f"{p.name}.md5").write_text(hashlib.md5(p.read_bytes(), usedforsecurity=False).hexdigest() + "\n", encoding="ascii")
    print(f"{len(suricata)} .md5 files, one for each Suricata download")

    built = sorted(p for p in out.glob(FILES) if p.is_file() and p.suffix != ".md5")
    sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in built)
    (out / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")
    print(f"SHA256SUMS.txt: {len(built)} files")


if __name__ == "__main__":
    main()
