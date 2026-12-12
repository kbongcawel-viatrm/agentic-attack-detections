#!/usr/bin/env python3
"""Turn a strace recording of a framework run into process creation events with Sigma field names.

    strace -f -ttt -s 4000 -e trace=execve,clone,clone3,fork,vfork,chdir -o run.trace <the framework's start command>
    python3 lab/recordings/strace2events.py run.trace --user root --host attacker > process.jsonl

One JSON object per program started: UtcTime (seconds since the start of the recording), Image, CommandLine,
ParentImage, ParentCommandLine, CurrentDirectory, User and Computer. The parent is the program the starting process
was running when it forked, which is what Sysmon for Linux and auditd report. Programs that failed to start are left out.
"""
import argparse
import json
import re
import shlex
import sys

LINE = re.compile(r"^(\d+)\s+(\d+\.\d+) (.*)$")
EXEC = re.compile(r'^execve\("((?:[^"\\]|\\.)*)", \[(.*)\], (?:0x[0-9a-f]+|\[.*\]) /\* \d+ vars \*/(?:\)\s+= (-?\d+).*| <unfinished \.\.\.>)$')
FORK = re.compile(r"^(?:<\.\.\. )?(?:clone3?|fork|vfork)(?: resumed>|\().*\)\s+= (\d+)$")
CHDIR = re.compile(r'^chdir\("((?:[^"\\]|\\.)*)"\)\s+= 0')
ARG = re.compile(r'"((?:[^"\\]|\\.)*)"(\.\.\.)?')


def unescape(s):
    return s.encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1", "replace").decode("utf-8", "replace")


def quote(arg):
    return arg if arg and re.fullmatch(r"[\w@%+=:,./\-]+", arg) else shlex.quote(arg)


def events(path, user, host, cwd):
    lines = [m.groups() for m in map(LINE.match, open(path, encoding="utf-8", errors="replace").read().splitlines()) if m]
    parent = {}
    for pid, _, rest in lines:
        m = FORK.match(rest)
        if m:
            parent[m.group(1)] = pid
    start = float(lines[0][1])
    image, cmd, cwds, pending, out = {}, {}, {}, {}, []

    def state(table, pid):
        seen = set()
        while pid not in table and pid in parent and pid not in seen:
            seen.add(pid)
            pid = parent[pid]
        return table.get(pid)

    for pid, ts, rest in lines:
        m = CHDIR.match(rest)
        if m:
            cwds[pid] = unescape(m.group(1))
            continue
        if rest.startswith("<... execve resumed>"):
            ok = re.search(r"=\s+(-?\d+)", rest)
            ev = pending.pop(pid, None)
            if ev and ok and ok.group(1) == "0":
                out.append(ev)
                image[pid], cmd[pid] = ev["Image"], ev["CommandLine"]
            continue
        m = EXEC.match(rest)
        if not m:
            continue
        exe = unescape(m.group(1))
        argv = [unescape(a) + ("..." if cut else "") for a, cut in ARG.findall(m.group(2))]
        ev = {"UtcTime": round(float(ts) - start, 3), "Computer": host, "User": user, "Image": exe,
              "CommandLine": " ".join(quote(a) for a in argv),
              "ParentImage": state(image, pid) or "", "ParentCommandLine": state(cmd, pid) or "",
              "CurrentDirectory": state(cwds, pid) or cwd}
        if m.group(3) is None:
            pending[pid] = ev
        elif m.group(3) == "0":
            out.append(ev)
            image[pid], cmd[pid] = ev["Image"], ev["CommandLine"]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("trace")
    ap.add_argument("--user", default="root")
    ap.add_argument("--host", default="attacker")
    ap.add_argument("--cwd", default="/", help="working directory of the first program")
    args = ap.parse_args()
    for ev in events(args.trace, args.user, args.host, args.cwd):
        sys.stdout.write(json.dumps(ev, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
