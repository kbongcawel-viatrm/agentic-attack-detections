#!/usr/bin/env python3
"""Replay recorded events through a repository Sigma rule, using the repo's own evaluator.

    python3 lab/recordings/replay_sigma.py <rule.yml> <events.jsonl>

Prints how many of the recorded events the rule matches, and a few of them. The events use the rule's own field
names (process_creation: Image, CommandLine, ParentImage, ParentCommandLine; file_event: TargetFilename). This is the
same matching the CI Sigma test uses, so a match here means the shipped rule fires on the recording.
"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "sigma"))
import run_tests as S  # the repo's evaluator

rule = S.load_rule(Path(sys.argv[1]))
events = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8") if l.strip()]
hits = [e for e in events if S.rule_matches(rule, e)]
print(f"{len(hits)} of {len(events)} events match {Path(sys.argv[1]).name}")
seen = set()
for e in hits:
    k = e.get("CommandLine") or e.get("TargetFilename") or json.dumps(e)
    if k not in seen:
        seen.add(k); print("  ", k[:150])
    if len(seen) >= 12: break
