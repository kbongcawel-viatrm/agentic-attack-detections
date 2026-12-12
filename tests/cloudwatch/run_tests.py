#!/usr/bin/env python3
"""Check the generated CloudWatch Logs Insights queries and metric filters against test events.

    python3 tools/convert.py
    python3 tests/cloudwatch/run_tests.py            # offline
    python3 tests/cloudwatch/run_tests.py --live     # also in a real AWS account, see tests/cloudwatch/README.md

The test events are the Sigma fixtures in tests/sigma/fixtures, for every rule that has a CloudWatch query. Each
event is written the way the log really looks in CloudWatch Logs: a CloudTrail record, a Route 53 Resolver query
log record (with the trailing dot on the name), an Apache/nginx combined access log line, or an AWS WAF log record
with the headers in an array. Fields the log does not carry (cs-host in an access log) are left out.

What a query must return is decided by Sigma itself: the rule is evaluated, as in tests/sigma/run_tests.py, on
the fields the log carries, so a query is wrong only if it disagrees with Sigma on what the log shows. For metric
filters, which are always case sensitive, Sigma is evaluated case sensitively too.

Offline, the generated text is parsed and run by a small evaluator of the Logs Insights and filter pattern
subsets that tools/cloudwatch.py writes. With --live the same events go to a temporary log group, every query
runs through Logs Insights and every pattern through TestMetricFilter, and the results must agree with Sigma
and with the offline evaluator. The log group is deleted afterwards.

Exit status is non-zero on any failure.
"""
import argparse
import importlib.util
import json
import re
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import quote

import yaml
from sigma import types as T

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import cloudwatch as cw  # noqa: E402

spec = importlib.util.spec_from_file_location("sigma_tests", ROOT / "tests" / "sigma" / "run_tests.py")
sigma_tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sigma_tests)

FIXTURES = ROOT / "tests" / "sigma" / "fixtures"
GEN = ROOT / "generated"
failures = []


def fail(msg):
    failures.append(msg)
    print("FAIL", msg)


# ---------------------------------------------------------------------------------------------------------
# Writing a Sigma fixture event the way the log looks in CloudWatch Logs

def nest(flat):
    out = {}
    for key, value in flat.items():
        node = out
        *path, last = key.split(".")
        for seg in path:
            node = node.setdefault(seg, {})
        node[last] = value
    return out


def render(target, event, case_id):
    """(log line, the Sigma-named fields the line carries)."""
    if target == "cloudtrail":
        record = {"eventVersion": "1.10", "eventTime": "2026-12-07T20:00:00Z", "awsRegion": "us-east-1",
                  "sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli/2.22.0", "eventSource": "sts.amazonaws.com",
                  "eventName": "GetCallerIdentity", "eventType": "AwsApiCall", "recipientAccountId": "111122223333"}
        record.update(nest(event))
        record["x_case"] = case_id
        return json.dumps(record), event
    if target == "route53_resolver":
        name = str(event.get("QueryName", "example.com"))
        record = {"version": "1.100000", "account_id": "111122223333", "region": "us-east-1", "vpc_id": "vpc-0abc",
                  "query_timestamp": "2026-12-07T20:00:00Z", "query_name": name + ".", "query_type": "A",
                  "query_class": "IN", "rcode": "NOERROR", "answers": [], "srcaddr": "10.0.0.5", "srcport": "53112",
                  "transport": "UDP", "srcids": {"instance": "i-0abc"}, "x_case": case_id}
        return json.dumps(record), {"QueryName": name}
    web = {k: str(v) for k, v in event.items()}
    method = web.get("cs-method", "GET")
    stem = web.get("cs-uri-stem", "/")
    query = web.get("cs-uri-query")
    if target == "access_log":
        # A server logs the request line as sent; a client cannot send a raw space or quote in it.
        enc = lambda s: quote(s, safe="/%:@!$&'()*+,;=~-._?<>{}[]|\\^`#")  # noqa: E731
        stem_l, query_l = enc(stem), (enc(query) if query is not None else None)
        target_part = stem_l + (f"?{query_l}" if query_l is not None else "")
        ua = web.get("cs-user-agent", "-").replace('"', r"\x22")
        ref = web.get("cs-referer", "-").replace('"', r"\x22")
        line = (f'{web.get("c-ip", "203.0.113.9")} - - [07/Dec/2026:20:00:00 +0000] "{method} {target_part} HTTP/1.1" '
                f'{web.get("sc-status", "200")} 512 "{ref}" "{ua}" "{case_id}"')
        seen = {"cs-method": method, "cs-uri-stem": stem_l}
        if query_l is not None:
            seen["cs-uri-query"] = query_l
        for k in ("cs-user-agent", "cs-referer", "c-ip", "sc-status"):
            if k in web:
                seen[k] = web[k] if '"' not in web[k] else web[k].replace('"', r"\x22")
        return line, seen
    if target == "aws_waf":
        headers = [{"name": "Host", "value": web.get("cs-host", "app.example.com")}]
        if "cs-user-agent" in web:
            headers.append({"name": "User-Agent", "value": web["cs-user-agent"]})
        if "cs-referer" in web:
            headers.append({"name": "Referer", "value": web["cs-referer"]})
        headers.append({"name": "Accept", "value": "*/*"})
        record = {"timestamp": 1765137600000, "formatVersion": 1, "webaclId": "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/test/0",
                  "terminatingRuleId": "Default_Action", "terminatingRuleType": "REGULAR", "action": "ALLOW",
                  "httpSourceName": "ALB", "httpSourceId": "111122223333-app/test/0",
                  "httpRequest": {"clientIp": web.get("c-ip", "203.0.113.9"), "country": "US", "headers": headers,
                                  "uri": stem, "args": query if query is not None else "", "httpVersion": "HTTP/1.1",
                                  "httpMethod": method, "requestId": case_id},
                  "x_case": case_id}
        seen = {k: web[k] for k in ("cs-method", "cs-uri-stem", "cs-uri-query", "cs-user-agent", "cs-referer", "c-ip") if k in web}
        seen.setdefault("cs-method", method)
        seen.setdefault("cs-uri-stem", stem)
        seen.setdefault("cs-uri-query", query if query is not None else "")
        seen["cs-host"] = headers[0]["value"]
        seen["cs-headers"] = "\r\n".join(f'{h["name"]}: {h["value"]}' for h in headers)
        return json.dumps(record, separators=(",", ":")), seen
    raise ValueError(target)


def sigma_says(rule, event, cased=False):
    if not cased:
        return sigma_tests.rule_matches(rule, event)
    original = sigma_tests.string_regex

    def cased_regex(value):
        rx = original(value)
        return re.compile(rx.pattern, re.DOTALL)
    sigma_tests.string_regex = cased_regex
    try:
        return sigma_tests.rule_matches(rule, event)
    finally:
        sigma_tests.string_regex = original


# ---------------------------------------------------------------------------------------------------------
# Offline evaluator for the Logs Insights subset tools/cloudwatch.py writes

def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}{k}."))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.update(flatten(v, f"{prefix}{i}."))
    else:
        out[prefix[:-1]] = obj
    return out


def py_regex(rx):
    """A Logs Insights regex in Python's dialect: named groups, a leading (?i), escaped slashes."""
    rx = rx.replace("(?<", "(?P<").replace(r"\/", "/")
    flags = re.DOTALL
    if rx.startswith("(?i)"):
        flags |= re.IGNORECASE
        rx = rx[4:]
    return re.compile(rx, flags)


TOKEN = re.compile(r'\s*(?:(?P<regex>/(?:\\.|[^/\\])*/)|(?P<str>"(?:\\.|[^"\\])*")|(?P<num>-?\d+(?:\.\d+)?)'
                   r'|(?P<punct>[(),=])|(?P<word>`[^`]+`|[A-Za-z_@][A-Za-z0-9_.@]*))')


def tokenize(text):
    pos, out = 0, []
    text = text.rstrip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m:
            raise SyntaxError(f"cannot read {text[pos:pos + 30]!r}")
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
        pos = m.end()
    return out


class Filter:
    def __init__(self, text):
        self.toks = tokenize(text)
        self.i = 0
        self.tree = self.or_()
        if self.i != len(self.toks):
            raise SyntaxError(f"trailing tokens {self.toks[self.i:]}")

    def peek(self, value=None):
        if self.i < len(self.toks) and (value is None or self.toks[self.i][1] == value):
            return self.toks[self.i]
        return None

    def take(self, value=None):
        tok = self.peek(value)
        if tok is None:
            raise SyntaxError(f"expected {value!r} at {self.toks[self.i:self.i + 3]}")
        self.i += 1
        return tok

    def or_(self):
        args = [self.and_()]
        while self.peek("or"):
            self.take()
            args.append(self.and_())
        return ("or", args) if len(args) > 1 else args[0]

    def and_(self):
        args = [self.not_()]
        while self.peek("and"):
            self.take()
            args.append(self.not_())
        return ("and", args) if len(args) > 1 else args[0]

    def not_(self):
        if self.peek("not"):
            self.take()
            return ("not", self.not_())
        return self.atom()

    def atom(self):
        if self.peek("("):
            self.take()
            node = self.or_()
            self.take(")")
            return node
        kind, word = self.take()
        if word in ("ispresent", "isIpInSubnet"):
            self.take("(")
            field = self.take()[1].strip("`")
            arg = None
            if self.peek(","):
                self.take()
                arg = json.loads(self.take()[1])
            self.take(")")
            return (word, field, arg)
        field = word.strip("`")
        op = self.take()[1]
        if op == "like":
            return ("like", field, py_regex(self.take()[1][1:-1]))
        if op == "=":
            kind, val = self.take()
            return ("eq", field, json.loads(val) if kind in ("str", "num") else val)
        raise SyntaxError(f"operator {op}")


def evaluate(node, fields):
    op = node[0]
    if op == "or":
        return any(evaluate(a, fields) for a in node[1])
    if op == "and":
        return all(evaluate(a, fields) for a in node[1])
    if op == "not":
        return not evaluate(node[1], fields)
    if op == "ispresent":
        return fields.get(node[1]) is not None
    value = fields.get(node[1])
    if value is None:
        return False
    if op == "like":
        return node[2].search(str(value)) is not None
    if op == "eq":
        return str(value).lower() == str(node[2]).lower()
    if op == "isIpInSubnet":
        import ipaddress
        return ipaddress.ip_address(value) in ipaddress.ip_network(node[2], strict=False)
    raise ValueError(op)


def split_query(text):
    """(parse regex or None, filter text) from a generated query."""
    commands = [c.strip() for c in re.split(r"\n\|?\s*", "\n".join(l for l in text.splitlines() if not l.startswith("#")))]
    parse = filt = None
    for c in commands:
        if c.startswith("parse @message "):
            parse = py_regex(c[len("parse @message "):].strip()[1:-1])
        elif c.startswith("filter "):
            filt = c[len("filter "):]
    return parse, filt


def insights_offline(text, line):
    parse, filt = split_query(text)
    try:
        fields = flatten(json.loads(line))
    except ValueError:
        fields = {}
    fields["@message"] = line
    if parse:
        m = parse.search(line)
        if m:
            fields.update({k: v for k, v in m.groupdict().items() if v is not None})
    return evaluate(Filter(filt).tree, fields)


# ---------------------------------------------------------------------------------------------------------
# Offline evaluator for JSON metric filter patterns

MF_TOKEN = re.compile(r'\s*(?:(?P<sel>\$(?:\.[A-Za-z0-9_-]+|\.\[\'[^\']+\'\])+)|(?P<op>&&|\|\||!=|=|\(|\))'
                      r'|(?P<str>"[^"]*")|(?P<num>-?\d+(?:\.\d+)?)|(?P<kw>NOT EXISTS|EXISTS|IS NULL|IS TRUE|IS FALSE))')


class Pattern:
    def __init__(self, text):
        body = text.strip()
        assert body.startswith("{") and body.endswith("}"), body
        body = body[1:-1]
        self.toks, pos = [], 0
        while body[pos:].strip():
            m = MF_TOKEN.match(body, pos)
            if not m:
                raise SyntaxError(f"cannot read {body[pos:pos + 30]!r}")
            self.toks.append((m.lastgroup, m.group(m.lastgroup)))
            pos = m.end()
        self.i = 0
        self.tree = self.or_()
        assert self.i == len(self.toks)

    def take(self):
        self.i += 1
        return self.toks[self.i - 1]

    def peek(self, v):
        return self.i < len(self.toks) and self.toks[self.i][1] == v

    def or_(self):
        args = [self.and_()]
        while self.peek("||"):
            self.take()
            args.append(self.and_())
        return ("or", args)

    def and_(self):
        args = [self.atom()]
        while self.peek("&&"):
            self.take()
            args.append(self.atom())
        return ("and", args)

    def atom(self):
        if self.peek("("):
            self.take()
            node = self.or_()
            assert self.take()[1] == ")"
            return node
        _, sel = self.take()
        path = [s.strip("[]'") for s in re.findall(r"\.(\[\'[^\']+\'\]|[A-Za-z0-9_-]+)", sel)]
        kind, op = self.take()
        if kind == "kw":
            return ("kw", path, op)
        kind, val = self.take()
        return ("cmp", path, op, val.strip('"') if kind == "str" else float(val))


def mf_lookup(record, path):
    node = record
    for seg in path:
        if not isinstance(node, dict) or seg not in node:
            return KeyError
        node = node[seg]
    return node


def mf_eval(node, record):
    if node[0] == "or":
        return any(mf_eval(a, record) for a in node[1])
    if node[0] == "and":
        return all(mf_eval(a, record) for a in node[1])
    value = mf_lookup(record, node[1])
    if node[0] == "kw":
        return {"NOT EXISTS": value is KeyError, "EXISTS": value is not KeyError, "IS NULL": value is None,
                "IS TRUE": value is True, "IS FALSE": value is False}[node[2]]
    _, _, op, want = node
    if value is KeyError or isinstance(value, (dict, list)):
        return False
    if isinstance(want, float):
        hit = isinstance(value, (int, float)) and float(value) == want
    else:
        hit = re.fullmatch(".*".join(map(re.escape, want.split("*"))), str(value), re.DOTALL) is not None
    return hit if op == "=" else not hit


# ---------------------------------------------------------------------------------------------------------

def generated(backend, rel):
    path = GEN / backend / Path(rel).with_suffix(".txt")
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    m = re.search(r"pipeline (\S+)", text)
    return text, m.group(1)


def strip_header(text):
    return "\n".join(l for l in text.splitlines() if not l.startswith("#"))


def collect():
    """[(rule_path_rel, rule, backend, target, text, [(case_id, name, line, expected)])]."""
    rules = {p.stem: p for p in sigma_tests.rule_files()}
    jobs = []
    for fx in sorted(FIXTURES.glob("*.jsonl")):
        path = rules.get(fx.stem)
        if path is None or "retired" in path.parts:
            continue
        rule = sigma_tests.load_rule(path)
        rel = sigma_tests_rel(path)
        cases = [json.loads(l) for l in fx.read_text(encoding="utf-8").splitlines() if l.strip()]
        for backend in ("cloudwatch_insights", "cloudwatch_insights_waf", "cloudwatch_metric_filter"):
            got = generated(backend, rel)
            if got is None:
                continue
            text, target = got
            rendered = []
            for n, case in enumerate(cases, 1):
                case_id = f"{fx.stem}.{n}.{backend}"
                line, seen = render(target, case["event"], case_id)
                expected = sigma_says(rule, seen, cased=backend == "cloudwatch_metric_filter")
                rendered.append((case_id, case["name"], line, expected, case["expected"]))
            jobs.append((rel, rule, backend, target, text, rendered))
    return jobs


def sigma_tests_rel(path):
    for d in sorted(ROOT.glob("frameworks/*/sigma")) + [ROOT / "behaviors" / "sigma", ROOT / "general" / "sigma"]:
        if d in path.parents:
            return (Path(d.parent.name) / path.relative_to(d)).as_posix()
    raise ValueError(path)


def check_all_parse():
    """Every generated file must parse with the offline evaluator, fixtures or not."""
    n = 0
    for backend in ("cloudwatch_insights", "cloudwatch_insights_waf"):
        for f in sorted((GEN / backend).rglob("*.txt")):
            text = f.read_text(encoding="utf-8")
            try:
                parse, filt = split_query(text)
                Filter(filt)
                if len(strip_header(text)) > 10000:
                    fail(f"{f.relative_to(ROOT)}: longer than the 10,000 characters Logs Insights accepts")
            except Exception as e:  # noqa: BLE001
                fail(f"{f.relative_to(ROOT)}: does not parse: {e}")
            n += 1
    for f in sorted((GEN / "cloudwatch_metric_filter").rglob("*.txt")):
        try:
            Pattern(strip_header(f.read_text(encoding="utf-8")))
        except Exception as e:  # noqa: BLE001
            fail(f"{f.relative_to(ROOT)}: does not parse: {e}")
        n += 1
    return n


def offline(jobs):
    events = covered = lost = 0
    for rel, rule, backend, target, text, rendered in jobs:
        for case_id, name, line, expected, fixture_expected in rendered:
            events += 1
            if backend == "cloudwatch_metric_filter":
                got = mf_eval(Pattern(strip_header(text)).tree, json.loads(line))
            else:
                got = insights_offline(text, line)
            if got != expected:
                fail(f"{backend} {rel} {name!r}: Sigma says {'match' if expected else 'no match'} on the {target} line, the query says {'match' if got else 'no match'}\n    {line}")
            if fixture_expected:
                covered += 1
                lost += not expected
    return events, covered, lost


# ---------------------------------------------------------------------------------------------------------
# Live run

def live(jobs, region, keep):
    import boto3
    logs = boto3.client("logs", region_name=region)
    group = f"/agentic-attack-detections/test-{uuid.uuid4().hex[:8]}"
    logs.create_log_group(logGroupName=group)
    print(f"live: log group {group} in {region}")
    try:
        now = int(time.time() * 1000)
        streams = {}
        for _, _, backend, target, _, rendered in jobs:
            if backend == "cloudwatch_metric_filter":
                continue
            streams.setdefault(target, []).extend(r[2] for r in rendered)
        for target, lines in streams.items():
            logs.create_log_stream(logGroupName=group, logStreamName=target)
            for i in range(0, len(lines), 500):
                logs.put_log_events(logGroupName=group, logStreamName=target,
                                    logEvents=[{"timestamp": now, "message": l} for l in lines[i:i + 500]])
        total = sum(len(v) for v in streams.values())
        start = now // 1000 - 300
        for _ in range(40):  # wait for ingestion
            time.sleep(6)
            q = logs.start_query(logGroupName=group, startTime=start, endTime=start + 1200,
                                 queryString="stats count(*) as n")
            res = wait_query(logs, q["queryId"])
            n = int(res[0][0]["value"]) if res else 0
            if n >= total:
                break
        print(f"live: {n} of {total} events ingested")
        if "access_log" in streams:
            # For the first few minutes after ingestion, a filter on a field that parse creates matches nothing
            # (the query scans 0 records). Wait until it sees every access log line.
            want = len(streams["access_log"])
            canary = 'parse @message /^(?<canary_ip>\\S+) \\S+ \\S+ \\[/\n| filter canary_ip like /./\n| stats count(*) as n'
            for waited in range(0, 900, 20):
                res = wait_query(logs, logs.start_query(logGroupName=group, startTime=start, endTime=start + 1200,
                                                       queryString=canary)["queryId"])
                if res and int(res[0][0]["value"]) >= want:
                    break
                time.sleep(20)
            print(f"live: parsed access log fields queryable after about {waited} more seconds")

        checked = 0
        pending = []
        mismatches = {}
        for job in jobs:
            rel, rule, backend, target, text, rendered = job
            if backend == "cloudwatch_metric_filter":
                pattern = strip_header(text)
                for i in range(0, len(rendered), 50):
                    chunk = rendered[i:i + 50]
                    out = logs.test_metric_filter(filterPattern=pattern, logEventMessages=[r[2] for r in chunk])
                    hit = {json.loads(m["eventMessage"])["x_case"] for m in out["matches"]}
                    for case_id, name, line, expected, _ in chunk:
                        checked += 1
                        if (case_id in hit) != expected:
                            fail(f"live {backend} {rel} {name!r}: TestMetricFilter says {'match' if case_id in hit else 'no match'}, Sigma says {'match' if expected else 'no match'}\n    {line}")
                continue
            # Only this rule's own events count, found by the case id each line carries.
            query = strip_header(text)
            try:
                q = logs.start_query(logGroupName=group, startTime=start, endTime=start + 1200, queryString=query, limit=10000)
            except logs.exceptions.MalformedQueryException as e:
                fail(f"live {backend} {rel}: Logs Insights rejects the query: {e}")
                continue
            pending.append((job, q["queryId"]))
            if len(pending) >= 25:  # stay under the concurrent query limit
                checked += drain(logs, pending, mismatches)
        checked += drain(logs, pending, mismatches)
        # For some minutes after ingestion Logs Insights can return nothing for a filter on a field (the query
        # scans 0 records), most often a field parse creates, so queries that disagree are run again, once a
        # minute for up to 10 minutes. A wrong query still disagrees at the end and fails.
        for _ in range(10):
            retry = [m[0] for m in mismatches.values()]
            if not retry:
                break
            print(f"live: {len(retry)} queries disagree, running them again in a minute")
            time.sleep(60)
            for job in retry:
                pending.append((job, logs.start_query(logGroupName=group, startTime=start, endTime=start + 1200,
                                                      queryString=strip_header(job[4]), limit=10000)["queryId"]))
                if len(pending) >= 25:
                    drain(logs, pending, mismatches)
            drain(logs, pending, mismatches)
        for _, messages in mismatches.values():
            for m in messages:
                fail(m)
        print(f"live: {checked} results checked")
    finally:
        if keep:
            print(f"live: kept {group}")
        else:
            logs.delete_log_group(logGroupName=group)
            print(f"live: deleted {group}")


def drain(logs, pending, mismatches):
    """Wait for the queries; put the jobs whose results disagree with Sigma in mismatches[job] = [messages]."""
    checked = 0
    while pending:
        (rel, rule, backend, target, text, rendered), qid = pending.pop(0)
        try:
            rows = wait_query(logs, qid)
        except RuntimeError as e:
            fail(f"live {backend} {rel}: query failed: {e}")
            continue
        hit = set()
        for row in rows:
            msg = next((c["value"] for c in row if c["field"] == "@message"), "")
            m = re.search(r'"x_case":\s*"([^"]+)"|"([^"]+\.cloudwatch_insights[^"]*)"\s*$', msg)
            if m:
                hit.add(m.group(1) or m.group(2))
        job = (rel, rule, backend, target, text, rendered)
        mismatches.pop(id(job[5]), None)
        for case_id, name, line, expected, _ in rendered:
            checked += 1
            if (case_id in hit) != expected:
                mismatches.setdefault(id(job[5]), (job, []))[1].append(
                    f"live {backend} {rel} {name!r}: Logs Insights says {'match' if case_id in hit else 'no match'}, Sigma says {'match' if expected else 'no match'}\n    {line}")
    return checked


def wait_query(logs, qid):
    while True:
        r = logs.get_query_results(queryId=qid)
        if r["status"] == "Complete":
            return r["results"]
        if r["status"] in ("Failed", "Cancelled", "Timeout", "Unknown"):
            raise RuntimeError(r["status"])
        time.sleep(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="also run in AWS with the default credentials")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--keep", action="store_true", help="keep the live log group")
    args = ap.parse_args()

    parsed = check_all_parse()
    jobs = collect()
    events, covered, lost = offline(jobs)
    print(f"{parsed} generated CloudWatch files parsed, {len(jobs)} with test events, {events} events checked offline")
    print(f"{covered - lost} of {covered} fixture matches are visible in the CloudWatch logs (the rest need a field the log does not carry, or differ only in case for metric filters)")
    if args.live:
        live(jobs, args.region, args.keep)
    if failures:
        print(f"{len(failures)} failures")
        sys.exit(1)
    print("PASS")


if __name__ == "__main__":
    main()
