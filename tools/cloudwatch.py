#!/usr/bin/env python3
"""Turn Sigma rules into Amazon CloudWatch Logs Insights queries and CloudWatch Logs metric filter patterns.

pySigma has no CloudWatch backend, so this module walks the parsed Sigma condition itself, the same way
tests/sigma/run_tests.py evaluates it. tools/convert.py calls it as three extra backends:

    cloudwatch_insights      Logs Insights queries for the logs AWS customers keep in CloudWatch Logs:
                             CloudTrail, Route 53 Resolver query logs, and web server access logs that the
                             CloudWatch agent ships from EC2 or containers (Apache or nginx combined format).
    cloudwatch_insights_waf  Logs Insights queries for AWS WAF logs (aws-waf-logs-* log groups), for the
                             web server rules.
    cloudwatch_metric_filter Metric filter patterns for CloudTrail and Route 53 Resolver query logs, the two
                             JSON logs whose fields map one to one. A metric filter plus an alarm is how
                             CloudWatch alerts on a log line in real time; tools/build_cloudwatch.py puts them
                             in a CloudFormation template.

Field mapping, per log:

    CloudTrail          Sigma uses CloudTrail's own field names (eventName, userIdentity.arn, ...).
    Route 53 Resolver   QueryName -> query_name. Resolver logs end every name with a dot, so equals and
                        endswith values accept an optional trailing dot.
    Access logs         parsed out of @message with the regex in ACCESS_LOG_PARSE: cs-method, cs-uri-stem,
                        cs-uri-query, cs-referer, cs-user-agent. Access logs carry no Host or other headers,
                        so an OR branch on cs-host or cs-headers is dropped and named in the query's notes.
    AWS WAF             httpRequest.httpMethod, httpRequest.uri and httpRequest.args are fields. Headers are
                        an array of name and value pairs, so cs-user-agent, cs-referer, cs-host and
                        cs-headers match the raw JSON in @message.

Sigma string matching ignores case, so Insights filters are regexes with (?i). Metric filter patterns are
always case sensitive: they match the values as the rule writes them, which suits CloudTrail's fixed event
names and the lower-case domain names, and is said in each file.
"""
import json
import re

from sigma import conditions as C
from sigma import types as T
from sigma.correlations import SigmaCorrelationRule


class Unsupported(Exception):
    """The rule, or one branch of it, cannot be expressed for this log."""


# Apache and nginx "combined" format, which the CloudWatch agent ships line by line. The referer and user
# agent are optional so the "common" format parses too. The request target is split at the first "?".
ACCESS_LOG_PARSE = (r'/^(?<c_ip>\S+) \S+ (?<cs_username>\S+) \[(?<request_time>[^\]]+)\] '
                    r'"(?<cs_method>[A-Z]+) (?<cs_uri_stem>[^?" ]*)(?:\?(?<cs_uri_query>[^" ]*))? [^"]*" '
                    r'(?<sc_status>\d{3}) \S+(?: "(?<cs_referer>[^"]*)" "(?<cs_user_agent>[^"]*)")?/')

# A JSON string body: anything but a quote or backslash, or an escape.
JSON_CHARS = r'(?:[^"\\]|\\.)*'


def waf_header(name):
    """Regex prefix up to the opening quote of the value of header `name` in a WAF log's @message."""
    return r'"name":\s*"(?i:' + re.escape(name).replace("/", r"\/") + r')",\s*"value":\s*"'


# Each target: which Sigma log source it takes, and how each Sigma field maps.
#   ("field", name)        a Logs Insights field
#   ("trailing_dot", name) a field whose values end in an optional dot (Route 53 Resolver names)
#   ("message", prefix)    a regex over @message: prefix, then the value as a JSON string body, then a quote
#   ("message_any", prefix) as message, but the value may sit anywhere after prefix (cs-headers)
TARGETS = {
    "cloudtrail": {
        "match": lambda ls: ls.product == "aws" and ls.service == "cloudtrail",
        "log": "CloudTrail (the log group the trail delivers to)",
        "fields": None,  # Sigma already uses CloudTrail's field names
        "show": ["eventTime", "eventSource", "eventName", "awsRegion", "sourceIPAddress", "userAgent",
                 "userIdentity.arn", "errorCode"],
    },
    "route53_resolver": {
        "match": lambda ls: ls.category == "dns_query",
        "log": "Route 53 Resolver query logs",
        "fields": {"QueryName": ("trailing_dot", "query_name")},
        "show": ["query_name", "query_type", "rcode", "srcaddr", "srcids.instance", "vpc_id"],
    },
    "access_log": {
        "match": lambda ls: ls.category == "webserver",
        "log": "web server access logs (Apache or nginx combined format, shipped by the CloudWatch agent)",
        "parse": ACCESS_LOG_PARSE,
        "fields": {"cs-method": ("field", "cs_method"), "cs-uri-stem": ("field", "cs_uri_stem"),
                   "cs-uri-query": ("field", "cs_uri_query"), "cs-referer": ("field", "cs_referer"),
                   "cs-user-agent": ("field", "cs_user_agent"), "c-ip": ("field", "c_ip"),
                   "sc-status": ("field", "sc_status")},
        "show": ["c_ip", "cs_method", "cs_uri_stem", "cs_uri_query", "sc_status", "cs_user_agent"],
    },
    "aws_waf": {
        "match": lambda ls: ls.category == "webserver",
        "log": "AWS WAF logs (an aws-waf-logs-* log group)",
        "fields": {"cs-method": ("field", "httpRequest.httpMethod"), "cs-uri-stem": ("field", "httpRequest.uri"),
                   "cs-uri-query": ("field", "httpRequest.args"), "c-ip": ("field", "httpRequest.clientIp"),
                   "cs-user-agent": ("message", waf_header("user-agent")),
                   "cs-referer": ("message", waf_header("referer")),
                   "cs-host": ("message", waf_header("host")),
                   "cs-headers": ("message_any", r'"headers":\s*\[[^\]]*')},
        "show": ["httpRequest.clientIp", "action", "httpRequest.httpMethod", "httpRequest.uri", "httpRequest.args",
                 "terminatingRuleId"],
    },
}

BACKENDS = {
    "cloudwatch_insights": ["cloudtrail", "route53_resolver", "access_log"],
    "cloudwatch_insights_waf": ["aws_waf"],
}
METRIC_FILTER_TARGETS = ["cloudtrail", "route53_resolver"]
METRIC_FILTER_MAX = 1024  # CloudWatch's limit on a filter pattern


def target_for(rule, names):
    for name in names:
        if TARGETS[name]["match"](rule.logsource):
            return name
    raise Unsupported(f"no CloudWatch log for logsource {rule.logsource}")


# ---------------------------------------------------------------------------------------------------------
# Logs Insights

def regex_escape(text):
    """Escape a literal for a Logs Insights /regex/. Only regex metacharacters and the delimiter."""
    return re.sub(r'([\\.^$|?*+()\[\]{}/])', r'\\\1', text)


def json_body(text):
    """A literal as it appears inside a JSON string (quotes and backslashes escaped)."""
    return json.dumps(text, ensure_ascii=False)[1:-1]


def string_regex(value, kind):
    """(regex, cased) for a Sigma string. kind is the field mapping kind."""
    parts = list(value.s)
    lead = bool(parts) and parts[0] == T.SpecialChars.WILDCARD_MULTI
    trail = bool(parts) and parts[-1] == T.SpecialChars.WILDCARD_MULTI and len(parts) > (1 if lead else 0)
    if lead:
        parts = parts[1:]
    if trail:
        parts = parts[:-1]
    in_json = kind in ("message", "message_any")
    any_chars = JSON_CHARS if in_json else ".*"
    one_char = r'(?:[^"\\]|\\.)' if in_json else "."
    out = []
    for p in parts:
        if isinstance(p, str):
            out.append(regex_escape(json_body(p) if in_json else p))
        elif p == T.SpecialChars.WILDCARD_MULTI:
            out.append(any_chars)
        elif p == T.SpecialChars.WILDCARD_SINGLE:
            out.append(one_char)
        else:
            raise Unsupported(f"string part {p!r}")
    body = "".join(out)
    cased = isinstance(value, T.SigmaCasedString)
    if in_json:
        # The prefix ends at the value's opening quote; "message_any" allows anything before the value.
        left = "" if kind == "message_any" else ("" if not lead else JSON_CHARS)
        right = JSON_CHARS if (trail or kind == "message_any") else '"'
        if kind == "message_any":
            return body, cased
        return left + body + right, cased
    dot = r"\.?" if kind == "trailing_dot" else ""
    return ("" if lead else "^") + body + ("" if trail else dot + "$"), cased


def field_ref(name):
    if re.fullmatch(r"[A-Za-z_@][A-Za-z0-9_.@]*", name):
        return name
    return "`" + name + "`"


class Insights:
    def __init__(self, target):
        self.t = TARGETS[target]
        self.dropped = set()

    def mapping(self, field):
        fields = self.t["fields"]
        if field is None:
            return ("keyword", "@message")
        if fields is None:
            return ("field", field)
        if field not in fields:
            raise Unsupported(f"field {field} is not in {self.t['log']}")
        return fields[field]

    def leaf(self, field, value):
        """[(group_key, regex_or_None, text)]: group_key lets ORs on one field merge into one regex."""
        kind, name = self.mapping(field)
        if isinstance(value, T.SigmaExpansion):
            return [x for v in value.values for x in self.leaf(field, v)]
        if isinstance(value, T.SigmaNull):
            if kind not in ("field", "trailing_dot"):
                raise Unsupported(f"null test on {field}")
            return [(None, None, f"not ispresent({field_ref(name)})")]
        if isinstance(value, (T.SigmaNumber, T.SigmaBool)):
            if kind not in ("field", "trailing_dot"):
                raise Unsupported(f"number test on {field}")
            literal = value.number if isinstance(value, T.SigmaNumber) else str(value.boolean).lower()
            return [(None, None, f"{field_ref(name)} = {literal}")]
        if isinstance(value, T.SigmaCIDRExpression):
            if kind != "field":
                raise Unsupported(f"CIDR test on {field}")
            return [(None, None, f'isIpInSubnet({field_ref(name)}, "{value.cidr}")')]
        if isinstance(value, T.SigmaRegularExpression):
            if kind in ("message", "message_any"):
                raise Unsupported(f"regex on {field}, which is inside a JSON array")
            flags = {f.name for f in value.flags}
            if flags - {"IGNORECASE"}:
                raise Unsupported(f"regex flags {flags}")
            rx = re.sub(r'(?<!\\)/', r'\\/', str(value.regexp))
            target = "@message" if kind == "keyword" else name
            return [((target, "IGNORECASE" not in flags), rx, None)]
        if isinstance(value, T.SigmaString):
            rx, cased = string_regex(value, kind)
            if kind in ("message", "message_any"):
                rx = name + rx
                target = "@message"
            elif kind == "keyword":
                target = "@message"
            else:
                target = name
            return [((target, cased), rx, None)]
        raise Unsupported(f"value type {type(value).__name__}")

    @staticmethod
    def render_group(key, regexes):
        target, cased = key
        alts = regexes[0] if len(regexes) == 1 else "(?:" + "|".join(regexes) + ")"
        return f"{field_ref(target)} like /{'' if cased else '(?i)'}{alts}/"

    def expr(self, node):
        if isinstance(node, C.ConditionFieldEqualsValueExpression):
            return self.or_parts(self.leaf(node.field, node.value))
        if isinstance(node, C.ConditionValueExpression):
            return self.or_parts(self.leaf(None, node.value))
        if isinstance(node, C.ConditionAND):
            return "(" + " and ".join(self.expr(a) for a in node.args) + ")"
        if isinstance(node, C.ConditionOR):
            parts, leaves = [], []
            for a in node.args:
                try:
                    if isinstance(a, (C.ConditionFieldEqualsValueExpression, C.ConditionValueExpression)):
                        leaves += self.leaf(getattr(a, "field", None), a.value)
                    else:
                        parts.append(self.expr(a))
                except Unsupported as exc:
                    self.dropped.add(str(exc))
            if leaves:
                parts.insert(0, self.or_parts(leaves))
            if not parts:
                raise Unsupported("; ".join(sorted(self.dropped)))
            return parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"
        if isinstance(node, C.ConditionNOT):
            # Logs Insights cannot compile "not field like /x/" without the parentheses.
            return "not (" + self.expr(node.args[0]) + ")"
        raise Unsupported(f"condition {type(node).__name__}")

    def or_parts(self, leaves):
        groups, order, plain = {}, [], []
        for key, rx, text in leaves:
            if key is None:
                plain.append(text)
            else:
                if key not in groups:
                    order.append(key)
                groups.setdefault(key, []).append(rx)
        parts = [self.render_group(k, groups[k]) for k in order] + plain
        return parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"


def insights_query(rule, target):
    q = Insights(target)
    conds = [q.expr(c.parsed) for c in rule.detection.parsed_condition]
    cond = conds[0] if len(conds) == 1 else "(" + " or ".join(conds) + ")"
    t = TARGETS[target]
    lines = [f"# Log: {t['log']}"]
    for note in sorted(q.dropped):
        lines.append(f"# Not covered here: {note}")
    if t.get("parse"):
        lines.append(f"parse @message {t['parse']}")
    lines.append(f"filter {cond}")
    # display, not fields: fields would redefine the fields parse creates, which Logs Insights rejects.
    lines.append("display @timestamp, @logStream, " + ", ".join(field_ref(f) for f in t["show"]) + ", @message")
    lines.append("sort @timestamp desc")
    lines.append("limit 1000")
    return _join(lines, 1 + len(q.dropped))


def _join(lines, n_comments):
    """Comment lines first, then the commands joined with pipes."""
    return "\n".join(lines[:n_comments] + [lines[n_comments]] + ["| " + l for l in lines[n_comments + 1:]])


# ---------------------------------------------------------------------------------------------------------
# Metric filter patterns (JSON). Case sensitive; "*" is the only wildcard; no regex used.

def mf_string(value, kind):
    parts = list(value.s)
    out = []
    for p in parts:
        if isinstance(p, str):
            if any(c in p for c in '"*\\'):
                raise Unsupported(f"value {p!r} has a character metric filters cannot match literally")
            out.append(p)
        elif p == T.SpecialChars.WILDCARD_MULTI:
            out.append("*")
        else:
            raise Unsupported("single-character wildcard in a metric filter")
    s = "".join(out)
    if kind == "trailing_dot" and not s.endswith("*"):
        s += "."
    return s


class MetricFilter:
    def __init__(self, target):
        self.t = TARGETS[target]

    def selector(self, field):
        if field is None:
            raise Unsupported("keyword search in a metric filter")
        fields = self.t["fields"]
        kind, name = ("field", field) if fields is None else fields.get(field, (None, None))
        if name is None:
            raise Unsupported(f"field {field} is not in {self.t['log']}")
        sel = "$." + ".".join(seg if re.fullmatch(r"[A-Za-z0-9_-]+", seg) else f"['{seg}']" for seg in name.split("."))
        return kind, sel

    def leaf(self, field, value, negate):
        kind, sel = self.selector(field)
        if isinstance(value, T.SigmaExpansion):
            items = [self.leaf(field, v, negate) for v in value.values]
            return "(" + (" && " if negate else " || ").join(items) + ")"
        op = "!=" if negate else "="
        if isinstance(value, T.SigmaNull):
            return f"{sel} EXISTS" if negate else f"({sel} NOT EXISTS || {sel} IS NULL)"
        if isinstance(value, T.SigmaNumber):
            return f"{sel} {op} {value.number}"
        if isinstance(value, T.SigmaBool):
            if negate:
                raise Unsupported("negated boolean in a metric filter")
            return f"{sel} IS {str(value.boolean).upper()}"
        if isinstance(value, T.SigmaString):
            return f'{sel} {op} "{mf_string(value, kind)}"'
        raise Unsupported(f"{type(value).__name__} in a metric filter")

    def expr(self, node, negate=False):
        if isinstance(node, C.ConditionFieldEqualsValueExpression):
            return self.leaf(node.field, node.value, negate)
        if isinstance(node, C.ConditionValueExpression):
            raise Unsupported("keyword search in a metric filter")
        if isinstance(node, C.ConditionNOT):
            return self.expr(node.args[0], not negate)
        if isinstance(node, (C.ConditionAND, C.ConditionOR)):
            is_and = isinstance(node, C.ConditionAND) != negate  # De Morgan
            return "(" + (" && " if is_and else " || ").join(self.expr(a, negate) for a in node.args) + ")"
        raise Unsupported(f"condition {type(node).__name__}")


def metric_filter(rule, target):
    m = MetricFilter(target)
    conds = [m.expr(c.parsed) for c in rule.detection.parsed_condition]
    body = conds[0] if len(conds) == 1 else "(" + " || ".join(conds) + ")"
    if body.startswith("(") and body.endswith(")") and _balanced(body[1:-1]):
        body = body[1:-1]
    pattern = "{ " + body + " }"
    if len(pattern) > METRIC_FILTER_MAX:
        raise Unsupported(f"pattern is {len(pattern)} characters, over CloudWatch's {METRIC_FILTER_MAX}")
    return pattern


def _balanced(s):
    depth = 0
    for ch in s:
        depth += ch == "("
        depth -= ch == ")"
        if depth < 0:
            return False
    return depth == 0


# ---------------------------------------------------------------------------------------------------------
# The backend interface tools/convert.py expects: Backend(processing_pipeline=<target>).convert(collection)

class _Backend:
    names = []

    def __init__(self, processing_pipeline=None):
        self.targets = [processing_pipeline] if processing_pipeline else self.names

    def rule(self, collection):
        rules = [r for r in collection.rules if not isinstance(r, SigmaCorrelationRule)]
        if len(rules) != 1 or len(collection.rules) != 1:
            raise Unsupported("correlation rules have no CloudWatch form")
        return rules[0]


class InsightsBackend(_Backend):
    names = BACKENDS["cloudwatch_insights"]

    def convert(self, collection):
        rule = self.rule(collection)
        return [insights_query(rule, target_for(rule, self.targets))]


class InsightsWafBackend(InsightsBackend):
    names = BACKENDS["cloudwatch_insights_waf"]


class MetricFilterBackend(_Backend):
    names = METRIC_FILTER_TARGETS

    def convert(self, collection):
        rule = self.rule(collection)
        target = target_for(rule, self.targets)
        return [f"# Log: {TARGETS[target]['log']}\n# Case sensitive, as every metric filter is.\n{metric_filter(rule, target)}"]
