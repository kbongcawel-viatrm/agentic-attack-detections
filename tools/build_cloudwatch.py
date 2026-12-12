#!/usr/bin/env python3
"""Build the CloudWatch CloudFormation template from the generated CloudWatch queries and metric filters.

    python3 tools/convert.py            # writes generated/cloudwatch_*/
    python3 tools/build_cloudwatch.py   # writes deploy/cloudwatch/agentic-attack-detections.json
    python3 tools/build_cloudwatch.py --check   # fails if the committed template is out of date

The template creates:
- one saved Logs Insights query (AWS::Logs::QueryDefinition) per generated query, in a folder per framework,
  pointed at the log group you name for that log, so the hunts are one click away in the console;
- one metric filter per CloudTrail and Route 53 Resolver rule that has a pattern, on the log group you name;
- one alarm per metric filter whose rule is medium, high or critical, sent to the SNS topic you name.

Every log group parameter is optional: leave it empty and the metric filters and alarms for that log are not
created, and its saved queries are created without a log group.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
GEN = ROOT / "generated"
OUT = ROOT / "deploy" / "cloudwatch" / "agentic-attack-detections.json"
SIGMA_DIRS = sorted(ROOT.glob("frameworks/*/sigma")) + [ROOT / "behaviors" / "sigma", ROOT / "general" / "sigma"]

PARAMS = {
    "cloudtrail": ("CloudTrailLogGroup", "Log group your CloudTrail trail delivers to"),
    "route53_resolver": ("ResolverLogGroup", "Log group of your Route 53 Resolver query logging configuration"),
    "access_log": ("AccessLogGroup", "Log group the CloudWatch agent ships Apache or nginx access logs to (combined format)"),
    "aws_waf": ("WafLogGroup", "Log group of your AWS WAF web ACL logging (aws-waf-logs-*)"),
}
ALARM_LEVELS = {"medium", "high", "critical"}


def rule_meta(rel):
    """level and title of the Sigma rule behind generated/<backend>/<rel>.txt."""
    top, rest = rel.split("/", 1)
    base = ROOT / ("frameworks/" + top if (ROOT / "frameworks" / top).is_dir() else top) / "sigma" / rest
    doc = next(d for d in yaml.safe_load_all(base.with_suffix(".yml").read_text(encoding="utf-8")) if d and "detection" in d)
    return doc.get("level", "medium"), doc["title"], doc["id"]


def logical_id(prefix, rel):
    words = re.split(r"[^A-Za-z0-9]+", rel)
    return prefix + "".join(w[:1].upper() + w[1:] for w in words if w)


def read(backend):
    for path in sorted((GEN / backend).rglob("*.txt")):
        text = path.read_text(encoding="utf-8")
        target = re.search(r"pipeline (\S+)", text).group(1)
        body = "\n".join(l for l in text.splitlines()[2:])  # drop the title and Sigma id lines convert.py adds
        yield path.relative_to(GEN / backend).with_suffix("").as_posix(), target, body


def build():
    params = {
        name: {"Type": "String", "Default": "", "Description": desc + ". Leave empty if you do not have it."}
        for name, desc in PARAMS.values()}
    params["AlarmTopicArn"] = {"Type": "String", "Default": "",
                               "Description": "SNS topic the alarms notify. Leave empty for alarms with no action."}
    params["MetricNamespace"] = {"Type": "String", "Default": "AgenticAttackDetections",
                                 "Description": "CloudWatch namespace of the metric filter metrics."}
    conditions = {f"Has{name}": {"Fn::Not": [{"Fn::Equals": [{"Ref": name}, ""]}]} for name, _ in PARAMS.values()}
    conditions["HasAlarmTopic"] = {"Fn::Not": [{"Fn::Equals": [{"Ref": "AlarmTopicArn"}, ""]}]}
    resources = {}

    for backend, prefix in (("cloudwatch_insights", "Query"), ("cloudwatch_insights_waf", "WafQuery")):
        for rel, target, body in read(backend):
            level, title, _ = rule_meta(rel)
            param = PARAMS[target][0]
            folder = rel.split("/")[0]
            suffix = " (WAF)" if backend.endswith("_waf") else ""
            resources[logical_id(prefix, rel)] = {
                "Type": "AWS::Logs::QueryDefinition",
                "Properties": {
                    "Name": f"agentic-attack-detections/{folder}/{title}{suffix}"[:255],
                    "QueryString": body,
                    "LogGroupNames": {"Fn::If": [f"Has{param}", [{"Ref": param}], {"Ref": "AWS::NoValue"}]},
                }}

    for rel, target, body in read("cloudwatch_metric_filter"):
        level, title, rule_id = rule_meta(rel)
        param = PARAMS[target][0]
        pattern = "\n".join(l for l in body.splitlines() if not l.startswith("#")).strip()
        metric = re.sub(r"[^A-Za-z0-9_.-]+", "-", rel)
        resources[logical_id("Filter", rel)] = {
            "Type": "AWS::Logs::MetricFilter",
            "Condition": f"Has{param}",
            "Properties": {
                "FilterName": f"agentic-attack-detections-{metric}"[:512],
                "LogGroupName": {"Ref": param},
                "FilterPattern": pattern,
                "MetricTransformations": [{"MetricName": metric, "MetricNamespace": {"Ref": "MetricNamespace"},
                                           "MetricValue": "1", "Unit": "Count"}],
            }}
        if level in ALARM_LEVELS:
            resources[logical_id("Alarm", rel)] = {
                "Type": "AWS::CloudWatch::Alarm",
                "Condition": f"Has{param}",
                "DependsOn": logical_id("Filter", rel),
                "Properties": {
                    "AlarmName": f"agentic-attack-detections {rel.split('/')[0]}: {title}"[:255],
                    "AlarmDescription": f"{title} (Sigma {rule_id}, level {level}). Query: agentic-attack-detections/{rel.split('/')[0]}/{title} in Logs Insights.",
                    "Namespace": {"Ref": "MetricNamespace"},
                    "MetricName": metric,
                    "Statistic": "Sum",
                    "Period": 300,
                    "EvaluationPeriods": 1,
                    "Threshold": 1,
                    "ComparisonOperator": "GreaterThanOrEqualToThreshold",
                    "TreatMissingData": "notBreaching",
                    "AlarmActions": {"Fn::If": ["HasAlarmTopic", [{"Ref": "AlarmTopicArn"}], {"Ref": "AWS::NoValue"}]},
                }}

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "agentic-attack-detections for Amazon CloudWatch Logs: saved Logs Insights hunts, metric filters "
                       "and alarms. Built by tools/build_cloudwatch.py from generated/cloudwatch_*.",
        "Metadata": {"AWS::CloudFormation::Interface": {"ParameterGroups": [
            {"Label": {"default": "Log groups (leave empty for logs you do not keep in CloudWatch)"},
             "Parameters": [p for p, _ in PARAMS.values()]},
            {"Label": {"default": "Alarms"}, "Parameters": ["AlarmTopicArn", "MetricNamespace"]}]}},
        "Parameters": params,
        "Conditions": conditions,
        "Resources": resources,
    }
    return json.dumps(template, indent=1, ensure_ascii=False) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if the committed template is out of date")
    args = ap.parse_args()
    text = build()
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.relative_to(ROOT)} is out of date: run python3 tools/build_cloudwatch.py")
            return 1
        print(f"{OUT.relative_to(ROOT)} is up to date")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    t = json.loads(text)["Resources"]
    kinds = {}
    for r in t.values():
        kinds[r["Type"]] = kinds.get(r["Type"], 0) + 1
    print(f"wrote {OUT.relative_to(ROOT)}: " + ", ".join(f"{v} {k}" for k, v in sorted(kinds.items())) + f", {len(text)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
