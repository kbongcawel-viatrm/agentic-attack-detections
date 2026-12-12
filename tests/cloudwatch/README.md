# CloudWatch tests

```bash
python3 tools/convert.py
python3 tests/cloudwatch/run_tests.py            # offline, as CI runs it
python3 tests/cloudwatch/run_tests.py --live     # also in AWS
```

The test events are the Sigma fixtures in [`tests/sigma/fixtures`](../sigma/fixtures), for every rule that has a CloudWatch query or metric filter. Each event is written as the log looks in CloudWatch Logs: a CloudTrail record, a Route 53 Resolver query log record (the name with its trailing dot), an Apache combined access log line, or an AWS WAF log record with the headers in an array. Fields that log does not carry are left out.

What a query must return is decided by Sigma: the rule is evaluated on the fields that log carries, so a query fails only when it disagrees with Sigma about what the log shows. Metric filters are always case sensitive, so for them Sigma is evaluated case sensitively too.

**Offline**, the generated queries and patterns are parsed and run by a small evaluator of the parts of the Logs Insights and filter pattern languages that `tools/cloudwatch.py` writes. Every generated file must parse, fixtures or not.

**Live** (`--live`), the same events go to a new log group, `/agentic-attack-detections/test-<random>`, every query runs through Logs Insights and every pattern through `TestMetricFilter`, and the results must agree with Sigma. The log group is deleted at the end (`--keep` keeps it). It uses the default AWS credentials and `--region` (default `us-east-1`), and needs `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents`, `logs:StartQuery`, `logs:GetQueryResults`, `logs:TestMetricFilter` and `logs:DeleteLogGroup`. A run takes a few minutes: for some minutes after ingestion Logs Insights can return nothing for a filter on a field, most often one that `parse` creates, so queries that disagree are run again, once a minute for up to ten minutes, before they count as failures.
