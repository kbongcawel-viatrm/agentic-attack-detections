# Amazon CloudWatch Logs

The Sigma rules for the logs AWS customers keep in CloudWatch Logs, converted to CloudWatch's own query languages:

| Log in CloudWatch Logs | Rules | Logs Insights queries | Metric filters and alarms |
|---|---|---|---|
| CloudTrail (the log group a trail delivers to) | CloudTrail rules | [`generated/cloudwatch_insights/`](../../generated/cloudwatch_insights) | [`generated/cloudwatch_metric_filter/`](../../generated/cloudwatch_metric_filter) |
| Route 53 Resolver query logs | DNS rules | [`generated/cloudwatch_insights/`](../../generated/cloudwatch_insights) | [`generated/cloudwatch_metric_filter/`](../../generated/cloudwatch_metric_filter), where the pattern fits in 1,024 characters |
| Apache or nginx access logs that the CloudWatch agent ships from EC2, ECS or EKS (combined or common format) | web server rules | [`generated/cloudwatch_insights/`](../../generated/cloudwatch_insights) | none: the fields have to be parsed out of the line first |
| AWS WAF logs (`aws-waf-logs-*`) | web server rules | [`generated/cloudwatch_insights_waf/`](../../generated/cloudwatch_insights_waf) | none |

[`generated/SUMMARY.md`](../../generated/SUMMARY.md) lists which rule converted to which log. Rules for process, file and outbound proxy events have no CloudWatch form: AWS has no native log of them. Send those logs to a SIEM this repository covers.

## Deploy

[`agentic-attack-detections.json`](agentic-attack-detections.json) is one CloudFormation template that creates:

- **A saved Logs Insights query for every hunt**, in the console under Logs Insights > Saved queries, in a folder per framework (`agentic-attack-detections/<framework>/<rule title>`). Run them over the time range you want to hunt.
- **A metric filter for every CloudTrail and Route 53 Resolver rule** that has a pattern, counting matching events in the `AgenticAttackDetections` namespace.
- **An alarm on each of those metrics whose rule is medium, high or critical.** It goes into alarm when one event matches in five minutes, and notifies the SNS topic you name.

Give it the name of each log group you have. Leave the others empty: their metric filters and alarms are not created, and their saved queries are created with no log group selected.

The template is larger than the 51,200 bytes CloudFormation takes inline, so deploy it from the console (Create stack > Upload a template file, which stores it in S3 for you) or from S3:

```bash
aws s3 cp deploy/cloudwatch/agentic-attack-detections.json s3://YOUR-BUCKET/
aws cloudformation create-stack --stack-name agentic-attack-detections \
  --template-url https://YOUR-BUCKET.s3.amazonaws.com/agentic-attack-detections.json \
  --parameters ParameterKey=CloudTrailLogGroup,ParameterValue=aws-cloudtrail-logs-123456789012 \
               ParameterKey=ResolverLogGroup,ParameterValue=/aws/route53resolver/queries \
               ParameterKey=AlarmTopicArn,ParameterValue=arn:aws:sns:us-east-1:123456789012:security-alerts
```

Each region needs its own stack, in the region of its log groups. Metric filters only see events that arrive after they are created; run the saved queries to look back.

## Using one query on its own

Each file under `generated/cloudwatch_insights*/` is a complete query: paste it into Logs Insights and pick the log group. The lines starting with `#` are comments that Logs Insights accepts. A metric filter file holds the pattern on its last line, for `aws logs put-metric-filter --filter-pattern` or the console.

## What to know

- **Case.** Logs Insights queries ignore case, as Sigma does. Metric filter patterns are always case sensitive, so they match the values as the rule writes them. That suits CloudTrail's fixed event names and error codes; a user agent or domain in another case only shows up in the Logs Insights query.
- **Route 53 Resolver names end with a dot** (`example.com.`). The queries and patterns allow for it.
- **Access logs** are parsed with a regex for the Apache and nginx combined format (`parse @message ...`, the first command of each query). If your format differs, change that line; the field names after it (`cs_uri_stem`, `cs_uri_query`, `cs_user_agent` and so on) stay the same. Access logs carry no Host or other request headers, so a rule branch on those is left out and named in a `# Not covered here` comment at the top of the query.
- **AWS WAF logs** keep request headers in an array of name and value pairs, so the queries match the user agent, referer and host in the raw JSON of the event.
- **Fresh events.** For a few minutes after events arrive, Logs Insights can return nothing for a filter on a field, most often one that `parse` creates (the access log queries). Older events are not affected. The alarms do not depend on it.
- Logs Insights charges by the data a query scans. Run the hunts over the log group and time range you need.

## Tests

[`tests/cloudwatch/run_tests.py`](../../tests/cloudwatch) writes the Sigma test events as each log looks in CloudWatch Logs and checks every query and pattern returns what Sigma says it should. CI runs it offline. With `--live` it runs the same events through Logs Insights and `TestMetricFilter` in an AWS account.
