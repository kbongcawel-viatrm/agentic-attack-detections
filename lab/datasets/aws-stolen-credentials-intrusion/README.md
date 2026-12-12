# AWS intrusion with stolen access keys: anonymised CloudTrail sample

4,950 CloudTrail management events from one AWS account during a real intrusion, with the attacker's activity and the ordinary activity around it. Every event carries a `label`, so a rule run over the file
shows both what it catches and what it fires on that it should not. The AWS rules in
[`general/sigma/cloud/aws/`](../../../general/sigma/cloud/aws) and [`general/sigma/correlations/`](../../../general/sigma/correlations)
that came from this intrusion are checked against it.

```bash
python3 lab/datasets/aws-stolen-credentials-intrusion/replay.py       # hits per rule, split by label
python3 lab/datasets/aws-stolen-credentials-intrusion/replay.py -v    # and the first five events each rule matched
```

`replay.py` flattens each event to the dotted field names the rules use, runs every AWS CloudTrail Sigma rule in the
repository through the CI evaluator in [`tests/sigma/run_tests.py`](../../../tests/sigma/run_tests.py), and evaluates the
`value_count` and `event_count` correlations over a sliding window per group.

## What happened

The attacker had several long-lived IAM user access keys and used them from a handful of hosts outside AWS. They:

- checked each key with `GetCallerIdentity` and mapped its permissions with `SimulatePrincipalPolicy`,
  `GetAccountAuthorizationDetails` and `List*Policies`;
- tried `AssumeRole` against every role name they found (hundreds of refusals), and assumed `OrganizationAccountAccessRole`
  where it worked;
- read EC2 user data from instance after instance, which held credentials;
- ran commands on instances with SSM `SendCommand`, took the instance role credentials, and used them from their own
  hosts (the `role-01`, `role-03`, `role-14` and `role-15` sessions named after an instance id but coming from outside AWS);
- read SSM parameters with decryption and Secrets Manager secrets in bulk;
- opened security groups to the internet, launched instances, pushed SSH keys with EC2 Instance Connect, attached instance
  profiles, changed user data, restored database snapshots, loosened S3 access and created SNS subscriptions;
- read CloudTrail and log groups to see what was being recorded;
- later ran the same recon from inside the network: commands sent through SSM made the servers call AWS with their
  own old `aws-cli` (1.9.1, 1.14.9, 1.18.107) and their own roles and keys, so the calls came from the account's NAT
  and server addresses (`192.0.2.N`, `10.99.N.N`) instead of the attacker's.

The SSM commands carry the operator's own labels in `requestParameters.comment` (`pentest i<number>`,
`i<number> readonly inspection`). Those labels are kept; every other comment is dropped.

## Labels

| `label` | Events | What it is |
|---|---:|---|
| `attacker` | 3,765 | Calls made with stolen keys or stolen instance role credentials, from the attacker's addresses, and 242 recon calls the attacker made from the servers themselves |
| `staff` | 891 | Staff signed in through SSO (`role-99`): the days of the intrusion, and a whole normal working day. Also 3 `ListBuckets` calls by a backup job that uses the same old `aws-cli` on one of the same servers |
| `aws_service` | 243 | AWS services and the account's own automation (Security Hub, Access Analyzer, Resource Explorer, `role-04` and others); sampled at 30% |
| `responder` | 45 | The incident responders reading logs and running SSM commands during the response |
| `attacker_resource` | 6 | Instances the attacker launched, writing their own CloudWatch logs |

The attacker's read-only calls that no rule looks at are sampled to keep the file small: 8% of them, and 0.5% of
`GetCommandInvocation`. Every refused call, every write and every read of user data, parameters, secrets or logs is kept.

## Replay result

```
rule                                                                            hits  by label
behaviors/sigma/cloud/aws/aws_cloudtrail_access_denied.yml                      1393  {'attacker': 1390, 'staff': 3}
behaviors/sigma/cloud/aws/aws_cloudtrail_dryrun_events.yml                        22  {'attacker': 22}
general/sigma/cloud/aws/aws_ec2_instance_connect_key_pushed.yml                   12  {'attacker': 12}
general/sigma/cloud/aws/aws_ec2_instance_profile_attached_by_key_or_instance_role.yml     3  {'attacker': 3}
general/sigma/cloud/aws/aws_ec2_network_exposure_by_key_or_instance_role.yml      22  {'attacker': 22}
general/sigma/cloud/aws/aws_ec2_user_data_modified.yml                             7  {'attacker': 7}
general/sigma/cloud/aws/aws_ec2_user_data_or_console_read_by_key_or_instance_role.yml   146  {'attacker': 146}
general/sigma/cloud/aws/aws_iam_permission_mapping_by_key_or_instance_role.yml   192  {'attacker': 192}
general/sigma/cloud/aws/aws_iam_persistence_by_key_or_instance_role.yml            5  {'attacker': 5}
general/sigma/cloud/aws/aws_rds_snapshot_restored_shared_or_public.yml             8  {'attacker': 8}
general/sigma/cloud/aws/aws_s3_access_control_loosened.yml                         2  {'attacker': 2}
general/sigma/cloud/aws/aws_secretsmanager_secret_read_by_key_or_instance_role.yml   114  {'attacker': 114}
general/sigma/cloud/aws/aws_security_logs_read_by_key_or_instance_role.yml        68  {'attacker': 32, 'responder': 36}
general/sigma/cloud/aws/aws_snapshot_or_table_export_by_key_or_instance_role.yml     4  {'attacker': 4}
general/sigma/cloud/aws/aws_sns_topic_or_subscription_by_key_or_instance_role.yml     3  {'attacker': 3}
general/sigma/cloud/aws/aws_ssm_command_labelled_as_pentest.yml                  371  {'attacker': 371}
general/sigma/cloud/aws/aws_ssm_command_or_session_by_key_or_instance_role.yml   454  {'attacker': 451, 'responder': 3}
general/sigma/cloud/aws/aws_ssm_parameter_decrypted_by_access_key.yml             81  {'attacker': 81}
general/sigma/cloud/aws/aws_sts_assume_role_denied.yml                           255  {'attacker': 255}
general/sigma/cloud/aws/aws_sts_organization_admin_role_assumed.yml              319  {'attacker': 319}
general/sigma/cloud/aws/aws_sts_session_or_signin_token_from_key.yml               4  {'attacker': 4}

correlation                                                                    groups  labels in firing windows
behaviors/sigma/correlations/aws_access_denied_sweep.yml                           15  {'attacker': 311}
behaviors/sigma/correlations/aws_dryrun_burst.yml                                   0  {}
general/sigma/correlations/aws_assume_role_spray.yml                                3  {'attacker': 9}
general/sigma/correlations/aws_ec2_user_data_harvest.yml                            2  {'attacker': 6}
general/sigma/correlations/aws_secretsmanager_harvest.yml                           2  {'attacker': 6}
general/sigma/correlations/aws_ssm_parameter_harvest.yml                            2  {'attacker': 10}
```

Every rule from this intrusion fires on the attacker and on nothing from staff or AWS services. The 3 staff hits on the older access-denied rule are the backup job being refused. Two fire on the responders:
reading log groups and running SSM commands with an access key is what a responder does too, and those two rules say so in
their false positives. `aws_dryrun_burst` stays quiet because the attacker sent only 19 DryRun calls, spread over days.

## How it was anonymised

Each field is kept only if it is on a list; anything else is dropped. What is kept is rewritten:

- **Regions** are swapped for other regions, consistently: the account's home region appears as `us-west-2`.
- **Accounts**: the account is `111122223333`; other accounts are `1000000000NN`.
- **Addresses**: the attacker's addresses are `203.0.113.N`, the account's own public addresses `192.0.2.N`, every other
  public address `198.51.100.N` (all three are documentation ranges, RFC 5737), and private addresses `10.99.N.N`.
- **Names**: IAM users are `iam-user-NN`, roles `role-NN`, people `person-NN@example.com`, and buckets, secrets,
  parameters, functions, tables, databases and the rest `<kind>-NN`. Names the attacker chose keep their `pentest-` prefix.
  Names AWS gives every account (`OrganizationAccountAccessRole`, `AWSServiceRoleFor*`, `aws:ec2-instance`) are kept, and the
  SSO role is `AWSReservedSSO_Admin`.
- **Identifiers**: instance, volume, snapshot, security group and other resource ids, access key ids, principal ids and
  event ids are replaced with keyed hashes. The key was random and was thrown away, so the hashes cannot be reversed or
  matched to anything outside this file. The same value always maps to the same replacement inside the file.
- **Error messages** are rebuilt from their parts (who, which action, which resource, why) with the names replaced; any other
  message is `redacted`.
- **User agents** are kept for known SDKs, the CLI and browsers, with session, application and environment tokens removed;
  any other user agent is `redacted-user-agent`.
- **Times** are shifted by a whole number of weeks, so the day of the week and the time of day are unchanged.
- **Request parameters** keep only the keys the rules use, with values rewritten as above.

Response elements, additional event data, TLS details, request ids, VPC endpoint ids and session tags are not included.
