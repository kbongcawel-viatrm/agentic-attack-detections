#!/usr/bin/env python3
"""Decoys for Microsoft Entra ID, Microsoft 365, Azure and AWS: roll a set that is unique to you, plant it, remove it.

    python3 decoy.py roll --learn                       # propose a set that fits your tenant's naming; changes nothing
    python3 decoy.py plant -w <workspace> -g <rg>       # create it, fill the watchlist, deploy the Sentinel rules
    python3 decoy.py plant --event-hub <ns>/<hub>      # for Splunk or Elastic: decoy logs to the hub they read, no Sentinel
    python3 decoy.py remove -w <workspace> -g <rg>      # delete everything the plant step created
    python3 decoy.py export --splunk decoy_assets.csv --elastic decoy-assets.ndjson   # the same list for Splunk and Elastic
    python3 decoy.py export --elastalert rules/         # ElastAlert rules for OpenSearch, with the decoys filled in
    python3 decoy.py pools > pools.json                 # the word pools, to edit and pass back with --pools

What a set holds:
    honey user        a disabled Entra account that nothing uses. Any sign-in attempt on it is an alert.
    honey application an app registration with a real client secret and no permissions. Any sign-in as it is an alert.
    honey document    a credentials sheet (xlsx, csv or txt) that holds both. You upload it to SharePoint or OneDrive;
                      any open or download is an alert, and so is any use of what is written in it.
    honey AWS key     with --aws-keys 1: an IAM user in your own AWS account with an access key and a policy that
                      denies everything. Any call with the key, even sts get-caller-identity, is in CloudTrail.
    decoy files       with --files 2: .env, AWS credentials, terraform.tfvars or appsettings.json files that hold the
                      honey application secret, the vault address and the AWS key, for you to leave on hosts and in
                      repositories. Give each file its own AWS key and the bite tells you which file leaked.
    decoy key vault   with --vaults 1: a Key Vault in a resource group of its own, holding made-up secrets, logged to
                      the workspace. The honey application can read it, so a stolen secret leads there. Any request to
                      the vault is an alert.
    decoy SQL server  with --sql 1: an Azure SQL server in a resource group of its own, audited to the workspace and
                      reachable from anywhere, whose real admin password is thrown away. The vault, documents and files
                      hold a login and password for it that do not work, so every try is a failed login. Any login
                      attempt on it is an alert.
    canary secret     with --canary-vaults kv-a,kv-b: one bait secret written into each of your own, real vaults,
                      named like their other secrets. It leads to the decoy SQL server or storage when the set has one.
                      Your applications never ask for it by name, so any read of it is an alert.
    decoy storage     with --storage 1: a storage account in a resource group of its own, with a terraform state file,
                      an export or a .env in its containers, logged to the workspace. Its account key is in the decoy
                      vault and the honey documents, and the honey application can read its blobs. Any blob request,
                      and any listing of its keys, is an alert.

Nothing here is fixed: names, job titles, file names, file contents and document dates come from word pools and a
seed, and --learn copies the naming pattern of your own users and, for a decoy vault, of your resource groups and vaults. The Sentinel rules match the DECOY_ASSETS watchlist
that the plant step fills, so no rule depends on a name.

Runs in Azure Cloud Shell as it is: Python standard library and the `az` command. It acts under your own sign-in and
sends nothing anywhere else. You need to be able to create users and app registrations in Entra ID, and to write
watchlists and analytics rules in the Microsoft Sentinel workspace.
"""
import argparse
import collections
import csv
import datetime as dt
import io
import json
import os
import random
import re
import secrets
import string
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

RAW = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main"
GRAPH = "https://graph.microsoft.com/v1.0"
ARM = "https://management.azure.com"
API_SI = "2024-03-01"
WATCHLIST = "DECOY_ASSETS"
SECRET_FLAGS = ("--value", "--data", "--admin-password")
COLUMNS = ["Key", "Kind", "DecoyId", "ChainId", "DisplayName", "PlantedOn", "PlantedBy"]

POOLS = {
    "first_names": ["Aisha", "Andre", "Bianca", "Callum", "Chen", "Daniela", "Dmitri", "Elena", "Farid", "Grace",
                    "Hannah", "Imran", "Jonas", "Kavita", "Liam", "Marta", "Nikhil", "Olivia", "Pedro", "Rachel",
                    "Samir", "Tessa", "Victor", "Wei", "Yusuf", "Zoe"],
    "last_names": ["Abbott", "Barros", "Chaudhry", "Dalton", "Eriksen", "Fischer", "Garland", "Hoang", "Iyer",
                   "Jansen", "Kowalski", "Lindgren", "Moretti", "Nakamura", "Okafor", "Petrov", "Quinn", "Ramos",
                   "Sandhu", "Thackeray", "Underwood", "Vasquez", "Whitfield", "Yilmaz", "Zimmer"],
    "service_prefixes": ["svc-", "svc_", "svc.", "sa-", "srv-"],
    "service_roles": ["backup", "sqlreport", "deploy", "monitoring", "patching", "scanner", "sync", "archive", "etl",
                      "print", "vault", "automation", "sharepoint", "intune", "jenkins", "ansible", "scheduler",
                      "dataload", "export", "relay"],
    "service_suffixes": ["", "", "", "-admin", "-prod", "01", "02", "-svc", "-ops"],
    "job_titles": ["Infrastructure Engineer", "Systems Administrator", "Cloud Engineer", "Database Administrator",
                   "IT Operations Analyst", "Platform Engineer", "Network Engineer", "DevOps Engineer"],
    "departments": ["IT", "Infrastructure", "Cloud Operations", "Platform", "Technology", "IT Operations"],
    "environments": ["prod", "prd", "production", "shared", "core"],
    "app_names": ["Terraform Deploy {Env}", "sp-cicd-{env}", "Backup Automation", "GitLab Runner {Env}",
                  "ansible-automation-{env}", "Monitoring Exporter", "Jenkins Azure Agent", "sp-dataplatform-{env}",
                  "Log Shipping {Env}", "Patch Orchestrator", "sp-infra-deploy-{env}", "Storage Sync {Env}",
                  "Automation Runbooks", "sp-devops-{env}"],
    "secret_names": ["ci", "deploy", "automation", "rotation-{year}", "pipeline", "terraform", "runner", "{mon}{yy}"],
    "password_words": ["Harbor", "Quartz", "Maple", "Falcon", "Granite", "Juniper", "Copper", "Meridian", "Saffron",
                       "Tundra", "Velvet", "Cobalt", "Lantern", "Orchid", "Summit", "Thistle"],
    "document_names": ["Service Accounts {year}", "IT Admin Credentials", "Break Glass Accounts",
                       "Infra passwords {env}", "svc accounts - {dept}", "Azure SPNs and secrets",
                       "admin logins backup", "Credentials handover {initials}", "Passwords - {dept}",
                       "Server and service logins", "Automation accounts {year}", "DR runbook credentials"],
    "document_suffixes": ["", "", " v2", " (old)", "_FINAL", " - copy", " {mon}{yy}", "_{initials}"],
    "document_formats": ["xlsx", "xlsx", "xlsx", "csv", "txt"],
    "filler_systems": ["vcenter01", "fw-mgmt", "nas-backup", "sql-rpt-02", "jumpbox", "idrac-esx03", "backup console",
                       "core switch", "print server", "wifi controller", "ups-mgmt", "nvr-01", "dc02 (DSRM)",
                       "confluence (local admin)", "old file server", "san-mgmt"],
    "filler_users": ["administrator", "root", "admin", "sa", "backup", "svc-monitor", "netadmin", "sysadmin"],
    "notes": ["service account", "used by the scheduler", "rotated {mon} {year}", "shared with the infra team",
              "do not change without telling ops", "break glass only", "legacy, still needed", ""],
}

POOLS.update({
    "workloads": ["payments", "billing", "erp", "crm", "reporting", "dataplatform", "integration", "identity", "backup",
                  "hr", "finance", "analytics", "orders", "inventory", "portal", "api", "etl", "warehouse", "logistics",
                  "customer", "pricing", "docs", "intranet", "archive"],
    "vault_secrets": [["sql-{workload}-connection", "sql"], ["{workload}-db-password", "password"],
                      ["storage-{workload}-key", "storage"], ["{workload}-storage-connection", "storage"],
                      ["servicebus-{workload}", "servicebus"], ["{workload}-api-key", "apikey"],
                      ["{workload}-client-secret", "token"], ["smtp-relay-password", "password"],
                      ["jenkins-admin-password", "password"], ["{workload}-signing-key", "token"],
                      ["sql-admin-password", "password"], ["{workload}-webhook-secret", "token"]],
})

POOLS.update({
    "aws_user_names": ["svc-{workload}-s3", "{workload}-deployer", "terraform-{env}", "ci-{workload}", "backup-{env}",
                       "jenkins-{env}", "{workload}-etl", "s3-sync-{env}", "{workload}-reporting", "gitlab-runner-{env}"],
    "aws_profiles": ["default", "{env}", "{workload}-{env}", "deploy", "{workload}"],
    "file_kinds": ["dotenv", "dotenv", "aws_credentials", "tfvars", "appsettings"],
    "dotenv_names": [".env", ".env", ".env.production", ".env.local", ".env.{env}"],
    "tfvars_names": ["terraform.tfvars", "{env}.auto.tfvars", "secrets.auto.tfvars"],
    "appsettings_names": ["appsettings.Production.json", "appsettings.json", "appsettings.{Env}.json"],
})

POOLS.update({
    "storage_containers": [["tfstate", "tfstate"], ["terraform", "tfstate"], ["backups", "export"], ["db-exports", "export"],
                           ["exports", "export"], ["config", "dotenv"], ["deploy", "dotenv"], ["sql-backups", "export"]],
    "tfstate_names": ["{workload}/{env}.tfstate", "terraform.tfstate", "{env}/terraform.tfstate", "{workload}.tfstate"],
    "export_names": ["{workload}_users_{yyyymm}.csv", "{workload}-export-{yyyymm}.csv", "accounts_{yyyymm}.csv",
                     "{workload}_dump_{yyyymm}.csv"],
    "config_names": [".env", ".env.production", "{workload}.env", "{env}.env"],
    "sql_logins": ["{workload}_app", "{workload}_svc", "svc_{workload}", "{workload}_rw", "app_{workload}", "{workload}user"],
    "sql_admins": ["sqladmin", "dbadmin", "{workload}admin", "azuresql", "sqladm"],
    "canary_secrets": [["sql-admin-password-old", "sql"], ["{workload}-sql-connection-legacy", "sql"], ["breakglass-admin", "password"],
                       ["{workload}-sa-password", "sql"], ["storage-{workload}-key-backup", "storage"], ["legacy-svc-password", "password"],
                       ["{workload}-db-admin", "sql"], ["{workload}-storage-connection-old", "storage"], ["domain-admin-backup", "password"]],
})

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


# ---------- az ----------

class Az:
    """Runs `az`. With dry=True nothing runs: commands are printed and writes return made-up ids."""

    def __init__(self, dry=False):
        self.dry = dry

    def _run(self, args):
        try:
            p = subprocess.run(["az", *args], capture_output=True, text=True)
        except FileNotFoundError:
            sys.exit("The az command was not found. Run this in Azure Cloud Shell, or install the Azure CLI and run `az login`.")
        return p.returncode, p.stdout.strip(), p.stderr.strip()

    def rest(self, method, url, body=None, fake=None, ok_missing=False, tolerate=None):
        args = ["rest", "--method", method, "--url", url]
        if body is not None:
            args += ["--body", json.dumps(body), "--headers", "Content-Type=application/json"]
        if self.dry:
            shown = json.dumps(body) if body is not None else ""
            shown = re.sub(r'("(?:password|rawContent)": ")[^"]*', r"\1…", shown)
            print(f"  would run: az rest --method {method} --url {url}" + (f" --body {shown[:160]}" if shown else ""))
            return fake
        code, out, err = self._run(args)
        if code != 0:
            if ok_missing and re.search(r"Not ?Found|ResourceNotFound|does not exist|404", err, re.I):
                return None
            if tolerate and re.search(tolerate, err, re.I):
                return None
            sys.exit(f"az rest {method} {url} failed:\n{err}")
        return json.loads(out) if out else {}

    def cli(self, args, fake=None, tolerate=None):
        if self.dry:
            # Secrets go as --flag=value, so a value that starts with a dash is not read as an option.
            shown = [f"{a.split('=', 1)[0]} …" if a.split("=", 1)[0] in SECRET_FLAGS and "=" in a else a for a in args]
            print("  would run: az " + " ".join(shown))
            return fake
        code, out, err = self._run(args)
        if code != 0:
            if tolerate and re.search(tolerate, err, re.I):
                return None
            sys.exit(f"az {' '.join(args[:3])} failed:\n{err}")
        return json.loads(out) if out.startswith(("{", "[")) else out


class Aws:
    """The aws command, for honey AWS keys. Used only when the set holds one."""
    def __init__(self, dry):
        self.dry = dry

    def run(self, args, fake=None, tolerate=None):
        if self.dry:
            print("  would run: aws " + " ".join(args))
            return fake
        try:
            p = subprocess.run(["aws", *args, "--output", "json"], capture_output=True, text=True)
        except FileNotFoundError:
            sys.exit("The aws command was not found. A honey AWS key needs the AWS CLI signed in to your AWS account "
                     "(in Azure Cloud Shell: pip install --user awscli, then aws configure).")
        if p.returncode != 0:
            if tolerate and re.search(tolerate, p.stderr, re.I):
                return None
            sys.exit(f"aws {' '.join(args[:2])} failed:\n{p.stderr.strip()}")
        return json.loads(p.stdout) if p.stdout.strip() else {}


DENY_ALL = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})


# ---------- learning the tenant's naming ----------

def learn(az):
    """Read up to 300 users and return {domain, pattern, service_prefix, taken}. Reads only names; changes nothing."""
    data = az.rest("GET", f"{GRAPH}/users?$select=userPrincipalName,displayName,accountEnabled&$top=300")
    users = (data or {}).get("value", [])
    domains, patterns, prefixes, taken = collections.Counter(), collections.Counter(), collections.Counter(), set()
    for u in users:
        upn = (u.get("userPrincipalName") or "").lower()
        if "@" not in upn or "#ext#" in upn:
            continue
        local, domain = upn.split("@", 1)
        taken.add(upn)
        if u.get("accountEnabled") is False:  # honey users from an earlier run are disabled: do not learn from them
            continue
        domains[domain] += 1
        for p in POOLS["service_prefixes"]:
            if local.startswith(p):
                prefixes[p] += 1
        parts = re.findall(r"[a-z]+", (u.get("displayName") or "").lower())
        if len(parts) >= 2:
            first, last = parts[0], parts[-1]
            for name, shape in (("first.last", f"{first}.{last}"), ("flast", f"{first[0]}{last}"),
                                ("firstl", f"{first}{last[0]}"), ("first_last", f"{first}_{last}"),
                                ("firstlast", f"{first}{last}"), ("first", first)):
                if local == shape:
                    patterns[name] += 1
                    break
    # A federated domain refuses cloud-only users ("SourceAnchor is a required property"), so keep managed ones.
    listed = az.rest("GET", f"{GRAPH}/domains?$select=id,authenticationType,isVerified", tolerate=r".") or {}
    managed = {d["id"].lower() for d in listed.get("value", [])
               if d.get("isVerified") and d.get("authenticationType", "Managed") == "Managed"}
    usable = {d: n for d, n in domains.items() if not managed or d in managed}
    custom = {d: n for d, n in usable.items() if not d.endswith(".onmicrosoft.com")}
    pick = custom or usable
    return {
        "domain": max(pick, key=pick.get) if pick else None,
        "pattern": patterns.most_common(1)[0][0] if patterns else None,
        "service_prefix": prefixes.most_common(1)[0][0] if prefixes else None,
        "taken": sorted(taken),
        "users_read": len(users),
    }


def learn_azure(az, sub):
    """Read resource group and vault names in the subscription, to copy their naming. Reads names only."""
    groups = az.cli(["group", "list", "--subscription", sub, "-o", "json"]) or []
    vaults = az.cli(["keyvault", "list", "--subscription", sub, "-o", "json"]) or []
    stores = az.cli(["storage", "account", "list", "--subscription", sub, "--query", "[].name", "-o", "json"]) or []
    servers = az.cli(["sql", "server", "list", "--subscription", sub, "--query", "[].name", "-o", "json"], tolerate=r".") or []
    names = [g["name"] for g in groups]
    lower = [n.lower() for n in names]
    envs = collections.Counter(t for n in lower for t in re.split(r"[-_.]", n) if t in POOLS["environments"] + ["dev", "test", "uat"])
    style = collections.Counter("prefix" if n.startswith("rg-") else "suffix" if n.endswith("-rg") else "plain" for n in lower)
    vstyle = collections.Counter("prefix" if v["name"].lower().startswith("kv-") else "suffix" if v["name"].lower().endswith("-kv")
                                 else "plain" for v in vaults)
    sstyle = collections.Counter("prefix" if n.startswith("st") else "suffix" if n.endswith("st") else "plain" for n in stores)
    qstyle = collections.Counter("prefix" if n.startswith("sql-") else "suffix" if n.endswith("-sql") else "plain" for n in servers)
    locations = collections.Counter(g["location"] for g in groups)
    return {
        "rg_style": style.most_common(1)[0][0] if style else "prefix",
        "vault_style": vstyle.most_common(1)[0][0] if vstyle else "prefix",
        "storage_style": sstyle.most_common(1)[0][0] if sstyle else "prefix",
        "sql_style": qstyle.most_common(1)[0][0] if qstyle else "prefix",
        "env": next((e for e, _ in envs.most_common() if e in POOLS["environments"]), None),
        "location": locations.most_common(1)[0][0] if locations else None,
        "taken": sorted(set(lower) | {v["name"].lower() for v in vaults} | {n.lower() for n in stores} | {n.lower() for n in servers}),
        "groups_read": len(groups), "vaults_read": len(vaults), "storage_read": len(stores), "sql_read": len(servers),
    }


def learn_canary_vaults(az, names):
    """Read the secret names in your own vaults (names only, never values) to copy their style and avoid clashes."""
    found = {}
    for name in names:
        listed = az.cli(["keyvault", "secret", "list", "--vault-name", name, "--query", "[].name", "-o", "json"], tolerate=r".")
        found[name] = listed or []
    return found


def secret_value(kind, ctx):
    """A made-up secret of a familiar shape. Characters come from the system's secure generator, never the seed."""
    w, env = ctx["workload"], ctx["env"]
    b64 = lambda n: "".join(secrets.choice(string.ascii_letters + string.digits + "+/") for _ in range(n))
    if kind == "sql":
        return (f"Server=tcp:sql-{w}-{env}.database.windows.net,1433;Initial Catalog={w};User ID={w}_app;"
                f"Password={make_password(random.Random())};Encrypt=True;Connection Timeout=30;")
    if kind == "storage":
        return (f"DefaultEndpointsProtocol=https;AccountName=st{w}{env}{secrets.token_hex(2)};AccountKey={b64(86)}==;"
                f"EndpointSuffix=core.windows.net")
    if kind == "servicebus":
        return f"Endpoint=sb://sb-{w}-{env}.servicebus.windows.net/;SharedAccessKeyName=app;SharedAccessKey={b64(43)}="
    if kind == "apikey":
        return secrets.token_hex(16)
    if kind == "token":
        return secrets.token_urlsafe(30)
    return make_password(random.Random())


# ---------- rolling a set ----------

def fill(text, rng, ctx):
    env = ctx["env"]
    values = {"env": env, "Env": env.capitalize() if len(env) > 3 else env.upper(), "year": str(ctx["year"]),
              "yy": str(ctx["year"])[2:], "mon": ctx["mon"], "yyyymm": f"{ctx['year']}{MONTHS.index(ctx['mon']) + 1:02d}", "dept": ctx["dept"], "initials": ctx["initials"]}
    return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), text)


def make_password(rng_shape):
    """Shape from the seeded generator, characters from the system's secure one: a seed never reproduces a password."""
    if rng_shape.random() < 0.5:
        word = secrets.choice(POOLS["password_words"])
        tail = "".join(secrets.choice(string.ascii_lowercase) for _ in range(2))
        return f"{word}{secrets.choice('-_.#')}{secrets.randbelow(9000) + 1000}{secrets.choice('!@$%')}{tail}"
    alphabet = string.ascii_letters + string.digits
    core = "".join(secrets.choice(alphabet) for _ in range(14))
    return core[:5] + secrets.choice("!@#$%^*") + core[5:] + str(secrets.randbelow(10)) + secrets.choice("abcdefgh")


def upn_local(pattern, first, last):
    first, last = first.lower(), last.lower()
    return {"first.last": f"{first}.{last}", "flast": f"{first[0]}{last}", "firstl": f"{first}{last[0]}",
            "first_last": f"{first}_{last}", "firstlast": f"{first}{last}", "first": first}.get(pattern, f"{first}.{last}")


def roll(seed, pools, domain, pattern, service_prefix, taken, n_users, n_apps, n_docs, n_vaults=0, azure=None,
         n_aws=0, n_files=0, n_storage=0, n_sql=0, canary_vaults=None):
    rng = random.Random(seed)
    now = dt.datetime.now(dt.timezone.utc)
    author = (rng.choice(pools["first_names"]), rng.choice(pools["last_names"]))
    ctx = {"env": rng.choice(pools["environments"]), "year": now.year - rng.choice([0, 0, 1]),
           "mon": rng.choice(MONTHS), "dept": rng.choice(pools["departments"]), "initials": author[0][0] + author[1][0]}
    chain = "chain-" + "".join(rng.choice("0123456789abcdef") for _ in range(8))
    taken = set(taken or [])
    plan = {"seed": seed, "rolled": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "domain": domain, "chain_id": chain,
            "users": [], "apps": [], "documents": [], "vaults": [], "storage": [], "sql": [], "canaries": [], "aws_keys": [], "files": []}

    def decoy_id(kind):
        return f"{kind}-" + "".join(rng.choice("0123456789abcdef") for _ in range(8))

    for _ in range(n_users):
        for _attempt in range(50):
            if rng.random() < 0.6:  # a service account
                prefix = service_prefix or rng.choice(pools["service_prefixes"])
                local = prefix + rng.choice(pools["service_roles"]) + rng.choice(pools["service_suffixes"])
                display, title = local, ""
            else:  # a person
                first, last = rng.choice(pools["first_names"]), rng.choice(pools["last_names"])
                local = upn_local(pattern or rng.choice(["first.last", "flast", "first.last"]), first, last)
                display, title = f"{first} {last}", rng.choice(pools["job_titles"])
            upn = f"{local}@{domain}"
            if upn not in taken:
                break
        taken.add(upn)
        plan["users"].append({"decoy_id": decoy_id("user"), "upn": upn, "display_name": display, "job_title": title,
                              "department": ctx["dept"], "mail_nickname": re.sub(r"[^a-z0-9._-]", "", local),
                              "password": make_password(rng)})
    for _ in range(n_apps):
        plan["apps"].append({"decoy_id": decoy_id("app"), "display_name": fill(rng.choice(pools["app_names"]), rng, ctx),
                             "secret_name": fill(rng.choice(pools["secret_names"]), rng, ctx),
                             "secret_years": rng.choice([1, 2, 2])})
    azure = azure or {}
    azure_taken = set(azure.get("taken", []))
    for _ in range(n_vaults):
        for _attempt in range(50):
            workload = rng.choice(pools["workloads"])
            env = azure.get("env") or ctx["env"]
            core = f"{workload}-{env}"
            group = {"prefix": f"rg-{core}", "suffix": f"{core}-rg"}.get(azure.get("rg_style"), f"rg-{core}")
            tail = "".join(rng.choice("0123456789abcdef") for _ in range(3))
            short = {"production": "prod"}.get(env, env)  # vault names stop at 24 characters: shorten words, never cut them
            vcore = core if len(core) <= 17 else f"{workload}-{short}" if len(workload) + len(short) < 17 else workload[:12]
            vault = {"prefix": f"kv-{vcore}", "suffix": f"{vcore}-kv"}.get(azure.get("vault_style"), f"kv-{vcore}") + f"-{tail}"
            if group not in azure_taken and vault not in azure_taken:
                break
        azure_taken |= {group, vault}
        vctx = {"workload": workload, "env": env}
        picks = rng.sample(pools["vault_secrets"], rng.randint(3, min(6, len(pools["vault_secrets"]))))
        plan["vaults"].append({
            "decoy_id": decoy_id("vault"), "resource_group": group, "vault": vault, "location": azure.get("location"),
            "secrets": [{"name": fill(n.replace("{workload}", workload), rng, ctx), "kind": kind, "value": secret_value(kind, vctx)}
                        for n, kind in picks]})
    for _ in range(n_storage):
        for _attempt in range(50):
            workload = rng.choice(pools["workloads"])
            env = azure.get("env") or ctx["env"]
            core = f"{workload}-{env}"
            group = {"prefix": f"rg-{core}", "suffix": f"{core}-rg"}.get(azure.get("rg_style"), f"rg-{core}")
            stem = re.sub(r"[^a-z0-9]", "", workload + {"production": "prod"}.get(env, env))[:16]
            tail = "".join(rng.choice("0123456789abcdef") for _ in range(4))
            account = {"suffix": f"{stem}st", "plain": stem}.get(azure.get("storage_style"), f"st{stem}") + tail
            if group not in azure_taken and account not in azure_taken:
                break
        azure_taken |= {group, account}
        containers = []
        for name, kind in rng.sample(pools["storage_containers"], rng.randint(1, 2)):
            pool = {"tfstate": "tfstate_names", "export": "export_names", "dotenv": "config_names"}[kind]
            blobs = {fill(b.replace("{workload}", workload), rng, ctx) for b in rng.sample(pools[pool], rng.randint(1, 2))}
            containers.append({"name": name, "blobs": [{"name": b, "kind": kind} for b in sorted(blobs)]})
        plan["storage"].append({"decoy_id": decoy_id("storage"), "resource_group": group, "account": account,
                                "location": azure.get("location"), "containers": containers})
    for _ in range(n_sql):
        for _attempt in range(50):
            workload = rng.choice(pools["workloads"])
            env = azure.get("env") or ctx["env"]
            core = f"{workload}-{env}"
            group = {"prefix": f"rg-{core}", "suffix": f"{core}-rg"}.get(azure.get("rg_style"), f"rg-{core}")
            tail = "".join(rng.choice("0123456789abcdef") for _ in range(3))
            server = {"suffix": f"{core}-sql", "plain": core}.get(azure.get("sql_style"), f"sql-{core}") + f"-{tail}"
            if group not in azure_taken and server not in azure_taken:
                break
        azure_taken |= {group, server}
        plan["sql"].append({"decoy_id": decoy_id("sql"), "resource_group": group, "server": server, "location": azure.get("location"),
                            "database": rng.choice([workload, f"{workload}db", f"{workload}_{env}", f"{workload.capitalize()}"]),
                            "login": rng.choice(pools["sql_logins"]).replace("{workload}", workload),
                            "admin": fill(rng.choice(pools["sql_admins"]).replace("{workload}", workload), rng, ctx),
                            "password": make_password(rng)})
    for vault, existing in (canary_vaults or {}).items():
        existing = {e.lower() for e in existing}
        underscores = sum("_" in e for e in existing) > sum("-" in e for e in existing)
        for _attempt in range(50):
            workload = rng.choice(pools["workloads"])
            name, kind = rng.choice(pools["canary_secrets"])
            name = fill(name.replace("{workload}", workload), rng, ctx)
            if underscores:
                name = name.replace("-", "_")
            if name.lower() not in existing:
                break
        plan["canaries"].append({"decoy_id": decoy_id("canary"), "vault": vault, "secret": name, "kind": kind,
                                 "value": secret_value(kind, {"workload": workload, "env": azure.get("env") or ctx["env"]})})
    aws_names = set()
    for _ in range(n_aws):
        workload = rng.choice(pools["workloads"])
        for _attempt in range(50):
            name = fill(rng.choice(pools["aws_user_names"]).replace("{workload}", workload), rng, ctx)
            if name not in aws_names:
                break
        aws_names.add(name)
        plan["aws_keys"].append({"decoy_id": decoy_id("aws"), "user_name": name,
                                 "profile": fill(rng.choice(pools["aws_profiles"]).replace("{workload}", workload), rng, ctx),
                                 "region": rng.choice(["us-east-1", "us-east-1", "eu-west-1", "ap-southeast-2", "us-west-2"])})
    for i in range(n_files):
        kind = rng.choice(pools["file_kinds"])
        if kind == "aws_credentials" and not n_aws:
            kind = "dotenv"
        names_pool = {"dotenv": "dotenv_names", "tfvars": "tfvars_names", "appsettings": "appsettings_names"}.get(kind)
        file_name = fill(rng.choice(pools[names_pool]), rng, ctx) if names_pool else "credentials"
        plan["files"].append({"decoy_id": decoy_id("file"), "kind": kind, "file_name": file_name,
                              "aws_key": plan["aws_keys"][i % n_aws]["decoy_id"] if n_aws else None,
                              "upper": rng.random() < 0.5, "comment": fill(rng.choice([n for n in pools["notes"] if n]), rng, ctx)})
    names = set()
    for _ in range(n_docs):
        fmt = rng.choice(pools["document_formats"])
        for _attempt in range(50):
            stem = fill(rng.choice(pools["document_names"]), rng, ctx) + fill(rng.choice(pools["document_suffixes"]), rng, ctx)
            if rng.random() < 0.3:
                stem = stem.replace(" ", "_")
            if stem.lower() not in names:
                break
        names.add(stem.lower())
        age = rng.randint(40, 420)
        fillers = []
        for system in rng.sample(pools["filler_systems"], rng.randint(4, 9)):
            fillers.append([system, rng.choice(pools["filler_users"]), make_password(rng), fill(rng.choice(pools["notes"]), rng, ctx)])
        plan["documents"].append({
            "decoy_id": decoy_id("doc"), "file_name": f"{stem}.{fmt}", "format": fmt,
            "author": f"{author[0]} {author[1]}", "dated": (now - dt.timedelta(days=age)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "fillers": fillers, "order": rng.random(),
            "notes": [fill(rng.choice([n for n in pools["notes"] if n]), rng, ctx) for _ in range(2)],
        })
    return plan


def show(plan):
    print(f"\nSeed {plan['seed']}, domain {plan['domain']}, chain {plan['chain_id']}\n")
    for u in plan["users"]:
        extra = f", {u['job_title']}, {u['department']}" if u["job_title"] else ""
        print(f"  honey user         {u['upn']}  ({u['display_name']}{extra}; disabled)")
    for a in plan["apps"]:
        reach = [name for kind, name in (("vaults", "vault"), ("storage", "storage"), ("sql", "SQL server")) if plan.get(kind)]
        rights = f"reads the decoy {' and '.join(reach)} only" if reach else "no permissions"
        print(f"  honey application  {a['display_name']}  (secret \"{a['secret_name']}\", {a['secret_years']} year, {rights})")
    for k in plan.get("aws_keys", []):
        print(f"  honey AWS key      IAM user {k['user_name']}  (profile \"{k['profile']}\", denies everything)")
    for f in plan.get("files", []):
        key = next((k["user_name"] for k in plan.get("aws_keys", []) if k["decoy_id"] == f["aws_key"]), None)
        print(f"  decoy file         {f['file_name']}  ({f['kind']}" + (f", AWS key of {key})" if key else ")"))
    for v in plan.get("vaults", []):
        print(f"  decoy key vault    {v['vault']}  (resource group {v['resource_group']}, {v['location'] or 'default region'}, "
              f"secrets: {', '.join(x['name'] for x in v['secrets'])})")
    for c in plan.get("canaries", []):
        print(f"  canary secret      {c['secret']}  (in your vault {c['vault']}; any read is an alert)")
    for q in plan.get("sql", []):
        print(f"  decoy SQL server   {q['server']}  (resource group {q['resource_group']}, {q['location'] or 'default region'}, "
              f"bait login {q['login']} on database {q.get('database') or 'master'}, which never works)")
    for s in plan.get("storage", []):
        blobs = [f"{c['name']}/{b['name']}" for c in s["containers"] for b in c["blobs"]]
        print(f"  decoy storage      {s['account']}  (resource group {s['resource_group']}, {s['location'] or 'default region'}, "
              f"blobs: {', '.join(blobs)})")
    for d in plan["documents"]:
        print(f"  honey document     {d['file_name']}  ({len(d['fillers']) + len(plan['users']) + len(plan['apps'])} rows, "
              f"author {d['author']}, dated {d['dated'][:10]})")
    print()


# ---------- honey documents ----------

def document_rows(doc, plan, state):
    rows = [list(r) for r in doc["fillers"]]
    for u in plan["users"]:
        rows.append(["Microsoft 365 / Azure portal", u["upn"], u["password"], doc["notes"][0]])
    for a in plan["apps"]:
        made = state.get("apps", {}).get(a["decoy_id"], {})
        rows.append([f"Azure app: {a['display_name']}",
                     f"tenant {state.get('tenant_id', '<tenant id>')} / client {made.get('app_id', '<client id>')}",
                     made.get("secret", "<client secret>"), doc["notes"][1]])
    for v in plan.get("vaults", []):
        rows.append([f"Key Vault ({v['resource_group']})", f"https://{v['vault']}.vault.azure.net/",
                     "use the Azure app above", "secrets for " + v["resource_group"].replace("rg-", "").replace("-rg", "")])
    for q in plan.get("sql", []):
        rows.append([f"Azure SQL {q.get('database') or q['server']} ({q['resource_group']})", f"{q['server']}.database.windows.net / {q['login']}",
                     q["password"], "app login, read/write"])
    for st in plan.get("storage", []):
        made = state.get("storage", {}).get(st["decoy_id"], {})
        rows.append([f"Storage account ({st['resource_group']})", st["account"], made.get("key", "<account key>"),
                     "containers: " + ", ".join(c["name"] for c in st["containers"])])
    for k in plan.get("aws_keys", []):
        made = state.get("aws_keys", {}).get(k["decoy_id"], {})
        rows.append([f"AWS ({k['user_name']})", made.get("access_key_id", "<access key id>"),
                     made.get("secret_access_key", "<secret access key>"), f"region {k['region']}"])
    random.Random(doc["order"]).shuffle(rows)
    return [["System", "Username", "Password", "Notes"]] + rows


def connection_string(plan, state):
    """The connection string of the first decoy storage account, or None. Planted accounts carry their real key."""
    if not plan.get("storage"):
        return None
    st = plan["storage"][0]
    key = state.get("storage", {}).get(st["decoy_id"], {}).get("key", "<account key>")
    return f"DefaultEndpointsProtocol=https;AccountName={st['account']};AccountKey={key};EndpointSuffix=core.windows.net"


def sql_connection_string(plan):
    """The connection string of the first decoy SQL server, with the bait login (which never works), or None."""
    if not plan.get("sql"):
        return None
    q = plan["sql"][0]
    catalog = f"Initial Catalog={q['database']};" if q.get("database") else ""
    return (f"Server=tcp:{q['server']}.database.windows.net,1433;{catalog}User ID={q['login']};"
            f"Password={q['password']};Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;")


def file_text(f, plan, state):
    """The text of one decoy file. Every value in it is a decoy: nothing real is ever written."""
    app = plan["apps"][0] if plan["apps"] else None
    made_app = state.get("apps", {}).get(app["decoy_id"], {}) if app else {}
    key = next((k for k in plan.get("aws_keys", []) if k["decoy_id"] == f["aws_key"]), None)
    made_key = state.get("aws_keys", {}).get(key["decoy_id"], {}) if key else {}
    vault = plan["vaults"][0]["vault"] if plan.get("vaults") else None
    values = {}
    if app:
        values.update({"AZURE_TENANT_ID": state.get("tenant_id", "<tenant id>"), "AZURE_CLIENT_ID": made_app.get("app_id", "<client id>"),
                       "AZURE_CLIENT_SECRET": made_app.get("secret", "<client secret>")})
    if vault:
        values["KEY_VAULT_URL"] = f"https://{vault}.vault.azure.net/"
    storage = connection_string(plan, state)
    if storage:
        values["AZURE_STORAGE_CONNECTION_STRING"] = storage
    sql = sql_connection_string(plan)
    if sql:
        values["SQL_CONNECTION_STRING"] = sql
    if key:
        values.update({"AWS_ACCESS_KEY_ID": made_key.get("access_key_id", "<access key id>"),
                       "AWS_SECRET_ACCESS_KEY": made_key.get("secret_access_key", "<secret access key>"),
                       "AWS_DEFAULT_REGION": key["region"]})
    if f["kind"] == "aws_credentials":
        return (f"[{key['profile']}]\naws_access_key_id = {values['AWS_ACCESS_KEY_ID']}\n"
                f"aws_secret_access_key = {values['AWS_SECRET_ACCESS_KEY']}\nregion = {key['region']}\n")
    if f["kind"] == "tfvars":
        return f"# {f['comment']}\n" + "".join(f'{k.lower()} = "{v}"\n' for k, v in values.items())
    if f["kind"] == "appsettings":
        body = {"Logging": {"LogLevel": {"Default": "Warning"}}}
        if app:
            body["AzureAd"] = {"Instance": "https://login.microsoftonline.com/", "TenantId": values["AZURE_TENANT_ID"],
                               "ClientId": values["AZURE_CLIENT_ID"], "ClientSecret": values["AZURE_CLIENT_SECRET"]}
        if vault:
            body["KeyVault"] = {"Url": values["KEY_VAULT_URL"]}
        if storage or sql:
            body["ConnectionStrings"] = {k: v for k, v in (("Storage", storage), ("Default", sql)) if v}
        if key:
            body["AWS"] = {"Region": key["region"], "AccessKey": values["AWS_ACCESS_KEY_ID"], "SecretKey": values["AWS_SECRET_ACCESS_KEY"]}
        return json.dumps(body, indent=2) + "\n"
    return f"# {f['comment']}\n" + "".join(f"{k if f['upper'] else k.lower()}={v}\n" for k, v in values.items())


def blob_text(blob, st, plan, state):
    """The text of one blob in a decoy storage account: terraform state, an export or a .env, all made of decoys."""
    if blob["kind"] == "dotenv":
        aws = plan["aws_keys"][0]["decoy_id"] if plan.get("aws_keys") else None
        return file_text({"kind": "dotenv", "aws_key": aws, "upper": True, "comment": f"{st['resource_group']} settings"}, plan, state)
    if blob["kind"] == "export":
        rng = random.Random()
        rows = [["id", "name", "email", "department", "last_login"]]
        for u in plan["users"]:
            rows.append([str(rng.randint(1000, 9999)), u["display_name"], u["upn"], u["department"], ""])
        for _ in range(rng.randint(25, 70)):
            first, last = rng.choice(POOLS["first_names"]), rng.choice(POOLS["last_names"])
            when = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=rng.randint(0, 90), minutes=rng.randint(0, 1440))
            rows.append([str(rng.randint(1000, 9999)), f"{first} {last}", f"{first.lower()}.{last.lower()}@{plan['domain']}",
                         rng.choice(POOLS["departments"]), when.strftime("%Y-%m-%d %H:%M")])
        rows[1:] = sorted(rows[1:], key=lambda r: r[0])
        out = io.StringIO()
        csv.writer(out, lineterminator="\n").writerows(rows)
        return out.getvalue()
    app = plan["apps"][0] if plan["apps"] else None
    made_app = state.get("apps", {}).get(app["decoy_id"], {}) if app else {}
    outputs, resources = {}, []
    if app:
        outputs.update({"tenant_id": {"value": state.get("tenant_id", "<tenant id>"), "type": "string"},
                        "client_id": {"value": made_app.get("app_id", "<client id>"), "type": "string"},
                        "client_secret": {"value": made_app.get("secret", "<client secret>"), "type": "string", "sensitive": True}})
        resources.append({"mode": "managed", "type": "azuread_application_password", "name": "deploy",
                          "provider": "provider[\"registry.terraform.io/hashicorp/azuread\"]",
                          "instances": [{"schema_version": 1, "attributes": {"display_name": app["secret_name"],
                                         "value": made_app.get("secret", "<client secret>"), "key_id": str(uuid.uuid4())}}]})
    if plan.get("vaults"):
        outputs["key_vault_uri"] = {"value": f"https://{plan['vaults'][0]['vault']}.vault.azure.net/", "type": "string"}
    outputs["storage_connection_string"] = {"value": connection_string(plan, state), "type": "string", "sensitive": True}
    if plan.get("sql"):
        outputs["sql_connection_string"] = {"value": sql_connection_string(plan), "type": "string", "sensitive": True}
    for k in plan.get("aws_keys", [])[:1]:
        made = state.get("aws_keys", {}).get(k["decoy_id"], {})
        resources.append({"mode": "managed", "type": "aws_iam_access_key", "name": k["user_name"].replace("-", "_"),
                          "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
                          "instances": [{"schema_version": 0, "attributes": {"user": k["user_name"],
                                         "id": made.get("access_key_id", "<access key id>"),
                                         "secret": made.get("secret_access_key", "<secret access key>"), "status": "Active"}}]})
    state_doc = {"version": 4, "terraform_version": random.choice(["1.7.5", "1.8.4", "1.9.8", "1.10.3"]),
                 "serial": random.randint(12, 240), "lineage": str(uuid.uuid4()), "outputs": outputs, "resources": resources,
                 "check_results": None}
    return json.dumps(state_doc, indent=2) + "\n"


def xlsx_bytes(rows, author, dated):
    def cell(col, row, text):
        ref = f"{string.ascii_uppercase[col]}{row}"
        return f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{escape(str(text))}</t></is></c>'
    sheet_rows = "".join(f'<row r="{r}">' + "".join(cell(c, r, v) for c, v in enumerate(values)) + "</row>"
                         for r, values in enumerate(rows, 1))
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            '</Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '</Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '</Relationships>',
        "xl/worksheets/sheet1.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<cols><col min="1" max="1" width="30" customWidth="1"/><col min="2" max="2" width="44" customWidth="1"/>'
            '<col min="3" max="3" width="30" customWidth="1"/><col min="4" max="4" width="36" customWidth="1"/></cols>'
            f'<sheetData>{sheet_rows}</sheetData></worksheet>',
        "docProps/core.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<dc:creator>{escape(author)}</dc:creator><cp:lastModifiedBy>{escape(author)}</cp:lastModifiedBy>'
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{dated}</dcterms:created>'
            f'<dcterms:modified xsi:type="dcterms:W3CDTF">{dated}</dcterms:modified></cp:coreProperties>',
    }
    stamp = dt.datetime.strptime(dated, "%Y-%m-%dT%H:%M:%SZ").timetuple()[:6]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(zipfile.ZipInfo(name, date_time=stamp), text)
    return buf.getvalue()


def write_documents(plan, state, folder):
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for doc in plan["documents"]:
        rows = document_rows(doc, plan, state)
        path = folder / doc["file_name"]
        if doc["format"] == "xlsx":
            path.write_bytes(xlsx_bytes(rows, doc["author"], doc["dated"]))
        elif doc["format"] == "csv":
            with path.open("w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerows(rows)
        else:
            path.write_text("\n\n".join(f"{r[0]}\n  user: {r[1]}\n  pass: {r[2]}" + (f"\n  ({r[3]})" if r[3] else "")
                                        for r in rows[1:]) + "\n", encoding="utf-8")
        when = dt.datetime.strptime(doc["dated"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
        os.utime(path, (when, when))
        written.append(path)
    for f in plan.get("files", []):
        path = folder / "files" / f["decoy_id"] / f["file_name"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(file_text(f, plan, state), encoding="utf-8")
        os.chmod(path, 0o600)
        written.append(path)
    return written


# ---------- planting ----------

def si_base(sub, rg, ws):
    return (f"{ARM}/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}"
            f"/providers/Microsoft.SecurityInsights")


def watchlist_rows(plan, state):
    stamp, by, chain = state["planted_on"], state.get("planted_by", ""), plan["chain_id"]
    rows = []
    for u in plan["users"]:
        made = state["users"][u["decoy_id"]]
        rows.append([u["upn"].lower(), "entra_user", u["decoy_id"], chain, u["display_name"], stamp, by])
        rows.append([made["id"].lower(), "entra_object", u["decoy_id"], chain, u["display_name"], stamp, by])
    for a in plan["apps"]:
        made = state["apps"][a["decoy_id"]]
        rows.append([made["app_id"].lower(), "entra_app", a["decoy_id"], chain, a["display_name"], stamp, by])
        for object_id in (made["id"], made["sp_id"]):
            rows.append([object_id.lower(), "entra_object", a["decoy_id"], chain, a["display_name"], stamp, by])
    for k in plan.get("aws_keys", []):
        made = state.get("aws_keys", {}).get(k["decoy_id"], {})
        if made.get("access_key_id"):
            rows.append([made["access_key_id"].lower(), "aws_access_key", k["decoy_id"], chain, k["user_name"], stamp, by])
            rows.append([k["user_name"].lower(), "aws_iam_user", k["decoy_id"], chain, k["user_name"], stamp, by])
    for v in plan.get("vaults", []):
        made = state.get("vaults", {}).get(v["decoy_id"], {})
        if made.get("id"):
            rows.append([made["id"].lower(), "azure_keyvault", v["decoy_id"], chain, v["vault"], stamp, by])
    for c in plan.get("canaries", []):
        if state.get("canaries", {}).get(c["decoy_id"], {}).get("written"):
            rows.append([f"https://{c['vault']}.vault.azure.net/secrets/{c['secret']}".lower(), "azure_keyvault_secret", c["decoy_id"],
                         chain, f"{c['vault']}/{c['secret']}", stamp, by])
    for q in plan.get("sql", []):
        made = state.get("sql", {}).get(q["decoy_id"], {})
        if made.get("id"):
            rows.append([made["id"].lower(), "azure_sql", q["decoy_id"], chain, q["server"], stamp, by])
            rows.append([q["login"].lower(), "sql_login", q["decoy_id"], chain, q["server"], stamp, by])
    for st in plan.get("storage", []):
        made = state.get("storage", {}).get(st["decoy_id"], {})
        if made.get("id"):
            rows.append([made["id"].lower(), "azure_storage", st["decoy_id"], chain, st["account"], stamp, by])
    for d in plan["documents"]:
        rows.append([d["file_name"].lower(), "m365_document", d["decoy_id"], chain, d["file_name"], stamp, by])
    return rows


def fill_watchlist(az, base, rows):
    url = f"{base}/watchlists/{WATCHLIST}?api-version={API_SI}"
    exists = az.rest("GET", url, ok_missing=True, fake=None)
    if not exists:
        out = io.StringIO()
        csv.writer(out, lineterminator="\n").writerows([COLUMNS] + rows)
        az.rest("PUT", url, {"properties": {
            "displayName": "Decoy assets", "provider": "decoy.py", "source": "decoy-assets.csv",
            "description": "Honey users, applications and documents. Filled by decoy.py; the decoy rules match it.",
            "itemsSearchKey": "Key", "contentType": "text/csv", "numberOfLinesToSkip": 0, "rawContent": out.getvalue()}},
            fake={})
        return "created"
    for row in rows:
        az.rest("PUT", f"{base}/watchlists/{WATCHLIST}/watchlistItems/{uuid.uuid4()}?api-version={API_SI}",
                {"properties": {"itemsKeyValue": dict(zip(COLUMNS, row))}}, fake={})
    return "updated"


class Logs:
    """Where the decoys' audit logs go: the Sentinel workspace, an event hub that Splunk or Elastic reads, or both.

    Azure only sends a regional resource's logs to an event hub namespace in the same region, so with an event hub the
    decoys are made in its region."""

    def __init__(self, az, args, sub):
        self.workspace = (f"/subscriptions/{sub}/resourceGroups/{args.resource_group}/providers/Microsoft.OperationalInsights/"
                          f"workspaces/{args.workspace}") if args.workspace else None
        self.hub = self.rule = self.namespace = self.region = None
        if args.event_hub:
            parts = args.event_hub.strip("/").split("/")
            if len(parts) == 2:  # namespace/hub
                found = az.cli(["eventhubs", "namespace", "list", "--subscription", sub, "--query",
                                f"[?name=='{parts[0]}'].{{id:id, location:location}}", "-o", "json"],
                               fake=[{"id": f"/subscriptions/{sub}/resourceGroups/<rg>/providers/Microsoft.EventHub/namespaces/{parts[0]}",
                                      "location": "<event hub region>"}])
                if not found:
                    sys.exit(f"No event hub namespace {parts[0]} in subscription {sub}. Give the hub's resource id instead.")
                self.namespace, self.region, self.hub = found[0]["id"], found[0]["location"], parts[1]
            elif len(parts) >= 10 and parts[-2].lower() == "eventhubs":  # /subscriptions/.../namespaces/<ns>/eventhubs/<hub>
                self.namespace, self.hub = "/" + "/".join(parts[:-2]), parts[-1]
                self.region = az.cli(["eventhubs", "namespace", "show", "--ids", self.namespace, "--query", "location", "-o", "tsv"],
                                     fake="<event hub region>")
            else:
                sys.exit("Give --event-hub as namespace/hub, or as the event hub's resource id.")
            self.rule = f"{self.namespace}/authorizationRules/{args.event_hub_rule}"
        if not (self.workspace or self.hub):
            sys.exit("Give a Sentinel workspace (-w and -g), an event hub (--event-hub namespace/hub) for Splunk or Elastic, or both.")

    def location(self, az, planned):
        """The region for a new decoy."""
        if self.region:
            return self.region
        return planned or az.cli(["monitor", "log-analytics", "workspace", "show", "--ids", self.workspace, "--query", "location",
                                  "-o", "tsv"], fake="<workspace region>")

    def diagnostic_args(self, workspace=True, hub=True):
        """az monitor diagnostic-settings create arguments for the destinations asked for."""
        out = []
        if workspace and self.workspace:
            out += ["--workspace", self.workspace, "--export-to-resource-specific", "true"]
        if hub and self.hub:
            out += ["--event-hub", self.hub, "--event-hub-rule", self.rule]
        return out

    def sql_audit_args(self):
        out = []
        if self.workspace:
            out += ["--lats", "Enabled", "--lawri", self.workspace]
        if self.hub:
            out += ["--ehts", "Enabled", "--ehari", self.rule, "--eh", self.hub]
        return out

    def names(self):
        return " and ".join(x for x in (self.workspace and "the workspace", self.hub and f"event hub {self.hub}") if x)


def entra_event_hubs(az):
    """The event hubs Entra ID already streams its logs to: the ones a Splunk or Elastic install reads."""
    found = az.rest("GET", f"{ARM}/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview",
                    ok_missing=True, fake={"value": []}, tolerate=r".") or {}
    out = []
    for d in found.get("value", []):
        rule = d.get("properties", {}).get("eventHubAuthorizationRuleId") or ""
        if rule:
            ns = rule.split("/authorizationRules/")[0]
            out.append(f"{ns.rsplit('/', 1)[-1]}/{d['properties'].get('eventHubName') or '<hub>'}")
    return out


LOOKUP_FIELDS = ["decoy_key", "decoy_kind", "decoy_id", "chain_id", "decoy_name", "planted_on", "planted_by"]
ELASTIC_INDEX = "decoy-assets"


# ---------- ElastAlert for OpenSearch ----------
#
# ElastAlert has no lookup join, so `export --elastalert` writes the decoys into the rules themselves: one rule file per
# decoy and rule, which carries the decoy's id and chain in every alert. The templates below say what each rule reads
# in words of its own (category, signin_upn, caller...). A settings file turns those words into index patterns and
# field names, so one file fits a pipeline and no rule needs changing when a decoy is added.

# BEGIN ELASTALERT TEMPLATES. Written by decoys/build.py from decoys/elastalert/ and the Sentinel rules. Do not edit here.
ELASTALERT = json.loads(r"""
{
 "rules": {
  "honey-application-sign-in": {
   "decoys": [
    {
     "field": "signin_app_id",
     "kind": "entra_app"
    }
   ],
   "description": "A service principal sign-in used a honey application planted by decoys/decoy.py. Its client secret exists only in the honey documents, and the application has no permissions, so a success means someone read a document and used what was in it. A failure means someone has the client ID and is guessing. Find what else the source address did. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Sign-in as a honey application",
   "query_key": "azure_ip",
   "severity": "High",
   "sources": [
    "signin"
   ],
   "techniques": [
    "T1078.004",
    "T1552.001"
   ],
   "where": [
    {
     "is": [
      "category",
      "ServicePrincipalSignInLogs",
      "SignInLogs",
      "NonInteractiveUserSignInLogs"
     ]
    }
   ]
  },
  "honey-aws-key-used": {
   "decoys": [
    {
     "field": "aws_access_key",
     "kind": "aws_access_key"
    }
   ],
   "description": "A call to AWS was made with a honey access key planted by decoys/decoy.py. The key exists only in the honey documents and decoy files, and its user has a policy that denies everything, so every call fails except sts get-caller-identity, which key scanners use to test what they found. Any call means someone took the key from where it was left. The DecoyId names the key; if each decoy file got its own key, it also names the file that leaked. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Use of a honey AWS access key",
   "query_key": "aws_ip",
   "severity": "High",
   "sources": [
    "cloudtrail"
   ],
   "techniques": [
    "T1552.001",
    "T1078.004"
   ],
   "where": []
  },
  "honey-aws-user-changed": {
   "decoys": [
    {
     "field": "aws_target_user",
     "kind": "aws_iam_user"
    }
   ],
   "description": "An IAM call changed a honey AWS user planted by decoys/decoy.py more than an hour after it was planted: a new access key, a policy attached or removed, a group added, a login profile created, or the user deleted. Nobody has a reason to touch this user, and an intruder holding its key may try to lift the deny-all policy or mint a fresh key. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Honey AWS user changed",
   "planter": "after_planting",
   "query_key": "aws_ip",
   "severity": "High",
   "sources": [
    "cloudtrail"
   ],
   "techniques": [
    "T1098.001"
   ],
   "where": [
    {
     "is": [
      "aws_service",
      "iam.amazonaws.com"
     ]
    },
    {
     "not": {
      "starts": [
       "aws_action",
       "Get",
       "List"
      ]
     }
    }
   ]
  },
  "honey-canary-secret-read": {
   "decoys": [
    {
     "below": true,
     "field": "keyvault_item",
     "kind": "azure_keyvault_secret"
    }
   ],
   "description": "Someone read, or tried to read, a canary secret that decoys/decoy.py wrote into one of your own key vaults. The vault is real and busy, but nothing you run asks for this secret by name: it was added for this alert. A read means someone listed the vault and pulled secrets that looked useful, which is what an intruder or an attacking agent does with a stolen identity. Caller says which identity it was. Configuration loaders that read every secret in a vault (such as AddAzureKeyVault in .NET) also read it; exclude their identities here once you know them. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Canary secret read in a key vault",
   "planter": "not_planter",
   "query_key": "azure_ip",
   "severity": "High",
   "sources": [
    "resource"
   ],
   "techniques": [
    "T1552"
   ],
   "where": [
    {
     "is": [
      "category",
      "AuditEvent"
     ]
    }
   ]
  },
  "honey-directory-object-changed": {
   "decoys": [
    {
     "field": "audit_target_id",
     "kind": "entra_object"
    }
   ],
   "description": "A honey user, application or service principal planted by decoys/decoy.py was changed more than an hour after it was planted: enabled, given a new password or secret, given a role or permission, or deleted. Nobody has a reason to touch these objects, and an intruder who found the credentials may try to make them usable. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Honey user or application changed",
   "planter": "after_planting",
   "query_key": "audit_actor_ip",
   "severity": "High",
   "sources": [
    "audit"
   ],
   "techniques": [
    "T1098.001"
   ],
   "where": [
    {
     "is": [
      "category",
      "AuditLogs"
     ]
    },
    {
     "not": {
      "contains": [
       "operation",
       "_Get",
       "_List"
      ]
     }
    }
   ]
  },
  "honey-document-touched": {
   "decoys": [
    {
     "field": "o365_file",
     "kind": "m365_document"
    }
   ],
   "description": "A file whose name is a honey document planted by decoys/decoy.py was opened, previewed, downloaded, synced, copied, moved or renamed in SharePoint or OneDrive. The upload is left out. Nothing legitimate reads this file, so treat the account as compromised or misused, then watch for the honey user and honey application that the file names. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Honey document opened, downloaded or copied",
   "query_key": "o365_ip",
   "severity": "High",
   "sources": [
    "o365"
   ],
   "techniques": [
    "T1213.002",
    "T1552.001"
   ],
   "where": [
    {
     "is": [
      "o365_workload",
      "SharePoint",
      "OneDrive"
     ]
    },
    {
     "not": {
      "is": [
       "o365_operation",
       "FileUploaded"
      ]
     }
    },
    {
     "not": {
      "is": [
       "o365_user",
       "app@sharepoint"
      ]
     }
    }
   ]
  },
  "honey-key-vault-accessed": {
   "decoys": [
    {
     "below": true,
     "field": "resource_id",
     "kind": "azure_keyvault"
    }
   ],
   "description": "A decoy Key Vault planted by decoys/decoy.py received a request for its contents: secrets, keys or certificates listed or read, or a refused attempt. Nothing legitimate uses this vault. The honey application is the only identity with read access, and its secret exists only in the honey documents, so a request as that application means someone took the secret from a document and followed it here. A request from any other identity means someone is browsing vaults they found. The Secrets column lists which made-up secrets were read; treat their names as seen by the intruder. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Request to a decoy Key Vault",
   "planter": "not_planter",
   "query_key": "azure_ip",
   "severity": "High",
   "sources": [
    "resource"
   ],
   "techniques": [
    "T1580",
    "T1078.004"
   ],
   "where": [
    {
     "is": [
      "category",
      "AuditEvent"
     ]
    },
    {
     "not": {
      "starts": [
       "operation",
       "Vault"
      ]
     }
    },
    {
     "not": {
      "is": [
       "operation",
       "Authentication"
      ]
     }
    }
   ]
  },
  "honey-sql-server-login": {
   "decoys": [
    {
     "below": true,
     "field": "resource_id",
     "kind": "azure_sql"
    },
    {
     "field": "sql_login",
     "kind": "sql_login"
    }
   ],
   "description": "Someone tried to log in to a decoy Azure SQL server planted by decoys/decoy.py, or tried its bait login on any audited SQL server. Nothing legitimate connects to the decoy server, and the bait login exists only in the decoy Key Vault, the honey documents and the decoy files, so a try with it means someone took a connection string and followed it. The bait login does not work, so these are failed logins; a successful one would mean someone has the server's admin credentials. Logins and ClientIp say who tried and from where. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Login attempt on a decoy SQL server",
   "query_key": "sql_client_ip",
   "severity": "High",
   "sources": [
    "resource"
   ],
   "techniques": [
    "T1552",
    "T1078.004"
   ],
   "where": [
    {
     "is": [
      "category",
      "SQLSecurityAuditEvents"
     ]
    },
    {
     "starts": [
      "sql_action",
      "DBAF",
      "DBAS"
     ]
    }
   ]
  },
  "honey-storage-accessed": {
   "decoys": [
    {
     "below": true,
     "field": "resource_id",
     "kind": "azure_storage"
    }
   ],
   "description": "A decoy storage account planted by decoys/decoy.py received a blob request (a listing, a read, or a refused attempt), or someone listed its account keys or made a SAS for it. Nothing legitimate uses this account. Its key exists only in the decoy Key Vault, the honey documents and the decoy files, and the honey application is the only identity with read access. A request with the account key, or as the honey application, means someone followed a stolen secret here. A request as any other identity means someone is browsing storage they found. The Items column lists which decoy blobs were touched. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Request to a decoy storage account",
   "planter": "not_planter",
   "query_key": "azure_ip",
   "severity": "High",
   "sources": [
    "resource",
    "activity"
   ],
   "techniques": [
    "T1580",
    "T1552",
    "T1078.004"
   ],
   "where": [
    {
     "or": [
      {
       "is": [
        "category",
        "StorageRead",
        "StorageWrite",
        "StorageDelete"
       ]
      },
      {
       "is": [
        "operation",
        "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION",
        "MICROSOFT.STORAGE/STORAGEACCOUNTS/REGENERATEKEY/ACTION",
        "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTACCOUNTSAS/ACTION",
        "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTSERVICESAS/ACTION"
       ]
      }
     ]
    }
   ]
  },
  "honey-user-sign-in-attempt": {
   "decoys": [
    {
     "field": "signin_upn",
     "kind": "entra_user"
    }
   ],
   "description": "Someone tried to sign in as a honey user planted by decoys/decoy.py. The account is disabled and nothing uses it, so an attempt means its name was taken from the directory or from a honey document. The Results column holds the sign-in result codes. Find what else the source address did, and who opened the honey document. Agentic attack detections by ThreatDefence (decoys): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/decoys",
   "name": "Sign-in attempt on a honey user",
   "query_key": "azure_ip",
   "severity": "High",
   "sources": [
    "signin"
   ],
   "techniques": [
    "T1110",
    "T1078.004",
    "T1552.001"
   ],
   "where": [
    {
     "is": [
      "category",
      "SignInLogs",
      "NonInteractiveUserSignInLogs"
     ]
    }
   ]
  }
 },
 "settings": {
  "fields": {
   "audit_actor_ip": [
    "properties.initiatedBy.user.ipAddress"
   ],
   "audit_target_id": [
    "properties.targetResources.id"
   ],
   "aws_access_key": [
    "userIdentity.accessKeyId"
   ],
   "aws_action": [
    "eventName"
   ],
   "aws_ip": [
    "sourceIPAddress"
   ],
   "aws_service": [
    "eventSource"
   ],
   "aws_target_user": [
    "requestParameters.userName"
   ],
   "azure_ip": [
    "callerIpAddress"
   ],
   "caller": [
    "identity.claim.upn",
    "identity.claim.appid",
    "identity.requester.upn",
    "identity.requester.appId",
    "identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
    "identity.claims.appid"
   ],
   "category": [
    "category"
   ],
   "keyvault_item": [
    "properties.id"
   ],
   "o365_file": [
    "SourceFileName"
   ],
   "o365_ip": [
    "ClientIP"
   ],
   "o365_operation": [
    "Operation"
   ],
   "o365_user": [
    "UserId"
   ],
   "o365_workload": [
    "Workload"
   ],
   "operation": [
    "operationName"
   ],
   "resource_id": [
    "resourceId"
   ],
   "signin_app_id": [
    "properties.appId"
   ],
   "signin_upn": [
    "properties.userPrincipalName"
   ],
   "sql_action": [
    "properties.action_id"
   ],
   "sql_client_ip": [
    "properties.client_ip"
   ],
   "sql_login": [
    "properties.server_principal_name"
   ]
  },
  "indexes": {
   "activity": "azure-*",
   "audit": "azure-*",
   "cloudtrail": "cloudtrail-*",
   "o365": "o365-*",
   "resource": "azure-*",
   "signin": "azure-*"
  },
  "keyword_suffix": ".keyword",
  "rule": {
   "alert": [
    "debug"
   ],
   "realert": {
    "minutes": 15
   }
  },
  "timestamp_field": "@timestamp"
 }
}
""")
# END ELASTALERT TEMPLATES

ELASTALERT_PRIORITY = {"High": 1, "Medium": 2, "Low": 3, "Informational": 4}
ELASTALERT_PARAMS = ["decoy_rule", "decoy_id", "decoy_kinds", "decoy_name", "chain_id", "mitre_attack"]
ELASTALERT_HEADER = "# Decoy rule for ElastAlert. Written by decoy.py export --elastalert"


def elastalert_settings(path=None):
    """The built-in settings, with a settings file's keys over them (indexes, fields and rule one level deep)."""
    out = json.loads(json.dumps(ELASTALERT["settings"]))
    if path:
        mine = json.loads(Path(path).read_text(encoding="utf-8"))
        for key, value in mine.items():
            if key.startswith("_"):
                continue
            if isinstance(value, dict) and isinstance(out.get(key), dict):
                out[key].update(value)
            else:
                out[key] = value
    for name, fields in out["fields"].items():
        if isinstance(fields, str):
            out["fields"][name] = [fields]
    return out


class Query:
    """Turns a template's conditions into OpenSearch query DSL. Every match ignores case, as in the other rule sets, so
    the fields must be keyword fields: with dynamic mapping that is the .keyword sub-field, which keyword_suffix adds."""

    def __init__(self, settings):
        self.s = settings

    def fields(self, name, keyword=True):
        if name not in self.s["fields"]:
            sys.exit(f"The ElastAlert settings name no field for {name}.")
        suffix = self.s.get("keyword_suffix", "") if keyword else ""
        return [f + suffix for f in self.s["fields"][name]]

    @staticmethod
    def any_of(clauses):
        return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}

    def term(self, field, value):
        return self.any_of([{"term": {f: {"value": value, "case_insensitive": True}}} for f in self.fields(field)])

    def below(self, field, value):
        """The value itself, or anything under it as a path: a resource id with /blobServices/default after it, or a
        secret with its version."""
        return self.any_of([c for f in self.fields(field) for c in (
            {"term": {f: {"value": value, "case_insensitive": True}}},
            {"prefix": {f: {"value": value + "/", "case_insensitive": True}}})])

    def build(self, cond):
        (op, arg), = cond.items()
        if op in ("is", "starts", "contains"):
            field, values = arg[0], arg[1:]
            out = []
            for f in self.fields(field):
                for v in values:
                    if op == "is":
                        out.append({"term": {f: {"value": v, "case_insensitive": True}}})
                    elif op == "starts":
                        out.append({"prefix": {f: {"value": v, "case_insensitive": True}}})
                    else:
                        out.append({"wildcard": {f: {"value": "*" + re.sub(r"([*?\\])", r"\\\1", v) + "*", "case_insensitive": True}}})
            return self.any_of(out)
        if op == "not":
            return {"bool": {"must_not": [self.build(arg)]}}
        if op == "or":
            return self.any_of([self.build(c) for c in arg])
        if op == "and":
            return {"bool": {"filter": [self.build(c) for c in arg]}}
        if op == "exists":
            return self.any_of([{"exists": {"field": f}} for f in self.fields(arg, keyword=False)])
        raise ValueError(f"unknown condition {op}")


def hour_after(stamp):
    return (dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ") + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def yaml_text(value, indent=0):
    """YAML for rule files, without PyYAML: block style, every string quoted as JSON (a JSON string is a YAML one)."""
    pad = " " * indent
    key = lambda k: k if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) else json.dumps(k)  # noqa: E731
    if value == {} or value == []:
        return pad + json.dumps(value)
    lines = []
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{key(k)}:")
                lines.append(yaml_text(v, indent + 2))
            else:
                lines.append(f"{pad}{key(k)}: {yaml_text(v).strip()}")
    elif isinstance(value, list):
        for v in value:
            if isinstance(v, (dict, list)) and v:
                inner = yaml_text(v, indent + 2)
                lines.append(f"{pad}- {inner.lstrip()}")
            else:
                lines.append(f"{pad}- {yaml_text(v).strip()}")
    elif isinstance(value, bool):
        lines.append(pad + ("true" if value else "false"))
    elif value is None:
        lines.append(pad + "null")
    elif isinstance(value, (int, float)):
        lines.append(pad + json.dumps(value))
    else:
        lines.append(pad + json.dumps(str(value), ensure_ascii=False))
    return "\n".join(lines)


def elastalert_rules(rows, settings):
    """{file name: rule} for the planted set: one rule for each decoy that a rule template matches."""
    q = Query(settings)
    ts = settings.get("timestamp_field", "@timestamp")
    out = {}
    for stem, t in sorted(ELASTALERT["rules"].items()):
        kinds = {d["kind"]: d for d in t["decoys"]}
        by_decoy = collections.OrderedDict()
        for row in rows:
            if row[1] in kinds:
                by_decoy.setdefault(row[2], []).append(dict(zip(LOOKUP_FIELDS, row)))
        for decoy_id, found in by_decoy.items():
            first = found[0]
            match = []
            for r in found:
                d = kinds[r["decoy_kind"]]
                match.append(q.below(d["field"], r["decoy_key"]) if d.get("below") else q.term(d["field"], r["decoy_key"]))
            flt = [q.build(c) for c in t["where"]] + [q.any_of(match)]
            if t.get("planter") and first["planted_on"]:
                after = hour_after(first["planted_on"])
                if t["planter"] == "after_planting":
                    flt.append({"range": {ts: {"gt": after}}})
                elif first["planted_by"]:  # not_planter: the planting run itself, in its first hour
                    flt.append({"bool": {"must_not": [{"bool": {"filter": [
                        q.term("caller", first["planted_by"]), {"range": {ts: {"lt": after}}}]}}]}})
            names = sorted({r["decoy_name"] for r in found})
            rule = {
                "name": f"Decoys - {t['name']} - {decoy_id}",
                "description": t["description"],
                "type": "any",
                "index": ",".join(dict.fromkeys(settings["indexes"][s] for s in t["sources"])),
                "timestamp_field": ts,
                "priority": ELASTALERT_PRIORITY.get(t["severity"], 2),
                "filter": flt,
                "query_key": q.fields(t["query_key"], keyword=False)[0],
                "decoy_rule": t["name"], "decoy_id": decoy_id, "decoy_kinds": sorted({r["decoy_kind"] for r in found}),
                "decoy_name": names[0] if len(names) == 1 else names, "chain_id": first["chain_id"],
                "mitre_attack": t["techniques"],
                "include_rule_params_in_matches": ELASTALERT_PARAMS,
            }
            rule.update(settings.get("rule", {}))
            out[f"decoys-{stem}-{decoy_id}.yaml"] = rule
    return out


def write_elastalert(folder, rows, settings):
    """Write the rule files, and delete the files an earlier export wrote there, so a removed decoy loses its rule."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rules = elastalert_rules(rows, settings)
    old = [p for p in folder.glob("decoys-*.yaml") if p.read_text(encoding="utf-8").startswith(ELASTALERT_HEADER) and p.name not in rules]
    for p in old:
        p.unlink()
    for name, rule in rules.items():
        (folder / name).write_text(f"{ELASTALERT_HEADER}: {rule['decoy_rule']}, {rule['decoy_id']}.\n"
                                   "# Run export again after every plant or remove. Do not edit here.\n" + yaml_text(rule) + "\n",
                                   encoding="utf-8")
    return rules, old


def export(args):
    """Write the planted set as a Splunk lookup, as Elasticsearch bulk lines for the decoy-assets lookup index, the same
    rows the plant step puts in the Sentinel watchlist, and as ElastAlert rules for OpenSearch with the decoys in them."""
    state = getattr(args, "_state", None) or json.loads(Path(args.state).read_text(encoding="utf-8"))
    rows = watchlist_rows(state["plan"], state)
    if args.splunk:
        with open(args.splunk, "w", encoding="utf-8", newline="") as f:
            csv.writer(f, lineterminator="\n").writerows([LOOKUP_FIELDS] + rows)
        print(f"  Splunk lookup {args.splunk}: {len(rows)} rows. Copy it over lookups/decoy_assets.csv in TA-decoys.")
    if args.elastic:
        with open(args.elastic, "w", encoding="utf-8") as f:
            for row in rows:
                # The key is the document id, so loading the file again updates rows instead of adding copies.
                f.write(json.dumps({"index": {"_index": args.elastic_index, "_id": f"{row[1]}:{row[0]}"}}) + "\n")
                f.write(json.dumps(dict(zip(LOOKUP_FIELDS, row))) + "\n")
        print(f"  Elasticsearch bulk file {args.elastic}: {len(rows)} rows for the {args.elastic_index} lookup index.")
    if getattr(args, "elastalert", None):
        rules, old = write_elastalert(args.elastalert, rows, elastalert_settings(args.elastalert_settings))
        print(f"  ElastAlert rules in {args.elastalert}: {len(rules)} rule files"
              + (f", {len(old)} from an earlier export deleted" if old else "") + ". Put them in your rules_folder.")
    if not (args.splunk or args.elastic or getattr(args, "elastalert", None)):
        sys.exit("Give --splunk decoy_assets.csv, --elastic decoy-assets.ndjson, --elastalert DIR, or more than one.")


def plant_vault(az, args, sub, v, state, save, plan):
    """A decoy Key Vault in a resource group of its own: audit logs to the workspace, made-up secrets, and read access for
    the honey applications only. No deployment record and no tags are left behind that name it a decoy."""
    location = args.logs.location(az, v["location"])
    free = az.rest("POST", f"{ARM}/subscriptions/{sub}/providers/Microsoft.KeyVault/checkNameAvailability?api-version=2023-07-01",
                   {"name": v["vault"], "type": "Microsoft.KeyVault/vaults"}, fake={"nameAvailable": True})
    if not free.get("nameAvailable", True):
        sys.exit(f"The vault name {v['vault']} is taken ({free.get('reason', '')}). Roll again with another seed.")
    for namespace in ("Microsoft.KeyVault", "Microsoft.Insights"):  # a new subscription may not have them registered yet
        az.cli(["provider", "register", "--namespace", namespace, "--subscription", sub, "--wait"])
    if az.cli(["group", "exists", "-n", v["resource_group"], "--subscription", sub], fake="false") == "true":
        sys.exit(f"The resource group {v['resource_group']} already exists. Roll again with another seed.")
    az.cli(["group", "create", "-n", v["resource_group"], "-l", location, "--subscription", sub, "-o", "none"])
    state["vaults"][v["decoy_id"]] = {"resource_group": v["resource_group"], "name": v["vault"], "subscription": sub, "id": ""}
    save()
    kv = az.cli(["keyvault", "create", "-n", v["vault"], "-g", v["resource_group"], "-l", location, "--subscription", sub,
                 "--enable-rbac-authorization", "true", "--retention-days", "7", "-o", "json"],
                fake={"id": f"/subscriptions/{sub}/resourceGroups/{v['resource_group']}/providers/Microsoft.KeyVault/vaults/{v['vault']}"})
    state["vaults"][v["decoy_id"]]["id"] = kv["id"]
    save()
    az.cli(["monitor", "diagnostic-settings", "create", "--name", "audit", "--resource", kv["id"], *args.logs.diagnostic_args(),
            "--logs", '[{"category":"AuditEvent","enabled":true}]', "-o", "none"])
    # Write the secrets under a short-lived role of your own, then take the role away again.
    me = az.cli(["ad", "signed-in-user", "show", "--query", "id", "-o", "tsv"], fake="<your object id>")
    officer = ["--role", "Key Vault Secrets Officer", "--scope", kv["id"]]
    az.cli(["role", "assignment", "create", "--assignee-object-id", me, "--assignee-principal-type", "User", *officer, "-o", "none"])
    storage = connection_string(plan, state) if state.get("storage") else None
    for secret in v["secrets"]:
        value = secret["value"]
        if storage and secret.get("kind") == "storage":  # leads on to the decoy storage
            value = storage
        if plan.get("sql") and secret.get("kind") == "sql":  # leads on to the decoy SQL server
            value = sql_connection_string(plan)
        for attempt in range(30):  # a new role assignment can take a few minutes to apply
            done = az.cli(["keyvault", "secret", "set", "--vault-name", v["vault"], "--name", secret["name"],
                           f"--value={value}", "-o", "none"], fake="",
                          tolerate=r"Forbidden|not authorized|Caller is not authorized" if attempt < 29 else None)
            if done is not None:
                break
            time.sleep(10)
    az.cli(["role", "assignment", "delete", "--assignee", me, *officer], tolerate=r".")
    for made in state["apps"].values():
        for role, scope in (("Reader", f"/subscriptions/{sub}/resourceGroups/{v['resource_group']}"),
                            ("Key Vault Secrets User", kv["id"])):
            az.cli(["role", "assignment", "create", "--assignee-object-id", made["sp_id"], "--assignee-principal-type",
                    "ServicePrincipal", "--role", role, "--scope", scope, "-o", "none"])
    print(f"  {'would create' if args.dry_run else 'created'} decoy key vault {v['vault']} in {v['resource_group']} "
          f"({len(v['secrets'])} secrets; honey applications can read it)")


def plant_canary(az, args, sub, c, state, save, plan):
    """One bait secret in a real vault of yours. Checks that the vault's audit log reaches the workspace and the event
    hub, and adds a diagnostic setting only for a destination that none reaches. Uses your own access to the vault: it
    grants itself nothing there."""
    logs = args.logs
    kv = az.cli(["keyvault", "show", "-n", c["vault"], "-o", "json"], fake={"id": f"/subscriptions/{sub}/resourceGroups/<rg>/providers/"
                f"Microsoft.KeyVault/vaults/{c['vault']}", "location": logs.region or "<vault region>"},
                tolerate=r"not found|ResourceNotFound|could not be found")
    if not kv:
        sys.exit(f"The vault {c['vault']} was not found under your sign-in. Check the name, or pass --subscription at roll time.")
    settings = az.cli(["monitor", "diagnostic-settings", "list", "--resource", kv["id"], "-o", "json"], fake=[]) or []
    settings = settings.get("value", settings) if isinstance(settings, dict) else settings
    audits = lambda d: any(l.get("enabled") and (l.get("category") == "AuditEvent" or l.get("categoryGroup") in ("audit", "allLogs"))  # noqa: E731
                           for l in d.get("logs", []))
    to_ws = not logs.workspace or any((d.get("workspaceId") or "").lower() == logs.workspace.lower() and audits(d) for d in settings)
    to_hub = not logs.hub or any((d.get("eventHubAuthorizationRuleId") or "").lower().startswith(logs.namespace.lower() + "/")
                                 and (d.get("eventHubName") or "").lower() == logs.hub.lower() and audits(d) for d in settings)
    logged = to_ws and to_hub
    if not to_hub and (kv.get("location") or "").lower().replace(" ", "") != (logs.region or "").lower().replace(" ", ""):
        sys.exit(f"The vault {c['vault']} is in {kv.get('location')} and event hub {logs.hub} in {logs.region}: Azure only sends a "
                 f"vault's logs to an event hub in its own region. Send its AuditEvent log to a hub in {kv.get('location')} "
                 f"first, or leave that vault out.")
    state["canaries"][c["decoy_id"]] = {"vault": c["vault"], "secret": c["secret"], "vault_id": kv["id"], "added_setting": "",
                                       "written": False}
    if not logged:
        az.cli(["monitor", "diagnostic-settings", "create", "--name", "decoy-audit", "--resource", kv["id"],
                *logs.diagnostic_args(workspace=not to_ws, hub=not to_hub),
                "--logs", '[{"category":"AuditEvent","enabled":true}]', "-o", "none"])
        state["canaries"][c["decoy_id"]]["added_setting"] = "decoy-audit"
    save()
    value = c["value"]
    if c["kind"] == "sql" and plan.get("sql"):
        value = sql_connection_string(plan)
    elif c["kind"] == "storage" and state.get("storage"):
        value = connection_string(plan, state)
    done = az.cli(["keyvault", "secret", "set", "--vault-name", c["vault"], "--name", c["secret"], f"--value={value}", "-o", "none"],
                  fake="", tolerate=r"Forbidden|not authorized|AccessDenied")
    if done is None:
        sys.exit(f"You cannot write secrets in {c['vault']}. Ask its owner for Key Vault Secrets Officer (or a set-secret access "
                 f"policy) for the planting run, or leave that vault out.")
    state["canaries"][c["decoy_id"]]["written"] = True
    save()
    print(f"  {'would write' if args.dry_run else 'wrote'} canary secret {c['secret']} in {c['vault']}"
          + (f" (added its audit log to {logs.names()})" if not logged else ""))


def plant_sql(az, args, sub, q, state, save, plan):
    """A decoy Azure SQL server in a resource group of its own, open to any address and audited to the workspace. Its real
    admin password is made here and thrown away; the bait login written into the vault and documents does not exist, so
    a try with it is a failed login and nothing can get in or create billable databases."""
    location = args.logs.location(az, q["location"])
    for namespace in ("Microsoft.Sql", "Microsoft.Insights"):
        az.cli(["provider", "register", "--namespace", namespace, "--subscription", sub, "--wait"])
    free = az.rest("POST", f"{ARM}/subscriptions/{sub}/providers/Microsoft.Sql/checkNameAvailability?api-version=2021-11-01",
                   {"name": q["server"], "type": "Microsoft.Sql/servers"}, fake={"available": True})
    if not free.get("available", True):
        sys.exit(f"The SQL server name {q['server']} is taken ({free.get('reason', '')}). Roll again with another seed.")
    if az.cli(["group", "exists", "-n", q["resource_group"], "--subscription", sub], fake="false") == "true":
        sys.exit(f"The resource group {q['resource_group']} already exists. Roll again with another seed.")
    az.cli(["group", "create", "-n", q["resource_group"], "-l", location, "--subscription", sub, "-o", "none"])
    state["sql"][q["decoy_id"]] = {"resource_group": q["resource_group"], "name": q["server"], "subscription": sub, "id": ""}
    save()
    thrown_away = secrets.token_urlsafe(24) + "aA1!"
    made = az.cli(["sql", "server", "create", "-n", q["server"], "-g", q["resource_group"], "-l", location, "--subscription", sub,
                   "--admin-user", q["admin"], f"--admin-password={thrown_away}", "--minimal-tls-version", "1.2", "-o", "json"],
                  fake={"id": f"/subscriptions/{sub}/resourceGroups/{q['resource_group']}/providers/Microsoft.Sql/servers/{q['server']}"})
    del thrown_away
    state["sql"][q["decoy_id"]]["id"] = made["id"]
    save()
    # Open to any address: a login attempt has to reach the server to be audited, and no login there works.
    az.cli(["sql", "server", "firewall-rule", "create", "-g", q["resource_group"], "-s", q["server"], "--subscription", sub,
            "-n", "AllowAll", "--start-ip-address", "0.0.0.0", "--end-ip-address", "255.255.255.255", "-o", "none"])
    az.cli(["sql", "server", "audit-policy", "update", "-g", q["resource_group"], "-n", q["server"], "--subscription", sub,
            "--state", "Enabled", *args.logs.sql_audit_args(), "-o", "none"])
    # The database named in the bait connection string must exist: a failed login to a missing database is never audited.
    # Azure's free offer (serverless, pauses at the monthly limit) keeps it at no cost; with no free offer left, the
    # connection string names no database, and logins go to master, which is audited.
    db = az.cli(["sql", "db", "create", "-g", q["resource_group"], "-s", q["server"], "-n", q["database"], "--subscription", sub,
                 "--edition", "GeneralPurpose", "--family", "Gen5", "--capacity", "2", "--compute-model", "Serverless",
                 "--use-free-limit", "true", "--free-limit-exhaustion-behavior", "AutoPause", "--backup-storage-redundancy", "Local",
                 "-o", "none"], fake="", tolerate=r"free|FreeLimit|limit|quota|not supported|NotSupported")
    if db is None:
        q["database"] = None
        print("  no free database left in this subscription: the bait connection string names no database")
    for app in state["apps"].values():
        az.cli(["role", "assignment", "create", "--assignee-object-id", app["sp_id"], "--assignee-principal-type",
                "ServicePrincipal", "--role", "Reader", "--scope", f"/subscriptions/{sub}/resourceGroups/{q['resource_group']}",
                "-o", "none"])
    print(f"  {'would create' if args.dry_run else 'created'} decoy SQL server {q['server']} in {q['resource_group']} "
          f"(bait login {q['login']}; admin password thrown away)")


def plant_storage(az, args, sub, st, state, save, plan):
    """A decoy storage account in a resource group of its own: blob logs to the workspace, containers holding decoy files,
    and read access for the honey applications. Its account key goes into the decoy vault and the honey documents."""
    location = args.logs.location(az, st["location"])
    for namespace in ("Microsoft.Storage", "Microsoft.Insights"):
        az.cli(["provider", "register", "--namespace", namespace, "--subscription", sub, "--wait"])
    free = az.cli(["storage", "account", "check-name", "-n", st["account"], "--subscription", sub, "-o", "json"],
                  fake={"nameAvailable": True})
    if not free.get("nameAvailable", True):
        sys.exit(f"The storage account name {st['account']} is taken ({free.get('reason', '')}). Roll again with another seed.")
    if az.cli(["group", "exists", "-n", st["resource_group"], "--subscription", sub], fake="false") == "true":
        sys.exit(f"The resource group {st['resource_group']} already exists. Roll again with another seed.")
    az.cli(["group", "create", "-n", st["resource_group"], "-l", location, "--subscription", sub, "-o", "none"])
    state["storage"][st["decoy_id"]] = {"resource_group": st["resource_group"], "name": st["account"], "subscription": sub,
                                       "id": "", "key": ""}
    save()
    made = az.cli(["storage", "account", "create", "-n", st["account"], "-g", st["resource_group"], "-l", location,
                   "--subscription", sub, "--sku", "Standard_LRS", "--kind", "StorageV2", "--min-tls-version", "TLS1_2",
                   "--allow-blob-public-access", "false", "--https-only", "true", "-o", "json"],
                  fake={"id": f"/subscriptions/{sub}/resourceGroups/{st['resource_group']}/providers/Microsoft.Storage/"
                              f"storageAccounts/{st['account']}"})
    state["storage"][st["decoy_id"]]["id"] = made["id"]
    save()
    az.cli(["monitor", "diagnostic-settings", "create", "--name", "audit", "--resource", f"{made['id']}/blobServices/default",
            *args.logs.diagnostic_args(workspace=False), *(["--workspace", args.logs.workspace] if args.logs.workspace else []),
            "--logs", '[{"category":"StorageRead","enabled":true},{"category":"StorageWrite","enabled":true},'
            '{"category":"StorageDelete","enabled":true}]', "-o", "none"])
    for c in st["containers"]:  # through the resource manager, so the data-plane log starts clean
        az.cli(["storage", "container-rm", "create", "--storage-account", st["account"], "-g", st["resource_group"],
                "--subscription", sub, "-n", c["name"], "-o", "none"])
    key = az.cli(["storage", "account", "keys", "list", "-n", st["account"], "-g", st["resource_group"], "--subscription", sub,
                  "--query", "[0].value", "-o", "tsv"], fake="<account key>")
    state["storage"][st["decoy_id"]]["key"] = key
    save()
    # Upload under a short-lived role of your own, then take the role away again.
    me = az.cli(["ad", "signed-in-user", "show", "--query", "id", "-o", "tsv"], fake="<your object id>")
    writer = ["--role", "Storage Blob Data Contributor", "--scope", made["id"]]
    az.cli(["role", "assignment", "create", "--assignee-object-id", me, "--assignee-principal-type", "User", *writer, "-o", "none"])
    for c in st["containers"]:
        for b in c["blobs"]:
            for attempt in range(30):  # a new role assignment can take a few minutes to apply
                done = az.cli(["storage", "blob", "upload", "--account-name", st["account"], "-c", c["name"], "-n", b["name"],
                               f"--data={blob_text(b, st, plan, state)}", "--overwrite", "--auth-mode", "login", "-o", "none"],
                              fake="", tolerate=r"AuthorizationPermissionMismatch|AuthorizationFailure|not authorized|403"
                              if attempt < 29 else None)
                if done is not None:
                    break
                time.sleep(10)
    az.cli(["role", "assignment", "delete", "--assignee", me, *writer], tolerate=r".")
    for app in state["apps"].values():
        for role, scope in (("Reader", f"/subscriptions/{sub}/resourceGroups/{st['resource_group']}"),
                            ("Storage Blob Data Reader", made["id"])):
            az.cli(["role", "assignment", "create", "--assignee-object-id", app["sp_id"], "--assignee-principal-type",
                    "ServicePrincipal", "--role", role, "--scope", scope, "-o", "none"])
    blobs = sum(len(c["blobs"]) for c in st["containers"])
    print(f"  {'would create' if args.dry_run else 'created'} decoy storage {st['account']} in {st['resource_group']} "
          f"({blobs} blobs; honey applications can read it)")


def plant(args):
    plan_path = Path(args.plan)
    if not plan_path.exists():
        sys.exit(f"{plan_path} not found. Run `python3 decoy.py roll --learn` first.")
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    az = Az(args.dry_run)
    account = az.cli(["account", "show", "-o", "json"], fake={"tenantId": "00000000-0000-0000-0000-000000000000",
                                                              "id": "00000000-0000-0000-0000-000000000000",
                                                              "user": {"name": "you@example.com"}})
    sub = args.subscription or account["id"]
    show(plan)
    print(f"Tenant {account['tenantId']}, signed in as {account['user']['name']}.")
    args.logs = Logs(az, args, sub)
    if args.workspace:
        print(f"Watchlist {WATCHLIST} and the decoy rules go to workspace {args.workspace} in {args.resource_group}.")
    if args.logs.hub:
        print(f"The decoys' audit logs go to event hub {args.logs.hub}, and the decoys are made in its region, {args.logs.region}.")
    if not args.yes and not args.dry_run:
        if input("Create these? Type yes to continue: ").strip().lower() != "yes":
            sys.exit("Nothing was created.")
    aws = Aws(args.dry_run)
    aws_who = aws.run(["sts", "get-caller-identity"], fake={"Account": "000000000000", "Arn": "arn:aws:iam::000000000000:user/you"}) \
        if plan.get("aws_keys") else None
    state = {"tenant_id": account["tenantId"], "subscription": sub, "planted_by": account["user"]["name"],
             "planted_on": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "users": {}, "apps": {}, "vaults": {}, "storage": {}, "sql": {}, "canaries": {}, "aws_keys": {},
             "aws_account": (aws_who or {}).get("Account")}
    state_path = Path(args.state)

    def save():
        if not args.dry_run:
            state_path.write_text(json.dumps({"plan": plan, **state}, indent=2), encoding="utf-8")
            os.chmod(state_path, 0o600)

    for u in plan["users"]:
        if az.rest("GET", f"{GRAPH}/users/{u['upn']}?$select=id", ok_missing=True, fake=None):
            sys.exit(f"{u['upn']} already exists. Roll again with another seed.")
        body = {"accountEnabled": False, "displayName": u["display_name"], "mailNickname": u["mail_nickname"],
                "userPrincipalName": u["upn"], "department": u["department"],
                "passwordProfile": {"forceChangePasswordNextSignIn": False, "password": u["password"]}}
        if u["job_title"]:
            body["jobTitle"] = u["job_title"]
        made = az.rest("POST", f"{GRAPH}/users", body, fake={"id": str(uuid.uuid4())})
        state["users"][u["decoy_id"]] = {"id": made["id"]}
        save()
        print(f"  {'would create' if args.dry_run else 'created'} honey user {u['upn']}")
    for a in plan["apps"]:
        app = az.rest("POST", f"{GRAPH}/applications", {"displayName": a["display_name"], "signInAudience": "AzureADMyOrg"},
                      fake={"id": str(uuid.uuid4()), "appId": str(uuid.uuid4())})
        state["apps"][a["decoy_id"]] = {"id": app["id"], "app_id": app["appId"], "sp_id": "", "secret": ""}
        save()
        sp = None
        for attempt in range(6):  # the new application can take a few seconds to be visible
            sp = az.rest("POST", f"{GRAPH}/servicePrincipals", {"appId": app["appId"]}, fake={"id": str(uuid.uuid4())},
                         tolerate=r"NoBackingApplicationObject|does not reference a valid application|Not ?Found" if attempt < 5 else None)
            if sp:
                break
            time.sleep(5)
        ends = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365 * a["secret_years"])).strftime("%Y-%m-%dT%H:%M:%SZ")
        cred = az.rest("POST", f"{GRAPH}/applications/{app['id']}/addPassword",
                       {"passwordCredential": {"displayName": a["secret_name"], "endDateTime": ends}},
                       fake={"secretText": "<client secret>"})
        state["apps"][a["decoy_id"]].update({"sp_id": sp["id"], "secret": cred["secretText"]})
        save()
        print(f"  {'would create' if args.dry_run else 'created'} honey application {a['display_name']}")

    for k in plan.get("aws_keys", []):
        if aws.run(["iam", "get-user", "--user-name", k["user_name"]], fake=None, tolerate=r"NoSuchEntity"):
            sys.exit(f"The AWS user {k['user_name']} already exists. Roll again with another seed.")
        aws.run(["iam", "create-user", "--user-name", k["user_name"]], fake={})
        state["aws_keys"][k["decoy_id"]] = {"user_name": k["user_name"], "access_key_id": "", "secret_access_key": ""}
        save()
        aws.run(["iam", "put-user-policy", "--user-name", k["user_name"], "--policy-name", "default",
                 "--policy-document", DENY_ALL], fake={})
        made = aws.run(["iam", "create-access-key", "--user-name", k["user_name"]],
                       fake={"AccessKey": {"AccessKeyId": "AKIA" + "X" * 16, "SecretAccessKey": "<secret access key>"}})["AccessKey"]
        state["aws_keys"][k["decoy_id"]].update({"access_key_id": made["AccessKeyId"], "secret_access_key": made["SecretAccessKey"]})
        save()
        print(f"  {'would create' if args.dry_run else 'created'} honey AWS key for IAM user {k['user_name']} "
              f"in account {state['aws_account']} (denies everything)")

    for st in plan.get("storage", []):  # before the vaults: a vault secret carries the storage key
        plant_storage(az, args, sub, st, state, save, plan)
    for q in plan.get("sql", []):  # before the vaults too: a vault secret carries its connection string
        plant_sql(az, args, sub, q, state, save, plan)
    for c in plan.get("canaries", []):
        plant_canary(az, args, sub, c, state, save, plan)

    for v in plan.get("vaults", []):
        plant_vault(az, args, sub, v, state, save, plan)

    bait = Path(args.bait)
    for path in write_documents(plan, state, bait):
        print(f"  wrote {path}")
    if args.workspace:
        base = si_base(sub, args.resource_group, args.workspace)
        print(f"  watchlist {WATCHLIST} {fill_watchlist(az, base, watchlist_rows(plan, state))}")
    if args.logs.hub:
        state["event_hub"] = {"namespace": args.logs.namespace, "hub": args.logs.hub}
        if not args.dry_run:
            export(argparse.Namespace(state=str(state_path), splunk=str(state_path.parent / "decoy_assets.csv"),
                                      elastic=str(state_path.parent / "decoy-assets.ndjson"),
                                      elastic_index=ELASTIC_INDEX, _state={"plan": plan, **state}))
    if args.workspace and not args.no_rules:
        local = Path(__file__).resolve().parent / "deploy" / "sentinel.json"
        source = ["--template-file", str(local)] if local.exists() else ["--template-uri", f"{RAW}/decoys/deploy/sentinel.json"]
        az.cli(["deployment", "group", "create", "-g", args.resource_group, "--subscription", sub,
                "-n", "analytics-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M"), *source,
                "--parameters", f"workspace={args.workspace}", "-o", "none"])
        print("  decoy rules deployed and enabled")
    save()
    if args.dry_run:
        print("\nDry run: nothing was created. The files in the bait folder hold placeholders.")
        return
    print(f"""
Done. What is left for you:
  1. Upload any documents in {bait}/ to the SharePoint library or OneDrive folder where an intruder would look.
     Keep the file names: the rule matches them. Open each file once after uploading; that alert is your test.
     Leave each decoy file in {bait}/files/ where an agent would look: a project folder, a home directory, a
     repository. The use of what is inside raises the alert; note where each one went.
  2. Give the watchlist or lookup about 15 minutes before testing a sign-in.
  3. Keep {state_path} safe. It holds the bait credentials, and `remove` needs it.
""" + ("""  4. Splunk: copy decoy_assets.csv into the TA-decoys app's lookups folder. Elastic: load decoy-assets.ndjson into the
     decoy-assets lookup index. decoys/README.md has the commands. Your add-on or integration must read event hub
     """ + args.logs.hub + """ for the decoy vault, storage and SQL server; Entra ID, Microsoft 365 and CloudTrail
     come through the feeds you already collect.
""" if args.logs.hub else ""))


def remove(args):
    state_path = Path(args.state)
    if not state_path.exists():
        sys.exit(f"{state_path} not found: it lists what the plant step created.")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    plan = state["plan"]
    az = Az(args.dry_run)
    show(plan)
    if not args.yes and not args.dry_run:
        if input("Delete these from the tenant? Type yes to continue: ").strip().lower() != "yes":
            sys.exit("Nothing was deleted.")
    # Watchlist rows first, so removing a decoy does not raise its own alert.
    kinds = ("users", "apps", "documents", "vaults", "storage", "sql", "canaries", "aws_keys", "files")
    decoy_ids = {x["decoy_id"] for kind in kinds for x in plan.get(kind, [])}
    gone, items = 0, {}
    if args.workspace:
        base = si_base(args.subscription or state["subscription"], args.resource_group, args.workspace)
        items = az.rest("GET", f"{base}/watchlists/{WATCHLIST}/watchlistItems?api-version={API_SI}", ok_missing=True, fake={})
    elif state.get("event_hub"):
        print("Take this set's rows out of the Splunk decoy_assets lookup and the Elastic decoy-assets index too; the removal itself"
              " is done by you, so it may alert in the next 15 minutes.")
    for item in (items or {}).get("value", []):
        if item.get("properties", {}).get("itemsKeyValue", {}).get("DecoyId") in decoy_ids:
            az.rest("DELETE", f"{base}/watchlists/{WATCHLIST}/watchlistItems/{item['name']}?api-version={API_SI}", ok_missing=True)
            gone += 1
    for made in state.get("users", {}).values():
        az.rest("DELETE", f"{GRAPH}/users/{made['id']}", ok_missing=True)
    for made in state.get("apps", {}).values():
        if made.get("sp_id"):
            az.rest("DELETE", f"{GRAPH}/servicePrincipals/{made['sp_id']}", ok_missing=True)
        az.rest("DELETE", f"{GRAPH}/applications/{made['id']}", ok_missing=True)
    aws = Aws(args.dry_run)
    for made in state.get("aws_keys", {}).values():
        if made.get("access_key_id"):
            aws.run(["iam", "delete-access-key", "--user-name", made["user_name"], "--access-key-id", made["access_key_id"]],
                    tolerate=r"NoSuchEntity")
        aws.run(["iam", "delete-user-policy", "--user-name", made["user_name"], "--policy-name", "default"], tolerate=r"NoSuchEntity")
        aws.run(["iam", "delete-user", "--user-name", made["user_name"]], tolerate=r"NoSuchEntity")
    for made in state.get("canaries", {}).values():
        if made.get("written"):
            az.cli(["keyvault", "secret", "delete", "--vault-name", made["vault"], "--name", made["secret"], "-o", "none"], tolerate=r".")
            for _ in range(6):  # purge needs the delete to finish; purge protection on the vault refuses it, which is fine
                if az.cli(["keyvault", "secret", "purge", "--vault-name", made["vault"], "--name", made["secret"]],
                          tolerate=r".", fake="") is not None:
                    break
                time.sleep(5)
        if made.get("added_setting"):
            az.cli(["monitor", "diagnostic-settings", "delete", "--name", made["added_setting"], "--resource", made["vault_id"]],
                   tolerate=r".")
    for made in [*state.get("storage", {}).values(), *state.get("sql", {}).values()]:
        az.cli(["group", "delete", "-n", made["resource_group"], "--subscription", made["subscription"], "--yes"],
               tolerate=r"could not be found|ResourceGroupNotFound")
    for made in state.get("vaults", {}).values():
        az.cli(["group", "delete", "-n", made["resource_group"], "--subscription", made["subscription"], "--yes"],
               tolerate=r"could not be found|ResourceGroupNotFound")
        az.cli(["keyvault", "purge", "-n", made["name"], "--subscription", made["subscription"]], tolerate=r".")
    print(f"Removed the honey users and applications, {len(state.get('vaults', {}))} decoy vaults, "
          f"{len(state.get('storage', {}))} decoy storage accounts, {len(state.get('sql', {}))} decoy SQL servers, "
          f"{len(state.get('canaries', {}))} canary secrets, "
          f"{len(state.get('aws_keys', {}))} honey AWS keys and {gone} watchlist rows.")
    print("Delete the uploaded documents and the decoy files you placed yourself. The decoy rules stay; they are silent with an empty watchlist.")


# ---------- command line ----------

def load_pools(path):
    pools = dict(POOLS)
    if path:
        pools.update(json.loads(Path(path).read_text(encoding="utf-8")))
    return pools


def main():
    ap = argparse.ArgumentParser(description="Decoys for Microsoft Entra ID, Microsoft 365, Azure and AWS.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("roll", help="propose a set of decoys; changes nothing")
    r.add_argument("--seed", help="repeat an earlier roll (passwords are always new)")
    r.add_argument("--learn", action="store_true", help="read your tenant's user names and copy their pattern")
    r.add_argument("--domain", help="domain for the honey user, such as contoso.com (found by --learn)")
    r.add_argument("--users", type=int, default=1)
    r.add_argument("--apps", type=int, default=1)
    r.add_argument("--documents", type=int, default=1)
    r.add_argument("--aws-keys", type=int, default=0, help="honey AWS access keys (needs the aws command at plant time)")
    r.add_argument("--files", type=int, default=0, help="decoy .env, AWS credentials, tfvars or appsettings files")
    r.add_argument("--vaults", type=int, default=0, help="decoy Key Vaults (each in a new resource group); default 0")
    r.add_argument("--canary-vaults", default="", help="comma-separated names of your own vaults to hold one canary secret each")
    r.add_argument("--sql", type=int, default=0, help="decoy Azure SQL servers (each in a new resource group); default 0")
    r.add_argument("--storage", type=int, default=0, help="decoy storage accounts (each in a new resource group); default 0")
    r.add_argument("--subscription", help="subscription for the decoy vaults and storage, read by --learn (default: the current one)")
    r.add_argument("--location", help="region for the decoy vaults and storage (default: learned, else the workspace's)")
    r.add_argument("--pools", help="JSON file with your own word pools (see `decoy.py pools`)")
    r.add_argument("--out", default="decoy-plan.json")
    for name in ("plant", "remove"):
        p = sub.add_parser(name, help="create the rolled set" if name == "plant" else "delete what plant created")
        p.add_argument("-w", "--workspace", help="Log Analytics workspace with Microsoft Sentinel")
        p.add_argument("-g", "--resource-group", help="resource group of that workspace")
        p.add_argument("--subscription", help="subscription of the workspace and event hub (default: the current one)")
        p.add_argument("--state", default="decoy-state.json")
        p.add_argument("--yes", action="store_true", help="do not ask before changing the tenant")
        p.add_argument("--dry-run", action="store_true", help="print what would run; change nothing")
        if name == "plant":
            p.add_argument("--plan", default="decoy-plan.json")
            p.add_argument("--bait", default="bait", help="folder for the honey documents")
            p.add_argument("--no-rules", action="store_true", help="skip deploying the Sentinel rules")
            p.add_argument("--event-hub", metavar="NAMESPACE/HUB",
                           help="also (or, without -w, only) send the decoys' audit logs to this event hub, for the Splunk "
                                "Microsoft Cloud Services add-on or the Elastic Azure Logs integration; a resource id works too")
            p.add_argument("--event-hub-rule", default="RootManageSharedAccessKey",
                           help="the namespace's authorization rule with Manage, Send and Listen (default RootManageSharedAccessKey)")
    e = sub.add_parser("export", help="write the planted set as a Splunk lookup, an Elasticsearch lookup index or ElastAlert rules")
    e.add_argument("--state", default="decoy-state.json")
    e.add_argument("--splunk", metavar="CSV", help="file for the Splunk lookup, such as decoy_assets.csv")
    e.add_argument("--elastic", metavar="NDJSON", help="file of _bulk lines, such as decoy-assets.ndjson")
    e.add_argument("--elastic-index", default=ELASTIC_INDEX, help=f"lookup index name (default {ELASTIC_INDEX})")
    e.add_argument("--elastalert", metavar="DIR", help="folder for ElastAlert rule files for OpenSearch, one per decoy and rule")
    e.add_argument("--elastalert-settings", metavar="JSON",
                   help="your index patterns and field names for the ElastAlert rules (see decoys/elastalert/settings.json)")
    sub.add_parser("pools", help="print the built-in word pools as JSON")
    args = ap.parse_args()

    if args.cmd == "pools":
        print(json.dumps(POOLS, indent=2))
    elif args.cmd == "roll":
        found = learn(Az()) if args.learn else {}
        domain = args.domain or found.get("domain")
        if not domain:
            sys.exit("Give --domain contoso.com, or use --learn to read it from the tenant.")
        if args.learn:
            print(f"Read {found['users_read']} users: domain {found['domain']}, name pattern "
                  f"{found['pattern'] or 'not clear'}, service prefix {found['service_prefix'] or 'none seen'}.")
        azure = {}
        if args.learn and (args.vaults or args.storage or args.sql):
            az = Az()
            sub = args.subscription or az.cli(["account", "show", "--query", "id", "-o", "tsv"])
            azure = learn_azure(az, sub)
            print(f"Read {azure['groups_read']} resource groups, {azure['vaults_read']} vaults, {azure['storage_read']} storage accounts and {azure['sql_read']} SQL servers: resource groups "
                  f"{ {'prefix': 'rg-name', 'suffix': 'name-rg'}.get(azure['rg_style'], 'plain') }, region {azure['location']}.")
        if args.location:
            azure["location"] = args.location
        canaries = [v.strip() for v in args.canary_vaults.split(",") if v.strip()]
        canary_vaults = learn_canary_vaults(Az(), canaries) if canaries and args.learn else {v: [] for v in canaries}
        if args.vaults and not args.apps:
            sys.exit("A decoy vault is reached through a honey application: keep --apps at 1 or more.")
        plan = roll(args.seed or secrets.token_hex(6), load_pools(args.pools), domain.lower(), found.get("pattern"),
                    found.get("service_prefix"), found.get("taken"), args.users, args.apps, args.documents,
                    args.vaults, azure, args.aws_keys, args.files, args.storage, args.sql, canary_vaults)
        Path(args.out).write_text(json.dumps(plan, indent=2), encoding="utf-8")
        os.chmod(args.out, 0o600)
        show(plan)
        print(f"Saved to {args.out}. Roll again for another set, or edit the file, then run `python3 decoy.py plant`.")
    elif args.cmd == "plant":
        if bool(args.workspace) != bool(args.resource_group):
            sys.exit("Give -w and -g together.")
        if not args.workspace and not args.event_hub:
            try:  # a hint only: where Entra ID already streams its logs, if az can say
                hubs = [] if args.dry_run else entra_event_hubs(Az())
            except SystemExit:
                hubs = []
            sys.exit("Give a Sentinel workspace (-w and -g), an event hub (--event-hub namespace/hub) for Splunk or Elastic, or both."
                     + (f" Entra ID already streams its logs to {', '.join(hubs)}." if hubs else ""))
        plant(args)
    elif args.cmd == "export":
        export(args)
    else:
        if bool(args.workspace) != bool(args.resource_group):
            sys.exit("Give -w and -g together.")
        remove(args)


if __name__ == "__main__":
    main()
