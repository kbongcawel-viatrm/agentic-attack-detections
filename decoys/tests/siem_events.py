"""Test decoys and raw log records for the Splunk and Elastic decoy searches.

The records are what the sources deliver before any add-on or integration touches them: Entra ID, Azure activity and
resource logs as diagnostic settings write them to an event hub, CloudTrail records as they are in the S3 files, and
Microsoft 365 audit records as the Management Activity API returns them. decoys/tests/run_splunk.py sends them to Splunk
under the add-ons' sourcetypes; decoys/tests/run_elastic.py sends them through the Elastic integrations' own ingest
pipelines. Both then check that every search finds the hits and none of the near misses.
"""
import datetime as dt
import uuid

TENANT = "8d0f3c1e-0000-4000-8000-00000000aaaa"
SUB = "3f041b6d-0000-4000-8000-00000000bbbb"
PLANTER = "planter@contoso.com"
ATTACKER_IP = "203.0.113.50"
OTHER_IP = "198.51.100.20"


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def decoys(now):
    """(rows, ids): lookup rows in decoy.py's column order, and the values the records use."""
    old, new = stamp(now - dt.timedelta(hours=3)), stamp(now - dt.timedelta(minutes=10))
    v = {
        "upn": "dana.whitlock@contoso.com", "user_oid": "6a1f0c2e-1111-4111-8111-000000000001",
        "upn2": "lee.marsh@contoso.com", "user2_oid": "6a1f0c2e-1111-4111-8111-000000000002",
        "app_id": "c0ffee00-2222-4222-8222-000000000003", "app_oid": "c0ffee00-2222-4222-8222-000000000004",
        "doc": "Q3 Access Review.xlsx",
        "key": "AKIAQX3EXAMPLE7DECOY1", "iam_user": "svc-backup-sync",
        "vault": f"/subscriptions/{SUB}/resourceGroups/rg-shared-kv/providers/Microsoft.KeyVault/vaults/kv-shared-ops",
        "vault2": f"/subscriptions/{SUB}/resourceGroups/rg-app-kv/providers/Microsoft.KeyVault/vaults/kv-app-cfg",
        "canary": "https://kv-prod-apps.vault.azure.net/secrets/sql-admin-password",
        "real_vault": f"/subscriptions/{SUB}/resourceGroups/rg-prod/providers/Microsoft.KeyVault/vaults/kv-prod-apps",
        "sql": f"/subscriptions/{SUB}/resourceGroups/rg-crm-data/providers/Microsoft.Sql/servers/sql-crm-reporting",
        "login": "svc_reporting",
        "storage": f"/subscriptions/{SUB}/resourceGroups/rg-tfstate/providers/Microsoft.Storage/storageAccounts/sttfstateops01",
    }
    def row(key, kind, lid, name, on=old):
        return [key.lower(), kind, lid, "chain-test", name, on, PLANTER]
    rows = [
        row(v["upn"], "entra_user", "DC-user", "Dana Whitlock"),
        row(v["user_oid"], "entra_object", "DC-user", "Dana Whitlock"),
        row(v["upn2"], "entra_user", "DC-user2", "Lee Marsh", new),
        row(v["user2_oid"], "entra_object", "DC-user2", "Lee Marsh", new),
        row(v["app_id"], "entra_app", "DC-app", "Backup Sync"),
        row(v["app_oid"], "entra_object", "DC-app", "Backup Sync"),
        row(v["doc"], "m365_document", "DC-doc", v["doc"]),
        row(v["key"], "aws_access_key", "DC-aws", v["iam_user"]),
        row(v["iam_user"], "aws_iam_user", "DC-aws", v["iam_user"]),
        row(v["vault"], "azure_keyvault", "DC-vault", "kv-shared-ops"),
        row(v["vault2"], "azure_keyvault", "DC-vault2", "kv-app-cfg", new),
        row(v["canary"], "azure_keyvault_secret", "DC-canary", "kv-prod-apps/sql-admin-password", new),
        row(v["sql"], "azure_sql", "DC-sql", "sql-crm-reporting"),
        row(v["login"], "sql_login", "DC-sql", "sql-crm-reporting"),
        row(v["storage"], "azure_storage", "DC-storage", "sttfstateops01", new),
    ]
    return rows, v


# ----- raw records -----------------------------------------------------------------------------------------------

def _azure(t, **kw):
    return {"time": t.strftime("%Y-%m-%dT%H:%M:%S.%f0Z"), "correlationId": str(uuid.uuid4()), **kw}


def signin(t, upn, ip, code=50057, reason="User account is disabled."):
    return _azure(t, resourceId=f"/tenants/{TENANT}/providers/Microsoft.aadiam", operationName="Sign-in activity",
                  operationVersion="1.0", category="SignInLogs", tenantId=TENANT, resultType=str(code),
                  resultSignature="None", resultDescription=reason, callerIpAddress=ip, identity=upn.split("@")[0],
                  Level=4, location="AU", properties={
                      "id": str(uuid.uuid4()), "createdDateTime": t.isoformat(), "userDisplayName": upn.split("@")[0],
                      "userPrincipalName": upn, "userId": str(uuid.uuid4()), "appId": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
                      "appDisplayName": "Azure Portal", "ipAddress": ip, "clientAppUsed": "Browser",
                      "userAgent": "python-requests/2.32.3", "isInteractive": True,
                      "status": {"errorCode": code, "failureReason": reason}})


def sp_signin(t, app_id, ip, code=0):
    return _azure(t, resourceId=f"/tenants/{TENANT}/providers/Microsoft.aadiam", operationName="Sign-in activity",
                  operationVersion="1.0", category="ServicePrincipalSignInLogs", tenantId=TENANT, resultType=str(code),
                  resultSignature="None", callerIpAddress=ip, Level=4, location="AU", properties={
                      "id": str(uuid.uuid4()), "createdDateTime": t.isoformat(), "appId": app_id,
                      "servicePrincipalId": str(uuid.uuid4()), "servicePrincipalName": "Backup Sync",
                      "resourceDisplayName": "Microsoft Graph", "resourceId": str(uuid.uuid4()), "ipAddress": ip,
                      "status": {"errorCode": code}})


def audit(t, op, target_id, actor="intruder@contoso.com"):
    return _azure(t, resourceId=f"/tenants/{TENANT}/providers/Microsoft.aadiam", operationName=op, operationVersion="1.0",
                  category="AuditLogs", tenantId=TENANT, resultSignature="None", Level=4, properties={
                      "id": "Directory_" + uuid.uuid4().hex[:8], "category": "UserManagement", "correlationId": str(uuid.uuid4()),
                      "result": "success", "resultReason": "", "activityDisplayName": op, "activityDateTime": t.isoformat(),
                      "loggedByService": "Core Directory", "operationType": "Update",
                      "initiatedBy": {"user": {"id": str(uuid.uuid4()), "userPrincipalName": actor, "ipAddress": ATTACKER_IP}},
                      "targetResources": [{"id": target_id, "displayName": "target", "type": "User", "modifiedProperties": []}]})


def keyvault(t, resource_id, op, item="", caller_upn=None, caller_app=None, status=200, ip=ATTACKER_IP):
    claim = {"http://schemas.microsoft.com/identity/claims/objectidentifier": str(uuid.uuid4())}
    if caller_upn:
        claim["upn"] = caller_upn
    if caller_app:
        claim["appid"] = caller_app
    return _azure(t, resourceId=resource_id.upper(), operationName=op, operationVersion="7.4", category="AuditEvent",
                  resultType="Success", resultSignature="OK" if status == 200 else "Forbidden", durationMs="11",
                  callerIpAddress=ip, identity={"claim": claim}, properties={
                      "id": item, "clientInfo": "azsdk-python-keyvault-secrets/4.8.0", "httpStatusCode": status,
                      "requestUri": (item or "https://vault.azure.net/") + "?api-version=7.4", "isAccessPolicyMatch": True})


def storage_blob(t, account_id, op, object_key, requester=None, status=200, ip=ATTACKER_IP):
    account = account_id.rsplit("/", 1)[1]
    identity = {"type": "OAuth", "requester": requester} if requester else {"type": "AccountKey", "tokenHash": "key1(0A1B2C)"}
    return _azure(t, resourceId=account_id + "/blobServices/default", category="StorageRead" if op.startswith(("Get", "List")) else "StorageWrite",
                  operationName=op, operationVersion="2023-11-03", schemaVersion="1.0", statusCode=status,
                  statusText="Success" if status < 300 else "AuthorizationFailure", durationMs=4, callerIpAddress=f"{ip}:51734",
                  identity=identity, location="australiaeast", protocol="HTTPS",
                  resourceType="Microsoft.Storage/storageAccounts/blobServices",
                  uri=f"https://{account}.blob.core.windows.net{object_key[len(account) + 1:]}", properties={
                      "accountName": account, "userAgentHeader": "azsdk-python-storage-blob/12.19.0", "serviceType": "blob",
                      "objectKey": object_key, "requestHeaderSize": 512})


def activity(t, resource_id, op, upn, ip=ATTACKER_IP):
    return _azure(t, resourceId=resource_id.upper(), operationName=op, category="Administrative", resultType="Success",
                  resultSignature="Succeeded.OK", callerIpAddress=ip, level="Information", identity={
                      "authorization": {"scope": resource_id, "action": op.lower()},
                      "claims": {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": upn,
                                 "http://schemas.microsoft.com/identity/claims/objectidentifier": str(uuid.uuid4()),
                                 "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46"}},
                  properties={"statusCode": "OK", "eventCategory": "Administrative", "entity": resource_id})


def sql_audit(t, server_id, login, action="DBAF", database="crm_core", ip=ATTACKER_IP):
    server = server_id.rsplit("/", 1)[1]
    return _azure(t, resourceId=(server_id + "/databases/master").upper(), category="SQLSecurityAuditEvents",
                  operationName="AuditEvent", properties={
                      "event_time": t.isoformat(), "action_id": action + " ", "action_name": "DATABASE AUTHENTICATION FAILED",
                      "succeeded": "false" if action == "DBAF" else "true", "server_principal_name": login, "client_ip": ip,
                      "application_name": "Microsoft SQL Server Management Studio", "database_name": database,
                      "server_instance_name": server, "session_id": 0, "sequence_number": 1,
                      "additional_information": "<login_information><error_code>18456</error_code><error_state>5</error_state></login_information>"})


def cloudtrail(t, key, source, name, params=None, error=None, user="svc-backup-sync"):
    r = {"eventVersion": "1.09", "userIdentity": {
            "type": "IAMUser", "principalId": "AIDAQX3EXAMPLEUSER01", "arn": f"arn:aws:iam::111122223333:user/{user}",
            "accountId": "111122223333", "accessKeyId": key, "userName": user},
         "eventTime": stamp(t), "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
         "sourceIPAddress": ATTACKER_IP, "userAgent": "aws-cli/2.17.0 md/arch#x86_64", "requestParameters": params,
         "responseElements": None, "requestID": str(uuid.uuid4()), "eventID": str(uuid.uuid4()), "readOnly": name.startswith(("Get", "List")),
         "eventType": "AwsApiCall", "managementEvent": True, "recipientAccountId": "111122223333", "eventCategory": "Management"}
    if error:
        r["errorCode"], r["errorMessage"] = error, "User is not authorized to perform this operation with an explicit deny"
    return r


def o365(t, op, file_name, user="mallory@contoso.com", workload="SharePoint"):
    site = "https://contoso.sharepoint.com/sites/IT-Ops/"
    return {"CreationTime": t.strftime("%Y-%m-%dT%H:%M:%S"), "Id": str(uuid.uuid4()), "Operation": op,
            "OrganizationId": TENANT, "RecordType": 6, "UserKey": "i:0h.f|membership|1003", "UserType": 0, "Version": 1,
            "Workload": workload, "ClientIP": ATTACKER_IP, "ObjectId": f"{site}Shared Documents/{file_name}", "UserId": user,
            "CorrelationId": str(uuid.uuid4()), "EventSource": "SharePoint", "ItemType": "File", "ListItemUniqueId": str(uuid.uuid4()),
            "Site": str(uuid.uuid4()), "WebId": str(uuid.uuid4()), "SiteUrl": site, "SourceFileExtension": file_name.rsplit(".", 1)[-1],
            "SourceFileName": file_name, "SourceRelativeUrl": "Shared Documents", "UserAgent": "Mozilla/5.0 (X11; Linux x86_64)"}


# ----- the cases -------------------------------------------------------------------------------------------------

def cases(now):
    """(rows, records, expected). records: [(source, raw record)] where source is signin, audit, activity, resource,
    cloudtrail or o365. expected: rule stem -> sorted decoy ids of the result rows it must return."""
    rows, v = decoys(now)
    t = now - dt.timedelta(minutes=5)
    rec = []
    add = lambda src, r: rec.append((src, r))  # noqa: E731
    # Sign-ins: the honey user from the intruder's address; someone else is a miss.
    add("signin", signin(t, v["upn"].upper(), ATTACKER_IP))
    add("signin", signin(t, "real.person@contoso.com", OTHER_IP, 0, ""))
    add("signin", sp_signin(t, v["app_id"], ATTACKER_IP))
    add("signin", sp_signin(t, "11111111-9999-4999-8999-000000000000", OTHER_IP))
    # Directory changes: the old honey user changed is a hit; the user planted ten minutes ago is the planting run.
    add("audit", audit(t, "Reset user password", v["user_oid"]))
    add("audit", audit(t, "Update user", v["user2_oid"], PLANTER))
    add("audit", audit(t, "Update user", "aaaaaaaa-0000-4000-8000-000000000000"))
    # Documents: a download is a hit; the upload and other files are not.
    add("o365", o365(t, "FileDownloaded", v["doc"]))
    add("o365", o365(t, "FileUploaded", v["doc"], PLANTER))
    add("o365", o365(t, "FileDownloaded", "Budget 2027.xlsx"))
    # AWS: any call with the key; IAM changes to the user, but not its reads.
    add("cloudtrail", cloudtrail(t, v["key"], "sts.amazonaws.com", "GetCallerIdentity"))
    add("cloudtrail", cloudtrail(t, "AKIAOTHEREXAMPLE0001", "s3.amazonaws.com", "ListBuckets", user="ci-deploy"))
    add("cloudtrail", cloudtrail(t, "ASIAOTHEREXAMPLE0002", "iam.amazonaws.com", "CreateAccessKey",
                                 {"userName": v["iam_user"]}, user="intruder"))
    add("cloudtrail", cloudtrail(t, "ASIAOTHEREXAMPLE0002", "iam.amazonaws.com", "GetUser", {"userName": v["iam_user"]}, user="intruder"))
    add("cloudtrail", cloudtrail(t, "ASIAOTHEREXAMPLE0002", "iam.amazonaws.com", "CreateAccessKey", {"userName": "ci-deploy"}, user="intruder"))
    # Decoy vaults: a secret read is a hit, Azure's own Vault* calls and the 401 challenge are not, and the planter is
    # skipped for an hour on the vault planted ten minutes ago, but anyone else is still a hit there.
    secret = "https://kv-shared-ops.vault.azure.net/secrets/sql-sa-password/0a1b2c3d"
    add("resource", keyvault(t, v["vault"], "SecretGet", secret, caller_app=v["app_id"]))
    add("resource", keyvault(t, v["vault"], "VaultGet", caller_upn="admin@contoso.com"))
    add("resource", keyvault(t, v["vault"], "Authentication", status=401))
    add("resource", keyvault(t, v["vault2"], "SecretSet", "https://kv-app-cfg.vault.azure.net/secrets/x/1", caller_upn=PLANTER))
    add("resource", keyvault(t, v["vault2"], "SecretList", "https://kv-app-cfg.vault.azure.net/secrets", caller_upn="mallory@contoso.com", status=403))
    add("resource", keyvault(t, v["real_vault"], "SecretGet", "https://kv-prod-apps.vault.azure.net/secrets/app-key/9f9f", caller_app="app-real"))
    # Canary: its read is a hit (the planter wrote it, and that is skipped); another secret in the same vault is not.
    add("resource", keyvault(t, v["real_vault"], "SecretGet", v["canary"] + "/77aa88bb", caller_upn="mallory@contoso.com"))
    add("resource", keyvault(t, v["real_vault"], "SecretSet", v["canary"] + "/77aa88bb", caller_upn=PLANTER))
    # Storage: a blob read with the account key and a key listing are hits; the planter's upload is skipped.
    account = v["storage"].rsplit("/", 1)[1]
    add("resource", storage_blob(t, v["storage"], "GetBlob", f"/{account}/tfstate/prod.tfstate"))
    add("resource", storage_blob(t, v["storage"], "PutBlob", f"/{account}/tfstate/prod.tfstate", {"upn": PLANTER}, 201, OTHER_IP))
    add("resource", storage_blob(t, v["storage"].replace("sttfstateops01", "stappdata01"), "GetBlob", "/stappdata01/data/a.json"))
    add("activity", activity(t, v["storage"], "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", "mallory@contoso.com"))
    add("activity", activity(t, v["storage"], "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", PLANTER, OTHER_IP))
    # SQL: a failed login on the decoy server, and the bait login on another audited server, are hits.
    add("resource", sql_audit(t, v["sql"], "sa"))
    add("resource", sql_audit(t, v["sql"].replace("sql-crm-reporting", "sql-erp-prod"), v["login"].upper(), ip=OTHER_IP))
    add("resource", sql_audit(t, v["sql"].replace("sql-crm-reporting", "sql-erp-prod"), "app_erp", "DBAS"))
    add("resource", sql_audit(t, v["sql"], "sa", "SCH"))
    expected = {
        "honey-user-sign-in-attempt": ["DC-user"],
        "honey-application-sign-in": ["DC-app"],
        "honey-directory-object-changed": ["DC-user"],
        "honey-document-touched": ["DC-doc"],
        "honey-aws-key-used": ["DC-aws"],
        "honey-aws-user-changed": ["DC-aws"],
        "honey-key-vault-accessed": ["DC-vault", "DC-vault2"],
        "honey-canary-secret-read": ["DC-canary"],
        "honey-storage-accessed": ["DC-storage", "DC-storage"],  # the blob read and the key listing, from one address
        "honey-sql-server-login": ["DC-sql", "DC-sql"],
    }
    return rows, rec, expected
