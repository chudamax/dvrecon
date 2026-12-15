#!/usr/bin/env python3
"""
Dataverse / Dynamics 365 Security Assessment Tool  --  READ-ONLY
================================================================
Version 2.0

An authorised, read-only security assessment of a Microsoft Dataverse /
Dynamics 365 (online or on-premises/IFD) environment. Every HTTP request this
tool issues is a GET. Nothing is created, updated or deleted at any point.

WHAT IT DOES
------------
  Discovery      service document, $metadata, EntityDefinitions, attribute
                 metadata, publisher prefixes, solutions, WhoAmI
  Authorisation  security roles, privileges, role-privilege map, field
                 security profiles, your own effective access, impersonation
  Exposure       a curated set of sensitive platform tables that a normal
                 business user should never be able to read (plugin
                 assemblies, secure configurations, audit log, SSRS report
                 definitions, plugin trace logs, attachments, ...)
  Secrets        every byte of data retrieved is run through a layered
                 detector: field-name keywords, high-confidence value
                 patterns (AWS keys, Azure connection strings, JWTs, PEM
                 blocks, SQL connection strings, URLs with inline creds) and
                 a Shannon-entropy check for unlabelled high-entropy tokens
  Reporting      a self-contained HTML assessment report with severity-rated
                 findings, an explanation of what each check does and why it
                 matters, business impact, remediation guidance and vendor
                 references, plus a full methodology appendix and a
                 reproducible request log

SAFETY MODEL
------------
  * GET only. OData Actions are enumerated and documented but NEVER invoked.
  * OData Functions are side-effect-free by convention; only zero-argument
    custom Functions are probed, and only when --probe-functions is passed.
  * Discovery of other organisations on the same deployment is reported but
    never followed. Use --allowed-hosts to hard-pin the engagement scope.
  * Service protection limits (HTTP 429) are honoured with Retry-After, so a
    throttled request is never silently recorded as "access denied".

AUTHENTICATION (pick ONE, or supply nothing)
--------------------------------------------
  nothing                      no Authorization header; relies on an auto-
                               authenticating proxy (CNTLM/Px/Burp Platform
                               Auth) or genuine anonymous access
  --username/--password        direct NTLM (pip install requests_ntlm)
  --cookie / --cookie-file     replay a captured authenticated web session
  --token                      OAuth2 Bearer (Entra ID / online)

QUICK START
-----------
  # Core read-only assessment + report
  python3 dataverse_recon.py --base-url https://host/OrgName --html

  # Full assessment through Burp, including the deep content probes
  python3 dataverse_recon.py \\
      --base-url https://host/OrgName \\
      --cookie "ReqClientId=...; orgId=..." \\
      --proxy 127.0.0.1:8080 \\
      --check-access --deep --test-impersonation --html \\
      --out-dir ./assessment

  # Is anything reachable with no credentials at all?
  python3 dataverse_recon.py --base-url https://host/OrgName --anon-baseline --html

AUTHORISATION REMINDER
----------------------
Only run this against an environment you have written permission to test.
"""

import argparse
import base64
import csv
import gzip
import html
import json
import math
import os
import re
import sys
import time
import uuid
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from urllib.parse import urlparse, quote
from xml.etree import ElementTree as ET

import requests
import urllib3

try:
    from requests_ntlm import HttpNtlmAuth
except ImportError:
    HttpNtlmAuth = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TOOL_NAME = "Dataverse / Dynamics 365 Security Assessment"
TOOL_VERSION = "2.0"
API_VERSION = "v9.1"

NS = {"edm": "http://docs.oasis-open.org/odata/ns/edm"}
DEFAULT_CUSTOM_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,14}_")

# ---------------------------------------------------------------------------
# Severity / status vocabulary
# ---------------------------------------------------------------------------

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}

# Status of a single check after it has run.
ST_OPEN = "OPEN"            # the issue is present -> this is a finding
ST_PASS = "PASS"            # the control held (e.g. correctly denied)
ST_INFO = "INFO"            # informational observation, not a weakness
ST_SKIPPED = "SKIPPED"      # not run (flag not supplied / prerequisite absent)
ST_ERROR = "ERROR"          # could not be determined (network/parse failure)
ST_THROTTLED = "THROTTLED"  # inconclusive: service protection limits hit


# ---------------------------------------------------------------------------
# CHECK CATALOGUE
# ---------------------------------------------------------------------------
# The knowledge base behind the report. Every check carries the text that a
# reader of the report needs in order to understand it without already knowing
# Dataverse: what was tested, why it matters, what an attacker gains, and how
# to fix it. Findings reference these entries by id, so the narrative stays
# consistent between runs and the report can explain a PASSED check as readily
# as a failed one.
# ---------------------------------------------------------------------------

CHECK_CATALOG = OrderedDict()


def _check(cid, title, category, severity, what, why, impact, remediation,
           references=(), cwe=None):
    CHECK_CATALOG[cid] = {
        "id": cid, "title": title, "category": category, "severity": severity,
        "what": what, "why": why, "impact": impact, "remediation": remediation,
        "references": list(references), "cwe": cwe,
    }


DOC_WEBAPI = ("Dataverse Web API reference",
              "https://learn.microsoft.com/power-apps/developer/data-platform/webapi/overview")
DOC_SECROLE = ("Security roles and privileges in Dataverse",
               "https://learn.microsoft.com/power-platform/admin/security-roles-privileges")
DOC_FLS = ("Field-level security in Dataverse",
           "https://learn.microsoft.com/power-platform/admin/field-level-security")
DOC_PLUGIN = ("Register a plug-in / secure configuration",
              "https://learn.microsoft.com/power-apps/developer/data-platform/register-plug-in")
DOC_ENVVAR = ("Environment variables for Dataverse",
              "https://learn.microsoft.com/power-apps/maker/data-platform/environmentvariables")
DOC_IMPERSONATE = ("Impersonate another user using the Web API",
                   "https://learn.microsoft.com/power-apps/developer/data-platform/webapi/impersonate-another-user-web-api")
DOC_LIMITS = ("Service protection API limits",
              "https://learn.microsoft.com/power-apps/developer/data-platform/api-limits")
DOC_PORTAL = ("Power Pages table permissions",
              "https://learn.microsoft.com/power-pages/security/table-permissions")

# --- Discovery / information disclosure -----------------------------------

_check(
    "DISC-001", "Service document enumerates every table in the environment",
    "Information Disclosure", "LOW",
    "Requests the OData service document at /api/data/%s/, which lists the "
    "EntitySet name of every table published in the environment." % API_VERSION,
    "The service document requires no metadata privilege, so it is reachable by "
    "any authenticated principal. It is the cheapest possible way for an "
    "attacker to obtain a complete inventory of the environment's tables, "
    "including every bespoke table built for this organisation, whose names "
    "frequently describe the business process and the data they hold.",
    "An attacker with any valid credential learns the full table inventory and "
    "can target bespoke tables directly, bypassing the application UI and any "
    "logic it enforces. This is reconnaissance rather than data loss on its "
    "own, but it is the first step of nearly every Dataverse attack chain.",
    "This behaviour is by design in Dataverse and cannot be disabled. Treat it "
    "as a given when threat-modelling: assume any authenticated user knows "
    "every table name, and never rely on an obscure table name as a security "
    "control. Enforce access at the privilege and row level instead.",
    [DOC_WEBAPI], "CWE-200",
)

_check(
    "DISC-002", "Entity metadata readable (EntityDefinitions)",
    "Information Disclosure", "LOW",
    "Reads the EntityDefinitions metadata collection to obtain the logical "
    "name, display name, custom/built-in flag, EntitySet name and numeric "
    "ObjectTypeCode of every table.",
    "EntityDefinitions is governed by the 'Read' privilege on Entity metadata, "
    "which most security roles grant because the application needs it. The "
    "ObjectTypeCode values it returns map directly to the numeric 'etc' "
    "parameter used in classic UI URLs, giving an attacker a ready-made "
    "lookup table for navigating to any table through the legacy interface.",
    "Full schema disclosure. Combined with attribute metadata this reveals "
    "column names, which is how an attacker locates credential-bearing "
    "columns before ever reading a row of data.",
    "Metadata read access is generally required for the platform to function "
    "and is rarely worth restricting. Instead, ensure that discovering a "
    "table's name and shape grants no ability to read its contents: review "
    "table privileges and row-level access scopes for every custom table.",
    [DOC_WEBAPI, DOC_SECROLE], "CWE-200",
)

_check(
    "DISC-003", "Attribute (column) metadata reveals credential-bearing columns",
    "Information Disclosure", "MEDIUM",
    "Enumerates column metadata for custom tables and matches column names "
    "against a credential keyword list (password, apikey, secret, token, "
    "connectionstring, ...).",
    "Column names are metadata, not data, so they are readable even for tables "
    "whose rows are denied to the current principal. A column literally named "
    "'new_apikey' or 'contoso_clientsecret' tells an attacker exactly where to focus "
    "and strongly suggests that credentials are stored in the application's "
    "own data rather than in a secret store.",
    "An attacker can target credential storage precisely, and knows which "
    "tables to attempt to reach through sharing, impersonation or related-"
    "table traversal even when direct reads are blocked.",
    "Do not store credentials in ordinary Dataverse columns. Move them to "
    "environment variables backed by Azure Key Vault, or to plug-in secure "
    "configuration. Where a secret column must exist, protect it with a field "
    "security profile and confirm the profile is enforced for all non-admin "
    "roles.",
    [DOC_ENVVAR, DOC_FLS], "CWE-200",
)

_check(
    "DISC-004", "Deployment discovery exposes other organisations",
    "Information Disclosure", "MEDIUM",
    "Probes the discovery endpoints (/api/discovery/.../Instances and the "
    "legacy /XRMServices/2011/Discovery.svc) to see whether the current "
    "identity can enumerate other organisations on the same deployment.",
    "A deployment commonly hosts several organisations -- production, test, "
    "training, and historical copies. Discovery reveals their names and "
    "endpoint URLs. Non-production copies routinely hold full production data "
    "with weaker access control and no monitoring.",
    "An attacker pivots from an in-scope organisation to sibling "
    "organisations, which often host the same data under materially weaker "
    "controls. A test copy of production is a common route to a full data set.",
    "Restrict discovery where the deployment supports it, and treat every "
    "non-production organisation as holding production data: apply equivalent "
    "role design, and scrub or mask data when refreshing a sandbox from "
    "production.",
    [("Discovery service", "https://learn.microsoft.com/power-apps/developer/data-platform/webapi/discover-url-organization-web-api")],
    "CWE-200",
)

_check(
    "DISC-005", "Legacy endpoints are reachable",
    "Attack Surface", "MEDIUM",
    "Probes deprecated service endpoints that remain enabled on many "
    "deployments, in particular the 2011 SOAP organisation service, the "
    "legacy OData v2 OrganizationData.svc endpoint, and earlier Web API "
    "versions (v8.0 to v9.2).",
    "Authorisation is enforced along different code paths on these older "
    "endpoints. A restriction applied and tested on the current Web API is not "
    "necessarily applied on the 2011 SOAP service, and the legacy REST "
    "endpoint has historically returned data the modern API refuses. They also "
    "tend to fall outside monitoring and WAF rules written for /api/data/.",
    "An attacker reaches data or operations through an unmonitored, "
    "less-restricted interface, defeating controls that were verified only "
    "against the current API version.",
    "Disable deprecated endpoints where the platform allows it, and ensure "
    "monitoring, rate limiting and WAF coverage apply to every API path rather "
    "than only to the current /api/data/ route. Re-test any access-control "
    "change against each enabled endpoint, not just the newest one.",
    [DOC_WEBAPI], "CWE-749",
)

_check(
    "ENUM-001", "Full user directory readable (systemusers)",
    "Information Disclosure", "MEDIUM",
    "Reads the systemusers table, following pagination, to retrieve full "
    "names, domain logon names, e-mail addresses and GUIDs for every user "
    "account in the environment.",
    "Most security roles grant organisation-scoped read on the user table so "
    "that lookups and assignment UIs work. The result is a complete, "
    "machine-readable staff directory that includes domain logon names in "
    "DOMAIN\\\\user form -- precisely the input required for password "
    "spraying against the identity provider, and for targeted phishing.",
    "An attacker obtains a complete list of valid usernames and e-mail "
    "addresses. On-premises, the domainname column yields Active Directory "
    "logon names directly, enabling credential attacks against AD. The GUIDs "
    "also seed any impersonation attempt (see IMPR-001).",
    "Constrain read access on the user table to Business Unit scope where the "
    "application permits it, and remove organisation-scoped read from roles "
    "that do not need a global directory. Where a global lookup is genuinely "
    "required, consider exposing a filtered view rather than the full table. "
    "Ensure the identity provider enforces MFA and lockout, since the username "
    "list must be assumed to be known.",
    [DOC_SECROLE], "CWE-200",
)

# --- Authorisation ---------------------------------------------------------

_check(
    "IMPR-001", "User impersonation is possible",
    "Privilege Escalation", "CRITICAL",
    "Issues WhoAmI() with an impersonation header (MSCRMCallerID on-premises, "
    "CallerObjectId online) set to another user's identifier, and compares the "
    "returned UserId against the authenticated identity. A changed UserId "
    "proves the request executed as the impersonated user.",
    "Impersonation is gated by the prvActOnBehalfOfAnotherUser privilege, which "
    "is intended for a small number of integration service accounts. When it "
    "is granted to an interactive user or to a broadly-assigned role, that "
    "principal can execute any request as any other user in the environment -- "
    "including system administrators -- simply by adding one HTTP header.",
    "Complete authorisation bypass. An attacker who compromises this account "
    "inherits the privileges of every user in the environment, reads all data "
    "regardless of row-level scope, and performs write operations that are "
    "attributed in the audit log to the impersonated victim rather than to the "
    "attacker, frustrating incident response.",
    "Audit every role that grants 'Act on Behalf of Another User' and remove "
    "it from all roles except dedicated, non-interactive integration "
    "identities. Those identities should use certificate or managed-identity "
    "authentication, be excluded from interactive sign-in, and be monitored. "
    "Alert on any use of the impersonation headers by a principal outside the "
    "approved integration set.",
    [DOC_IMPERSONATE, DOC_SECROLE], "CWE-269",
)

_check(
    "AUTHZ-001", "Role-privilege map readable (roleprivileges)",
    "Information Disclosure", "MEDIUM",
    "Reads the roleprivileges association table, which records exactly which "
    "privileges each security role grants and at what depth.",
    "This is the authorisation model of the environment in machine-readable "
    "form. An attacker who can read it does not need to probe for weak points: "
    "they can compute which role is over-permissioned, which account to target "
    "for escalation, and which tables are reachable, before sending a single "
    "data request.",
    "The attacker's reconnaissance cost collapses. Combined with the user "
    "directory and the user-role association, it yields a precise map from "
    "'compromise this account' to 'obtain these privileges'.",
    "Remove read access to the role and privilege metadata tables from "
    "non-administrative roles. There is rarely a business reason for an "
    "ordinary user to read the privilege model.",
    [DOC_SECROLE], "CWE-200",
)

_check(
    "AUTHZ-002", "Field security profiles reveal protected columns",
    "Information Disclosure", "LOW",
    "Reads fieldsecurityprofiles and fieldpermissions to determine which "
    "columns the organisation has classified as sensitive, and whether the "
    "current principal is within a profile that can read them.",
    "Field-level security is the control used to protect individual columns "
    "such as national identifiers, salary or API keys. The profile "
    "configuration is itself a precise index of what the organisation "
    "considers its most sensitive data.",
    "An attacker is handed a prioritised target list of the most sensitive "
    "columns in the environment, and can see which roles are permitted to read "
    "them -- and therefore which accounts are worth compromising.",
    "Restrict read access on the field security configuration tables to "
    "administrators. Separately, verify that each secured column is actually "
    "enforced on read, update and create for every non-admin role, and that "
    "the restriction holds when the column is used in a $filter rather than a "
    "$select (see AUTHZ-003).",
    [DOC_FLS], "CWE-200",
)

_check(
    "AUTHZ-003", "Field-secured column is readable through a filter",
    "Access Control", "HIGH",
    "For each column protected by field-level security, compares the result of "
    "projecting the column ($select) against the result of filtering on it "
    "($filter with startswith). A column that is masked on projection but "
    "usable in a filter is vulnerable to blind extraction.",
    "Field-level security is enforced on the projection of a column but is not "
    "always enforced when the same column is used as a filter predicate. Where "
    "that is the case, an attacker recovers the value one character at a time "
    "by observing whether a filtered request returns a row -- the same "
    "technique as a blind SQL injection, but entirely within supported OData.",
    "A secured column can be read in full by an attacker who is only permitted "
    "to filter on it. Values protected by field-level security -- national "
    "identifiers, bank details, API keys -- are recoverable despite the "
    "control appearing to be correctly configured.",
    "Verify enforcement by testing filters, not just projections, for every "
    "secured column. Where the platform does not enforce the restriction on "
    "filters, remove the column from the principal's reachable surface "
    "altogether rather than relying on masking, and do not store secrets in "
    "Dataverse columns at all (see DISC-003).",
    [DOC_FLS], "CWE-200",
)

_check(
    "AUTHZ-004", "Restricted table reachable through a related table",
    "Access Control", "HIGH",
    "For each table that denies a direct read, retries the read through a "
    "navigation property from a table that is readable, using $expand, and "
    "through a FetchXML link-entity join.",
    "Table-level privileges are not always enforced consistently across "
    "relationship traversal. A principal denied a direct read of a table can "
    "often retrieve the same columns by expanding the relationship from a "
    "related table they are permitted to read, because the authorisation check "
    "is applied to the request's primary table.",
    "Table-level access control is bypassed. Data the organisation believes is "
    "restricted is retrievable in bulk through supported query syntax, with no "
    "exploitation primitive required beyond a well-formed URL.",
    "Treat relationship traversal as part of a table's attack surface: for "
    "every restricted table, confirm the restriction holds via $expand and via "
    "FetchXML link-entity from each related readable table. Where traversal "
    "leaks data, restrict the related table or remove the relationship from "
    "the principal's reachable surface.",
    [DOC_WEBAPI, DOC_SECROLE], "CWE-639",
)

_check(
    "AUTHZ-005", "Custom table readable by the tested identity",
    "Access Control", "INFO",
    "Performs a live GET against every custom table's EntitySet with a small "
    "$top, recording the HTTP status so that the result is an authoritative "
    "access matrix for the tested identity rather than an inference from the "
    "privilege model.",
    "The privilege model describes intent; a live request establishes fact. "
    "Differences between the two are where misconfiguration lives. This matrix "
    "is also the input to the secret scan, since only data actually retrieved "
    "can be examined for credentials.",
    "On its own this is an inventory rather than a weakness. It becomes a "
    "finding where a table reachable by this identity holds data the identity "
    "has no business reason to see -- which the table and column names, and "
    "the retrieved sample, make assessable.",
    "Review the access matrix against the role the tested identity holds. Any "
    "table readable without a business justification indicates an "
    "over-permissioned role, most often one granting organisation-scoped read "
    "where Business Unit or User scope would suffice.",
    [DOC_SECROLE], None,
)

# --- Sensitive platform tables --------------------------------------------

_check(
    "EXPO-001", "Plug-in secure configuration readable",
    "Credential Exposure", "CRITICAL",
    "Attempts to read the secureconfigurations table, which stores the secure "
    "configuration strings attached to registered plug-in steps.",
    "Secure configuration exists specifically so that a plug-in can hold a "
    "credential that ordinary users cannot read; the platform is expected to "
    "deny access to everyone but the plug-in runtime and administrators. If "
    "the table is readable, the single mechanism the platform provides for "
    "storing plug-in secrets has failed, and whatever the developers put there "
    "-- typically service credentials, API keys and connection strings for "
    "downstream systems -- is exposed in plaintext.",
    "Direct, immediate credential compromise. The credentials held here "
    "authenticate the platform to other systems, so the impact extends beyond "
    "Dataverse into every integrated system: ERP, payment providers, document "
    "stores, internal APIs. Lateral movement follows directly.",
    "Remove read access to secureconfigurations from every non-administrative "
    "role immediately, then treat every credential it contains as compromised "
    "and rotate it. Longer term, move plug-in secrets to Azure Key Vault "
    "referenced through environment variables, so that a repeat of this "
    "misconfiguration does not expose the secret itself.",
    [DOC_PLUGIN, DOC_ENVVAR], "CWE-522",
)

_check(
    "EXPO-002", "Plug-in assemblies readable (compiled code retrievable)",
    "Source Code Disclosure", "CRITICAL",
    "Attempts to read the pluginassemblies table. Its content column holds the "
    "base64-encoded compiled .NET assembly for each registered plug-in.",
    "The content column is the plug-in DLL itself. .NET assemblies decompile "
    "cleanly to near-original source, so a readable assembly hands an attacker "
    "the organisation's entire custom business logic: validation rules, "
    "integration endpoints, and any credential or connection string compiled "
    "into the code -- a common practice despite guidance against it.",
    "Complete disclosure of bespoke business logic and any hardcoded secrets "
    "within it. The attacker moves from black-box to full white-box knowledge "
    "of the application, enabling them to identify logic flaws offline and to "
    "extract embedded credentials for downstream systems.",
    "Remove read access to pluginassemblies from all non-administrative roles. "
    "Audit the assemblies for hardcoded credentials and rotate anything found, "
    "then move those values to Key Vault-backed environment variables or "
    "secure configuration so that assembly disclosure no longer implies "
    "credential disclosure.",
    [DOC_PLUGIN], "CWE-540",
)

_check(
    "EXPO-003", "SSRS report definitions readable (reports)",
    "Credential Exposure", "CRITICAL",
    "Attempts to read the reports table and extract the bodybinary column, "
    "which contains the raw RDL (Report Definition Language) XML of each "
    "SQL Server Reporting Services report, then scans that XML for data source "
    "definitions, connection strings and embedded queries.",
    "RDL files embed their data source definitions and the literal queries the "
    "report executes. On on-premises deployments these are frequently direct "
    "SQL connection strings against the organisation database, sometimes with "
    "credentials inline. The embedded queries also disclose the underlying "
    "database schema, including tables and columns never surfaced through the "
    "API.",
    "Disclosure of database connection strings and, where credentials are "
    "inline, direct database access that bypasses every Dataverse "
    "authorisation control. Even without credentials, the embedded SQL "
    "discloses the backing schema and is a reliable source of logic and data "
    "model intelligence.",
    "Remove read access to the reports table from non-administrative roles. "
    "Review every RDL for inline credentials and replace them with stored "
    "credentials or integrated authentication managed by the report server. "
    "Rotate any credential found in a report definition.",
    [("Reporting in Dynamics 365", "https://learn.microsoft.com/dynamics365/customerengagement/on-premises/analytics/reporting-analytics-with-dynamics-365")],
    "CWE-522",
)

_check(
    "EXPO-004", "Plug-in trace logs readable",
    "Information Disclosure", "HIGH",
    "Attempts to read the plugintracelog table, which stores diagnostic output "
    "and unhandled exception detail emitted by plug-ins and custom workflow "
    "activities.",
    "Trace logs are written by developers during debugging and are routinely "
    "left enabled in production. They contain exception stack traces and "
    "whatever the developer chose to log, which in practice includes request "
    "payloads, authentication headers, connection strings and tokens. Because "
    "the logging is deliberate, the data is often more sensitive than anything "
    "exposed through the tables themselves.",
    "Disclosure of internal implementation detail and, frequently, live "
    "credentials and tokens captured in log output. Stack traces also map the "
    "internal class structure and integration points, supporting further "
    "attack.",
    "Remove read access to plugintracelog from non-administrative roles, and "
    "set plug-in trace logging to 'Off' or 'Exception' rather than 'All' in "
    "production. Review existing log content for credentials, rotate anything "
    "exposed, and purge the table. Instruct developers not to log request "
    "payloads or headers.",
    [("Plug-in tracing", "https://learn.microsoft.com/power-apps/developer/data-platform/logging-tracing")],
    "CWE-532",
)

_check(
    "EXPO-005", "Audit log readable by a non-administrative identity",
    "Information Disclosure", "HIGH",
    "Attempts to read the audits table, the platform's historical record of "
    "who changed which column of which record, and when.",
    "The audit log is a compliance and investigation artefact intended for "
    "administrators and auditors. It records the previous and new value of "
    "changed columns, which means it can disclose historical values of columns "
    "the principal cannot currently read -- including columns later protected "
    "by field-level security, and values since corrected or redacted.",
    "An attacker reads historical values of data they are not authorised to "
    "see, including values of secured columns, and obtains a detailed record "
    "of user activity useful for targeting. Read access also tends to "
    "accompany misconfigurations that permit audit deletion, which would "
    "undermine incident response.",
    "Restrict read access on the audit log to administrator and auditor roles "
    "only. Confirm that no non-administrative role holds audit read or delete "
    "privileges, and review the retention configuration.",
    [("Audit data and user activity", "https://learn.microsoft.com/power-platform/admin/audit-data-user-activity")],
    "CWE-200",
)

_check(
    "EXPO-006", "Attachments readable (annotation / activitymimeattachment)",
    "Data Exposure", "HIGH",
    "Attempts to read the annotation (notes) and activitymimeattachment "
    "(e-mail attachment) tables, listing filenames, MIME types and sizes, and "
    "flagging filenames that suggest sensitive content.",
    "These tables hold arbitrary user-uploaded files in the documentbody "
    "column as base64. Because users attach whatever is convenient, the "
    "contents are frequently far more sensitive than the record they are "
    "attached to: data extracts, scanned identity documents, signed contracts, "
    "spreadsheets of credentials, and exported reports.",
    "Bulk disclosure of unstructured sensitive data, typically including "
    "personal data in scope for GDPR. Attachment contents are rarely "
    "classified or monitored, so this exposure is often both severe and "
    "undetected.",
    "Constrain read access on annotation and activitymimeattachment to the "
    "narrowest row-level scope the application permits -- usually User or "
    "Business Unit rather than Organization. Review what has actually been "
    "uploaded, and consider moving document storage to SharePoint where "
    "document-level permissions and DLP policy apply.",
    [DOC_SECROLE], "CWE-200",
)

_check(
    "EXPO-007", "Web resources readable (custom client-side code)",
    "Source Code Disclosure", "HIGH",
    "Reads the webresourceset table and decodes the content column for "
    "script and page resources, then scans the recovered source for "
    "credentials, API keys and internal endpoint URLs.",
    "Web resources are the organisation's custom JavaScript, HTML and "
    "configuration files. They are served to the browser, so they are not "
    "secret by design -- but developers routinely embed API keys, integration "
    "endpoints, internal hostnames and occasionally credentials in them, on "
    "the assumption that only authenticated users will load them. The API "
    "allows them to be retrieved and searched in bulk.",
    "Disclosure of hardcoded API keys and credentials, and of internal "
    "endpoint URLs and hostnames that map the organisation's internal network "
    "and integration topology. Client-side validation logic is also revealed, "
    "showing which checks can be bypassed by calling the API directly.",
    "Treat every web resource as public. Remove credentials and API keys from "
    "client-side code and rotate anything found; route calls that need a "
    "secret through a server-side plug-in or Custom API instead. Review web "
    "resources for internal hostnames and remove them.",
    [("Web resources", "https://learn.microsoft.com/power-apps/developer/model-driven-apps/web-resources")],
    "CWE-615",
)

_check(
    "EXPO-008", "Plug-in registration detail readable",
    "Information Disclosure", "MEDIUM",
    "Attempts to read plugintypes, sdkmessageprocessingsteps and "
    "sdkmessagefilters, which together describe which custom code executes on "
    "which table events, in which order, and in which pipeline stage.",
    "This is the execution map of the environment's custom logic. It reveals "
    "internal class and namespace names, and exactly which operations trigger "
    "which code -- information an attacker uses to find an operation that "
    "reaches sensitive logic, or to choose an event whose handler is absent so "
    "that validation is skipped.",
    "The attacker learns where custom validation and integration logic sits "
    "and can select operations that avoid it, or target the specific messages "
    "that invoke privileged downstream code.",
    "Restrict read access on the SDK message and plug-in registration tables "
    "to administrative roles. Do not rely on the obscurity of the registration "
    "model; ensure that validation enforced in a plug-in is enforced for every "
    "message that can modify the data, not only the one the UI uses.",
    [DOC_PLUGIN], "CWE-200",
)

_check(
    "EXPO-009", "Custom API authorisation map readable (customapiprivileges)",
    "Information Disclosure", "MEDIUM",
    "Attempts to read customapiprivileges, which records the privilege that "
    "gates each Custom API in the environment.",
    "This maps every Custom API to the privilege required to call it. An "
    "attacker who can read it immediately identifies which APIs are gated by a "
    "privilege the current principal already holds, and which privileges are "
    "worth escalating to. Custom APIs frequently perform privileged operations "
    "on behalf of the caller.",
    "Precise identification of callable privileged operations, removing the "
    "need to probe. Combined with the role-privilege map this yields a direct "
    "route from current access to the most impactful reachable operation.",
    "Restrict read access to administrative roles, and ensure each Custom API "
    "is gated by a privilege that is genuinely scoped to its sensitivity "
    "rather than one that is broadly assigned.",
    [("Create and use Custom APIs", "https://learn.microsoft.com/power-apps/developer/data-platform/custom-api")],
    "CWE-200",
)

_check(
    "EXPO-010", "Process and flow definitions readable (workflows)",
    "Information Disclosure", "MEDIUM",
    "Attempts to read the workflows table across its process categories "
    "(workflow, dialog, business rule, action, business process flow, modern "
    "flow) and inspects the clientdata column of modern Power Automate flows.",
    "The clientdata column of a modern flow holds the complete flow definition "
    "as JSON, including every connector used, the endpoints called, and HTTP "
    "request bodies and headers. Flow authors frequently place API keys and "
    "tokens directly in an HTTP action's headers, where they are stored in "
    "this column in plaintext. Classic process definitions similarly disclose "
    "business logic.",
    "Disclosure of integration endpoints and, commonly, credentials embedded "
    "in flow HTTP actions. The flow definitions also map which external "
    "systems the organisation integrates with and how, supporting onward "
    "attack against those systems.",
    "Restrict read access on the workflows table to administrative roles. "
    "Review modern flow definitions for inline credentials, rotate anything "
    "found, and move those values to secure connection references or Key "
    "Vault rather than literals in an HTTP action.",
    [("Power Automate security", "https://learn.microsoft.com/power-automate/security-overview")],
    "CWE-522",
)

_check(
    "EXPO-011", "Organisation configuration readable",
    "Information Disclosure", "LOW",
    "Attempts to read the organization table, a single row holding several "
    "hundred environment-wide configuration columns.",
    "The organisation row records integration endpoints, feature toggles, "
    "security settings and service URLs. It is a compact description of how "
    "the environment is configured, including whether controls such as "
    "auditing are enabled.",
    "An attacker learns the environment's security posture -- including "
    "whether auditing is on and therefore whether their activity is being "
    "recorded -- and obtains integration endpoint URLs.",
    "Restrict read access to administrative roles where the application "
    "permits it. Note that some columns are required by the client "
    "application, so verify functionality before tightening.",
    [DOC_SECROLE], "CWE-200",
)

_check(
    "EXPO-012", "Connection references and connectors readable",
    "Information Disclosure", "MEDIUM",
    "Attempts to read connectionreferences and related connector "
    "configuration, which record how the environment authenticates to external "
    "services.",
    "Connection references describe each integration: which connector, which "
    "target endpoint, and which identity is used. While the credential itself "
    "is normally held outside the table, the configuration discloses the "
    "integration topology and the accounts involved.",
    "Disclosure of the organisation's integration surface and the service "
    "identities behind it, supporting targeted attack against downstream "
    "systems and the accounts that connect to them.",
    "Restrict read access on connection reference tables to administrative "
    "roles, and review which identities back each connection -- shared or "
    "highly-privileged service accounts should be replaced with least-"
    "privilege, per-integration identities.",
    [("Connection references", "https://learn.microsoft.com/power-apps/maker/data-platform/create-connection-reference")],
    "CWE-200",
)

_check(
    "EXPO-013", "Saved queries and personal views readable",
    "Information Disclosure", "LOW",
    "Attempts to read savedqueries and userqueries, which store the FetchXML "
    "definitions of system and personal views.",
    "View definitions disclose which columns the business considers "
    "significant and, through their filter criteria, encode business rules and "
    "data classifications. Personal views additionally reveal what individual "
    "users are investigating.",
    "Minor reconnaissance value: the attacker learns the data model's "
    "significant columns and the filters applied to them, which helps in "
    "constructing queries against tables they can reach.",
    "Restrict read access on userqueries to the owning user. System view "
    "definitions are generally benign, but review any view whose filter "
    "criteria encode sensitive classification logic.",
    [DOC_SECROLE], "CWE-200",
)

_check(
    "EXPO-014", "Power Pages table permissions readable or permissive",
    "Access Control", "HIGH",
    "Detects a Power Pages / portal installation by probing for adx_* tables, "
    "then reads adx_entitypermission (the portal authorisation model), "
    "adx_webrole and adx_sitesetting (portal configuration, which can hold "
    "keys and endpoint URLs).",
    "Portal table permissions are a separate authorisation layer in front of "
    "Dataverse, and are the most common source of serious Power Pages "
    "incidents: a permission scoped to 'Global' and granted to the anonymous "
    "web role exposes an entire table to the unauthenticated internet. "
    "Reading adx_entitypermission shows exactly where that has happened.",
    "Where a global permission is bound to an anonymous role, the affected "
    "table is readable by anyone on the internet with no credential at all. "
    "This is the failure mode behind several large, publicly reported Power "
    "Pages data exposures.",
    "Review every adx_entitypermission record: no permission with Global scope "
    "should be associated with an anonymous web role. Prefer Contact or Account "
    "scope so that users see only their own records, and restrict read access "
    "on the portal configuration tables themselves to administrators.",
    [DOC_PORTAL], "CWE-284",
)

_check(
    "EXPO-015", "Mailbox configuration readable",
    "Information Disclosure", "MEDIUM",
    "Attempts to read the mailbox table, which holds e-mail server profile "
    "associations and the credential configuration used for server-side "
    "synchronisation.",
    "Mailbox records disclose which accounts are synchronised, the server "
    "profile in use, and the authentication method. Where a profile is "
    "configured with stored credentials, the configuration discloses the "
    "account whose credentials the platform holds.",
    "Disclosure of synchronised mailbox accounts and the service identity used "
    "for mail integration -- a high-value target, since a mail service account "
    "typically has broad mailbox access.",
    "Restrict read access on mailbox and email server profile tables to "
    "administrative roles, and prefer modern OAuth-based server-side "
    "synchronisation over stored credentials.",
    [("Server-side synchronisation", "https://learn.microsoft.com/power-platform/admin/server-side-synchronization")],
    "CWE-200",
)

# --- Secrets in data -------------------------------------------------------

_check(
    "SECR-001", "Credential material found in retrieved data",
    "Credential Exposure", "HIGH",
    "Runs every byte of data retrieved during the assessment through a layered "
    "detector: credential keywords matched against column names; "
    "high-confidence patterns matched against values (AWS access keys, Azure "
    "storage connection strings, JWTs, PEM private key blocks, SQL connection "
    "strings, URLs with inline credentials, provider-specific token formats); "
    "and a Shannon-entropy test for unlabelled high-entropy tokens. Nested "
    "JSON and XML payloads are walked recursively, so a secret inside a "
    "serialised configuration blob in a generically-named column is still "
    "found.",
    "Credentials stored in ordinary application data inherit that data's "
    "access control, which is almost always far weaker than a secret store's. "
    "They are also rarely rotated, frequently copied into non-production "
    "environments, and typically absent from any credential inventory, so a "
    "compromise goes unnoticed.",
    "Any principal able to read the containing row obtains a working "
    "credential. Because these credentials usually authenticate to systems "
    "outside Dataverse, the impact extends into the integrated estate and "
    "enables lateral movement well beyond the original access.",
    "Treat every credential identified here as compromised and rotate it. Move "
    "secrets to Azure Key Vault referenced through environment variables, or "
    "to plug-in secure configuration, and remove the plaintext values from "
    "Dataverse. Where a secret column must remain, apply a field security "
    "profile and verify it is enforced on filters as well as projections.",
    [DOC_ENVVAR, DOC_PLUGIN], "CWE-798",
)

_check(
    "SECR-002", "Environment variable holds a secret value in plaintext",
    "Credential Exposure", "HIGH",
    "Reads environmentvariabledefinitions and environmentvariablevalues and "
    "cross-checks the schema name of each variable against the credential "
    "keyword list, since the telltale name is in the definition while the "
    "value sits in a separate table.",
    "Environment variables are the correct place for configuration, and the "
    "correct pattern for a secret is a variable of type 'Secret' that "
    "references Azure Key Vault -- the value never enters Dataverse. A "
    "variable named like a credential that holds a literal string indicates "
    "that pattern was not followed and the secret is stored in plaintext, "
    "readable by anyone who can read the values table.",
    "Direct credential compromise, with the same downstream reach as any other "
    "stored secret. Environment variables are also carried between "
    "environments in solutions, so the plaintext value typically exists in "
    "development and test copies with weaker access control.",
    "Convert credential-bearing environment variables to the Secret type "
    "backed by Azure Key Vault, rotate the exposed values, and remove the "
    "plaintext from the values table. Restrict read access on "
    "environmentvariablevalues to the roles that genuinely require it.",
    [DOC_ENVVAR], "CWE-798",
)

# --- Operational / configuration ------------------------------------------

_check(
    "CFG-001", "Data reachable without authentication",
    "Access Control", "CRITICAL",
    "Repeats the core probes using a session with no credentials, no cookies "
    "and no Authorization header, then compares the result against the "
    "authenticated baseline. Anything that returns data in both runs is "
    "reachable anonymously.",
    "Dataverse requires authentication by default, so an anonymous response "
    "containing data indicates a serious failure -- typically an "
    "over-permissive portal configuration, a reverse proxy terminating "
    "authentication without enforcing it, or an IFD claims configuration "
    "error. Because no credential is required, the exposure is reachable by "
    "anyone who can route to the host.",
    "Unauthenticated data disclosure. There is no access control left to "
    "bypass: any party able to reach the endpoint, including automated "
    "internet-wide scanners, can retrieve the affected data.",
    "Treat as an incident. Identify the component terminating authentication "
    "-- portal web roles, reverse proxy, or claims configuration -- and "
    "restore enforcement before further testing. Review access logs for prior "
    "anonymous retrieval of the affected endpoints.",
    [DOC_PORTAL], "CWE-306",
)

_check(
    "CFG-002", "Assessment inconclusive due to service protection limits",
    "Assessment Coverage", "INFO",
    "Records requests that returned HTTP 429 after the configured retry budget "
    "was exhausted, so that throttled requests are reported as inconclusive "
    "rather than being mistaken for access denials.",
    "Dataverse enforces service protection limits and responds with HTTP 429 "
    "and a Retry-After header. A tool that treats 429 as a failure will record "
    "readable tables as inaccessible, producing an access matrix that "
    "understates exposure. Coverage gaps must be visible in the report for the "
    "results to be trustworthy.",
    "No direct security impact. The affected checks did not complete, so the "
    "report understates the environment's exposure until they are re-run.",
    "Re-run the affected checks with a lower concurrency setting or a longer "
    "delay, outside peak hours. The listed items should be treated as "
    "untested rather than as passed.",
    [DOC_LIMITS], None,
)

_check(
    "SURF-004", "Implementation source retrievable for custom operations",
    "Source Code Disclosure", "INFO",
    "Traces each custom operation to the code that implements it, by joining the "
    "SDK message registered for the operation to its plug-in step, plug-in type "
    "and containing assembly, then testing whether the assembly\'s compiled "
    "bytes are retrievable. Entirely GET.",
    "A custom Function or Action is a black box until its implementation is "
    "known. Where the assembly is readable, it decompiles to near-original C# "
    "source, which answers the questions that actually decide whether the "
    "operation is safe: does it run in the caller\'s context or as SYSTEM, does "
    "it re-check the caller\'s authorisation for the work it performs, does it "
    "validate its inputs, and does it carry an embedded credential. An "
    "operation that is both callable by the tested identity and whose source is "
    "retrievable needs no guesswork at all.",
    "No impact from the mapping itself. Where source is retrievable this is "
    "reported separately as plug-in assembly disclosure; the value here is "
    "knowing which operation each exposed assembly implements, so that review "
    "effort goes to the code behind operations the identity can actually reach.",
    "Restrict read access to the plug-in registration tables and to "
    "pluginassemblies, so that custom operations cannot be reverse engineered "
    "from the environment itself. Where an operation is intentionally reachable, "
    "ensure its implementation re-validates the caller rather than relying on "
    "the registration being unreadable.",
    [("Register a plug-in",
      "https://learn.microsoft.com/power-apps/developer/data-platform/register-plug-in"),
     ("Create and use Custom APIs",
      "https://learn.microsoft.com/power-apps/developer/data-platform/custom-api")], None,
)

_check(
    "SURF-002", "Custom API callable without a gating privilege",
    "Access Control", "HIGH",
    "Reads the customapis table, which records for each Custom API whether it is "
    "a Function or an Action, how it binds, and the name of the privilege "
    "required to execute it, then identifies those with no execute privilege "
    "set.",
    "A Custom API with no execute privilege is callable by any authenticated "
    "principal that can reach the Web API. That is intentional for genuinely "
    "public helpers, but Custom APIs frequently exist precisely because they "
    "perform an operation the caller could not perform directly -- running in "
    "the system context, writing to tables the caller cannot write to, or "
    "calling an external system with stored credentials. An ungated API of that "
    "kind is a confused deputy: the platform checks nothing, and the custom "
    "code assumes the caller was already vetted.",
    "Any authenticated user can invoke the operation. Where the API performs "
    "privileged work internally, this is a direct privilege escalation path "
    "that bypasses the table-level security model entirely, and it will not "
    "appear in any review of security roles because no privilege is involved.",
    "Assign an execute privilege to every Custom API that performs privileged "
    "work, scoped to the sensitivity of the operation rather than to a broadly "
    "assigned existing privilege. Where an API must remain ungated, ensure its "
    "implementation re-checks the caller\'s authorisation for the operation it "
    "performs, rather than assuming the caller was vetted upstream.",
    [("Create and use Custom APIs",
      "https://learn.microsoft.com/power-apps/developer/data-platform/custom-api"),
     DOC_SECROLE], "CWE-862",
)

_check(
    "SURF-003", "Custom operation authorisation matrix for the tested identity",
    "Attack Surface", "INFO",
    "Cross-references each custom operation\'s gating privilege against the "
    "privilege set the tested identity actually holds, derived from its directly "
    "assigned security roles and from roles inherited through team membership. "
    "Functions are additionally probed over GET and classified by response "
    "status. Actions are never invoked: their reachability is determined from "
    "the privilege model alone.",
    "Whether an operation is callable is the question that decides whether its "
    "logic is reachable attack surface or not. For Actions this cannot be "
    "answered by calling them, because a successful call executes the "
    "operation -- so it has to be answered from the privilege model. For "
    "Functions the question can be settled safely over GET, where a 403 is a "
    "denial and a 400 indicates the authorisation check was passed and only the "
    "supplied parameters were rejected.",
    "No impact in itself. The matrix identifies which custom operations are "
    "worth manual testing: an operation the tested identity can call is "
    "reachable attack surface, and one gated by a privilege that identity "
    "happens to hold is worth examining for whether that gate matches the "
    "sensitivity of what the operation does.",
    "Review every operation marked callable against whether the tested "
    "identity\'s role should grant access to it. Treat the matrix as a work "
    "list for manual authorisation testing rather than as a set of findings.",
    [DOC_SECROLE], None,
)

_check(
    "SURF-001", "Custom Actions available to the tested identity",
    "Attack Surface", "INFO",
    "Enumerates custom OData Actions from $metadata, cross-referenced against "
    "the workflows and customapis tables to distinguish bespoke operations "
    "from built-in platform messages. Actions are documented only; this tool "
    "never invokes them.",
    "Unlike Functions, Actions modify state. A custom Action is bespoke "
    "privileged logic exposed directly over the API, and it frequently "
    "performs operations the caller could not perform through table "
    "privileges alone -- which is often the entire reason it exists. They are "
    "therefore a primary target for authorisation testing.",
    "No impact from enumeration itself. Each Action listed is a candidate for "
    "manual authorisation testing: the question to answer for each is whether "
    "the privilege gating it matches the privilege of the operation it "
    "performs on the caller's behalf.",
    "Review each custom Action's authorisation gate against what it actually "
    "does, and confirm it validates its own inputs rather than trusting the "
    "caller. Generated request skeletons are provided in the appendix for "
    "manual testing under change control.",
    [("Use Web API actions", "https://learn.microsoft.com/power-apps/developer/data-platform/webapi/use-web-api-actions")],
    None,
)


# ---------------------------------------------------------------------------
# Sensitive platform table definitions, bound to catalogue entries
# ---------------------------------------------------------------------------

SENSITIVE_TABLES = [
    {"set": "secureconfigurations", "label": "Plug-in Secure Configuration", "check": "EXPO-001"},
    {"set": "pluginassemblies", "label": "Plug-in Assemblies", "check": "EXPO-002",
     "select": "name,version,publickeytoken,isolationmode"},
    {"set": "reports", "label": "SSRS Report Definitions", "check": "EXPO-003",
     "select": "name,filename,reportnameonsrs"},
    {"set": "plugintracelog", "label": "Plug-in Trace Logs", "check": "EXPO-004"},
    {"set": "audits", "label": "Audit Log", "check": "EXPO-005"},
    {"set": "annotations", "label": "Notes / Attachments", "check": "EXPO-006",
     "select": "filename,mimetype,subject,filesize,isdocument"},
    {"set": "activitymimeattachments", "label": "E-mail Attachments", "check": "EXPO-006",
     "select": "filename,mimetype,filesize,subject"},
    {"set": "webresourceset", "label": "Web Resources (client-side code)", "check": "EXPO-007",
     "select": "name,displayname,webresourcetype"},
    {"set": "plugintypes", "label": "Plug-in Types", "check": "EXPO-008",
     "select": "typename,friendlyname,assemblyname"},
    {"set": "sdkmessageprocessingsteps", "label": "SDK Message Processing Steps", "check": "EXPO-008",
     "select": "name,stage,mode,rank"},
    {"set": "sdkmessagefilters", "label": "SDK Message Filters", "check": "EXPO-008",
     "select": "primaryobjecttypecode,secondaryobjecttypecode"},
    {"set": "customapiprivileges", "label": "Custom API Privileges", "check": "EXPO-009"},
    {"set": "workflows", "label": "Processes / Flows", "check": "EXPO-010",
     "select": "name,category,statecode,type"},
    {"set": "roleprivileges", "label": "Role-Privilege Assignments", "check": "AUTHZ-001"},
    {"set": "organizations", "label": "Organisation Configuration", "check": "EXPO-011",
     "select": "name,languagecode,isauditenabled,sqlaccessgroupname"},
    {"set": "connectionreferences", "label": "Connection References", "check": "EXPO-012",
     "select": "connectionreferencedisplayname,connectorid,connectionid"},
    {"set": "savedqueries", "label": "System Views (saved queries)", "check": "EXPO-013",
     "select": "name,returnedtypecode"},
    {"set": "userqueries", "label": "Personal Views", "check": "EXPO-013",
     "select": "name,returnedtypecode"},
    {"set": "fieldsecurityprofiles", "label": "Field Security Profiles", "check": "AUTHZ-002",
     "select": "name,fieldsecurityprofileid"},
    {"set": "fieldpermissions", "label": "Field Permissions", "check": "AUTHZ-002",
     "select": "entityname,attributelogicalname,canread,canupdate,cancreate"},
    {"set": "mailboxes", "label": "Mailbox Configuration", "check": "EXPO-015",
     "select": "name,emailaddress,statecode"},
]

PORTAL_TABLES = [
    {"set": "adx_websites", "label": "Portal Websites", "check": "EXPO-014", "select": "adx_name"},
    {"set": "adx_entitypermissions", "label": "Portal Table Permissions", "check": "EXPO-014",
     "select": "adx_entityname,adx_scope,adx_read,adx_write,adx_create,adx_delete,adx_name"},
    {"set": "adx_webroles", "label": "Portal Web Roles", "check": "EXPO-014",
     "select": "adx_name,adx_authenticatedusersrole,adx_anonymoususersrole"},
    {"set": "adx_sitesettings", "label": "Portal Site Settings", "check": "EXPO-014",
     "select": "adx_name,adx_value"},
]

# Workflow process categories. The option set is frequently mislabelled in
# tooling: category 3 is a classic custom Action, while category 5 is a modern
# Power Automate cloud flow. Both matter, for different reasons.
WORKFLOW_CATEGORIES = {
    0: "Workflow", 1: "Dialog", 2: "Business Rule", 3: "Action (classic)",
    4: "Business Process Flow", 5: "Modern Flow (Power Automate)", 6: "Desktop Flow",
}


# ---------------------------------------------------------------------------
# Secret detection
# ---------------------------------------------------------------------------

SECRET_NAME_KEYWORDS = (
    "password", "passwd", "pwd", "secret", "apikey", "api_key", "token",
    "accesskey", "access_key", "credential", "privatekey", "private_key",
    "clientsecret", "client_secret", "connectionstring", "connection_string",
    "authkey", "auth_key", "sharedkey", "shared_key", "encryptionkey",
    "encryption_key", "signingkey", "signing_key", "secretkey", "secret_key",
    "masterkey", "master_key", "consumerkey", "consumer_key", "ssn", "bankaccount",
    "bank_account", "cardnumber", "card_number", "cvv", "pin_code",
    "certificate", "passphrase",
)

# High-confidence value patterns. A hit here is far stronger evidence than a
# keyword match on a column name, because it matches the shape of a real
# credential rather than a word that happens to appear nearby.
SECRET_VALUE_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("Azure storage connection string",
     re.compile(r"DefaultEndpointsProtocol=.{0,60}?AccountKey=[A-Za-z0-9+/=]{40,}", re.I)),
    ("Azure shared access key", re.compile(r"(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{40,}", re.I)),
    ("JSON Web Token",
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("PEM private key block",
     re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("SQL connection string with password",
     re.compile(r"(?:Server|Data\s*Source|Initial\s*Catalog)\s*=[^;]{1,120};"
                r"(?:[^;]{0,120};){0,6}?\s*(?:Password|Pwd)\s*=\s*[^;\"'<>\s]{3,}", re.I)),
    ("URL with embedded credentials",
     re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@\"'<>]{1,64}:[^/\s:@\"'<>]{1,64}@[^\s\"'<>]{1,120}")),
    ("Basic authorization header", re.compile(r"\bBasic\s+[A-Za-z0-9+/]{16,}={0,2}")),
    ("Bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{24,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Entra ID client secret (shape)", re.compile(r"\b[A-Za-z0-9~._\-]{3}8Q~[A-Za-z0-9~._\-]{30,}")),
    ("Private key in XML/JSON config", re.compile(r"<(?:Password|ApiKey|Secret|Token)>[^<>]{4,}</", re.I)),
]

# Tokens worth entropy-testing: long, unbroken, base64/hex-ish strings.
ENTROPY_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
ENTROPY_THRESHOLD = 4.0
# Values that are structurally high-entropy but not secrets.
ENTROPY_IGNORE_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    n = float(len(s))
    return -sum((c / n) * math.log(c / n, 2) for c in counts.values())


def is_secret_field_name(name):
    lname = (name or "").lower()
    return any(kw in lname for kw in SECRET_NAME_KEYWORDS)


def _snippet(text, start, end, context=60):
    a = max(0, start - context)
    b = min(len(text), end + context)
    out = text[a:b].replace("\r", " ").replace("\n", " ")
    return ("..." if a > 0 else "") + out + ("..." if b < len(text) else "")


def scan_value(text, max_hits_per_rule=5):
    """
    Scans one string for credential material. Returns a list of
    (confidence, rule, snippet) tuples.

    Three layers, in descending order of confidence:
      pattern  - the value matches the shape of a known credential format
      keyword  - a credential keyword appears inside the value's own content,
                 which is how a secret hides inside a serialised config blob
                 stored in a generically-named column
      entropy  - a long, high-entropy token with no other explanation
    """
    hits = []
    if not isinstance(text, str) or len(text) < 8:
        return hits

    for rule, pattern in SECRET_VALUE_PATTERNS:
        for i, m in enumerate(pattern.finditer(text)):
            if i >= max_hits_per_rule:
                break
            hits.append(("pattern", rule, _snippet(text, m.start(), m.end())))

    if len(text) >= 20:
        lower = text.lower()
        for kw in SECRET_NAME_KEYWORDS:
            found = 0
            start = 0
            while found < max_hits_per_rule:
                idx = lower.find(kw, start)
                if idx == -1:
                    break
                hits.append(("keyword", "keyword '%s' in value" % kw,
                             _snippet(text, idx, idx + len(kw))))
                start = idx + len(kw)
                found += 1

    if not hits:
        for i, m in enumerate(ENTROPY_CANDIDATE_RE.finditer(text)):
            if i >= max_hits_per_rule:
                break
            token = m.group(0)
            if ENTROPY_IGNORE_RE.match(token):
                continue
            ent = shannon_entropy(token)
            if ent >= ENTROPY_THRESHOLD:
                hits.append(("entropy", "high-entropy token (%.2f bits/char, %d chars)"
                             % (ent, len(token)), _snippet(text, m.start(), m.end(), 20)))

    return hits


# Key/value configuration tables are an extremely common pattern in bespoke
# Dynamics implementations: one column holds the setting's NAME, a sibling
# column holds its value. A scanner that only matches column names cannot see
# these, because the columns are called things like "<prefix>_key" and
# "<prefix>_value" -- the telltale word is in the DATA, one column over from
# the secret. Matching the key column's content alone is worse than useless:
# it reports the label as the finding and hides the actual credential.
KEY_COLUMN_HINTS = ("key", "name", "setting", "parameter", "param", "property",
                    "code", "identifier", "label", "configuration", "config")
VALUE_COLUMN_HINTS = ("value", "val", "data", "content", "text", "json", "xml",
                      "payload", "string", "setting", "config")
# Columns that describe rather than carry. Excluded as value carriers so that a
# description reading "the password for the gateway" is not reported as if it
# were the password.
DESCRIPTIVE_COLUMN_HINTS = ("description", "comment", "note", "remark", "summary",
                            "displayname", "friendlyname")


def looks_like_config_key(text):
    """
    Distinguishes a configuration key ('ServiceAccount.Password', 'GATEWAY_API_KEY',
    'Smtp Connection String') from prose that merely contains the same word
    ('users must reset their password every 90 days').
    """
    if not isinstance(text, str):
        return False
    t = text.strip()
    if not t or len(t) > 80:
        return False
    if len(t.split()) > 5:
        return False
    return True


# Columns the platform adds to every row. They are never the secret, and
# counting them was what previously made real configuration rows look "too wide
# to be a configuration table" -- Dataverse returns the full physical row unless
# a $select narrows it.
DATAVERSE_SYSTEM_COLUMNS = frozenset((
    "createdon", "modifiedon", "overriddencreatedon", "importsequencenumber",
    "versionnumber", "timezoneruleversionnumber", "utcconversiontimezonecode",
    "statecode", "statuscode", "exchangerate", "processid", "stageid",
    "traversedpath", "entityimage_timestamp", "entityimage_url", "entityimageid",
))

def detect_key_value_secrets(record, source, context, record_id=""):
    """
    Finds the key/value shape and pairs across it. Returns (findings, consumed),
    where consumed is the set of columns already accounted for so the generic
    content scan does not re-report the label as a finding of its own.

    Row width is deliberately NOT used to reject a record. Precision comes from
    the pairing instead: where the row has a value-shaped column, the credential
    label is paired only with that, however many other columns ride along. Only
    the fallback -- a row with no obviously value-shaped column -- is restricted
    to narrow rows, because that is the branch that would otherwise pair a label
    against every column of a wide business table.
    """
    findings = []
    consumed = set()
    if not isinstance(record, dict):
        return findings, consumed

    plain = {k: v for k, v in record.items()
             if not k.startswith("@") and not (k.startswith("_") and k.endswith("_value"))}
    business = {k: v for k, v in plain.items()
                if k.lower() not in DATAVERSE_SYSTEM_COLUMNS}

    def hinted(col, hints):
        lc = col.lower()
        return any(h in lc for h in hints)

    key_cols = [c for c, v in business.items()
                if isinstance(v, str) and hinted(c, KEY_COLUMN_HINTS)
                and not hinted(c, DESCRIPTIVE_COLUMN_HINTS)]
    value_cols = [c for c in business
                  if hinted(c, VALUE_COLUMN_HINTS)
                  and not hinted(c, DESCRIPTIVE_COLUMN_HINTS)
                  and not c.lower().endswith("id")]

    reported = set()
    for kc in key_cols:
        label = business[kc]
        if not looks_like_config_key(label) or not is_secret_field_name(label):
            continue

        # A key/value table has a value-shaped column by definition. Without one,
        # this is some other record that merely happens to carry a
        # credential-sounding string -- a plug-in class named
        # "...PortalPasswordReset", say -- and pairing it against whatever other
        # columns exist produces noise, not findings.
        carriers = [c for c in value_cols if c != kc]

        for vc in carriers:
            val = business.get(vc)
            if val in (None, "", [], {}):
                continue
            # A row may carry the same label in more than one column (a primary
            # name field alongside the key field); report each value once.
            if vc in reported:
                continue
            reported.add(vc)
            val_str = val if isinstance(val, str) else json.dumps(val, default=str)
            consumed.add(kc)
            consumed.add(vc)
            findings.append({
                "Source": source, "Context": context, "RecordId": record_id,
                "Field": "%s='%s' -> %s" % (kc, label, vc),
                "Confidence": "keyvalue",
                "Rule": "configuration key named like a credential, paired with its value",
                "Evidence": val_str[:400] + ("..." if len(val_str) > 400 else ""),
            })
    return findings, consumed


def walk_for_secrets(obj, source, context, record_id="", path="", out=None, depth=0):
    """
    Recursively walks a decoded payload -- dict, list, or string -- scanning
    both key names and values. Recursion matters: Function responses, Power
    Automate clientdata and plug-in configuration are nested JSON, and a
    top-level-only scan misses everything inside them.
    """
    if out is None:
        out = []
    if depth > 12 or len(out) > 500:
        return out

    if isinstance(obj, dict):
        # Key/value configuration rows are resolved first, so the label column
        # is reported paired with its secret rather than on its own.
        kv_findings, consumed = detect_key_value_secrets(obj, source, context, record_id)
        out.extend(kv_findings)

        for key, value in obj.items():
            if key.startswith("@"):
                continue
            if key.startswith("_") and key.endswith("_value"):
                continue
            if key in consumed:
                continue
            child_path = "%s.%s" % (path, key) if path else key

            if is_secret_field_name(key) and value not in (None, "", [], {}):
                val_str = value if isinstance(value, str) else json.dumps(value, default=str)
                out.append({
                    "Source": source, "Context": context, "RecordId": record_id,
                    "Field": child_path, "Confidence": "name",
                    "Rule": "column name matches credential keyword",
                    "Evidence": val_str[:400] + ("..." if len(val_str) > 400 else ""),
                })
            walk_for_secrets(value, source, context, record_id, child_path, out, depth + 1)

    elif isinstance(obj, list):
        for i, item in enumerate(obj[:200]):
            walk_for_secrets(item, source, context, record_id,
                             "%s[%d]" % (path, i), out, depth + 1)

    elif isinstance(obj, str):
        # A string may itself be serialised JSON or XML; scan it as text, and
        # if it parses as JSON, walk the structure too.
        for confidence, rule, snippet in scan_value(obj):
            out.append({
                "Source": source, "Context": context, "RecordId": record_id,
                "Field": path or "(value)", "Confidence": confidence,
                "Rule": rule, "Evidence": snippet,
            })
        stripped = obj.strip()
        if depth < 6 and stripped[:1] in ("{", "[") and len(stripped) > 20:
            try:
                walk_for_secrets(json.loads(stripped), source, context, record_id,
                                 path + "(json)", out, depth + 1)
            except (ValueError, TypeError):
                pass

    return out


def record_id_of(record):
    if not isinstance(record, dict):
        return ""
    for k, v in record.items():
        if k.lower().endswith("id") and not k.startswith("_") and isinstance(v, str):
            return v
    return ""


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

class Http:
    """
    GET-only HTTP client with an evidence log, service-protection-limit
    handling and OData pagination.

    Every request is recorded so that the report can carry a reproducible
    request log, and so that a throttled request is reported as inconclusive
    rather than as an access denial -- the distinction that keeps the access
    matrix honest.
    """

    def __init__(self, session, token=None, extra_headers=None, allowed_hosts=None,
                 max_retries=3, delay=0.0, verbose=False):
        self.session = session
        self.token = token
        self.extra_headers = extra_headers or {}
        self.allowed_hosts = set(h.lower() for h in (allowed_hosts or []))
        self.max_retries = max_retries
        self.delay = delay
        self.verbose = verbose
        self.log = []
        self.throttled = []
        self.request_count = 0

    def headers(self, accept="application/json", extra=None):
        h = {
            "Accept": accept,
            "OData-MaxVersion": "4.0",
            "OData-Version": "4.0",
            "Prefer": 'odata.include-annotations="OData.Community.Display.V1.FormattedValue"',
        }
        if self.token:
            h["Authorization"] = "Bearer %s" % self.token
        h.update(self.extra_headers)
        if extra:
            h.update(extra)
        return h

    def _scope_ok(self, url):
        if not self.allowed_hosts:
            return True
        host = (urlparse(url).netloc or "").lower().split(":")[0]
        return host in self.allowed_hosts

    def get(self, url, accept="application/json", extra_headers=None, timeout=60,
            parse_json=True):
        """
        Returns a dict: {status, body, text, error, elapsed, throttled}.
        Never raises.
        """
        if not self._scope_ok(url):
            entry = {"url": url, "status": None, "error": "blocked: host outside --allowed-hosts",
                     "ts": datetime.now(timezone.utc).isoformat(), "elapsed": 0.0}
            self.log.append(entry)
            return {"status": None, "body": None, "text": None,
                    "error": "host outside engagement scope", "throttled": False}

        attempt = 0
        while True:
            self.request_count += 1
            started = time.time()
            try:
                if self.delay:
                    time.sleep(self.delay)
                r = self.session.get(url, headers=self.headers(accept, extra_headers),
                                     timeout=timeout)
            except requests.RequestException as e:
                elapsed = time.time() - started
                self.log.append({"url": url, "status": None, "error": str(e),
                                 "ts": datetime.now(timezone.utc).isoformat(),
                                 "elapsed": round(elapsed, 3)})
                return {"status": None, "body": None, "text": None,
                        "error": str(e), "throttled": False}

            elapsed = time.time() - started

            if r.status_code == 429 and attempt < self.max_retries:
                wait = r.headers.get("Retry-After")
                try:
                    wait = float(wait)
                except (TypeError, ValueError):
                    wait = 2.0 * (attempt + 1)
                wait = min(wait, 120.0)
                if self.verbose:
                    print("        throttled (429), waiting %.0fs ..." % wait)
                self.log.append({"url": url, "status": 429,
                                 "error": "throttled, retrying after %.0fs" % wait,
                                 "ts": datetime.now(timezone.utc).isoformat(),
                                 "elapsed": round(elapsed, 3)})
                time.sleep(wait)
                attempt += 1
                continue

            body = None
            text = None
            if parse_json:
                try:
                    body = r.json()
                except ValueError:
                    text = r.text
            else:
                text = r.text

            self.log.append({"url": url, "status": r.status_code, "error": None,
                             "ts": datetime.now(timezone.utc).isoformat(),
                             "elapsed": round(elapsed, 3),
                             "bytes": len(r.content or b"")})

            throttled = r.status_code == 429
            if throttled:
                self.throttled.append(url)

            return {"status": r.status_code, "body": body, "text": text,
                    "error": None, "throttled": throttled}

    def get_all(self, url, max_pages=10, timeout=60):
        """
        Follows @odata.nextLink. Without this, every collection is silently
        truncated at the server page size (5,000 rows), which understates user
        and privilege enumeration on any real environment.
        """
        rows = []
        pages = 0
        first = None
        next_url = url
        truncated = False

        while next_url and pages < max_pages:
            res = self.get(next_url, timeout=timeout)
            if first is None:
                first = res
            if res["status"] != 200 or not isinstance(res["body"], dict):
                break
            rows.extend(res["body"].get("value", []) or [])
            next_url = res["body"].get("@odata.nextLink")
            pages += 1
            if next_url and pages >= max_pages:
                truncated = True

        if first is None:
            first = {"status": None, "body": None, "text": None,
                     "error": "no response", "throttled": False}
        first["rows"] = rows
        first["pages"] = pages
        first["truncated"] = truncated
        return first


def parse_cookie_string(raw):
    raw = (raw or "").strip()
    if raw.lower().startswith("cookie:"):
        raw = raw.split(":", 1)[1].strip()
    raw = raw.replace("&", ";")
    cookies = {}
    for pair in raw.split(";"):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        cookies[name.strip()] = value.strip()
    return cookies


def build_session(proxy, verify_ssl, username=None, password=None, domain=None,
                  cookie_string=None):
    session = requests.Session()
    session.verify = verify_ssl
    if proxy:
        if "://" not in proxy:
            proxy = "http://%s" % proxy
        session.proxies.update({"http": proxy, "https": proxy})
    if username and password:
        if HttpNtlmAuth is None:
            print("[!] --username/--password given but 'requests_ntlm' is not installed.\n"
                  "    Install with: pip install requests_ntlm", file=sys.stderr)
            sys.exit(1)
        session.auth = HttpNtlmAuth("%s\\%s" % (domain, username) if domain else username,
                                    password)
    if cookie_string:
        for name, value in parse_cookie_string(cookie_string).items():
            session.cookies.set(name, value)
    return session


# ---------------------------------------------------------------------------
# Findings model
# ---------------------------------------------------------------------------

class Assessment:
    """
    Accumulates results. A result is either a finding (the issue is present),
    a pass (the control held), or a coverage note (skipped / error /
    throttled). Reporting all three is what makes the output an assessment
    rather than a dump: a reader needs to know what was tested and held, not
    only what failed.
    """

    def __init__(self, base_url, out_dir):
        self.base_url = base_url
        self.out_dir = out_dir
        self.results = []
        self.inventory = {}
        self.identity = {}
        self.started = datetime.now(timezone.utc)
        self.secrets = []
        self.http_log = []
        self.request_count = 0
        self.example_requests = ""
        self.generated_gets = []
        self.duration_text = "0 sec"

    def add(self, check_id, status, detail="", evidence=None, severity=None,
            affected=None, title_suffix="", supersede=False):
        cat = CHECK_CATALOG.get(check_id, {})
        if supersede:
            # A deeper probe establishes more than the shallow one did -- the
            # report should carry one authoritative result per check, not both.
            self.results = [r for r in self.results if r["check"] != check_id]
        self.results.append({
            "check": check_id,
            "title": cat.get("title", check_id) + (" -- %s" % title_suffix if title_suffix else ""),
            "status": status,
            "severity": severity or cat.get("severity", "INFO"),
            "category": cat.get("category", "General"),
            "detail": detail,
            "evidence": evidence or [],
            "affected": affected or [],
        })
        return self.results[-1]

    def findings(self):
        out = [r for r in self.results if r["status"] == ST_OPEN]
        out.sort(key=lambda r: (SEVERITY_RANK.get(r["severity"], 99), r["check"]))
        return out

    def by_status(self, status):
        return [r for r in self.results if r["status"] == status]

    def severity_counts(self):
        counts = OrderedDict((s, 0) for s in SEVERITY_ORDER)
        for r in self.findings():
            counts[r["severity"]] = counts.get(r["severity"], 0) + 1
        return counts

    def risk_posture(self):
        counts = self.severity_counts()
        if counts["CRITICAL"]:
            return "CRITICAL", ("One or more findings permit credential compromise or a "
                                "complete authorisation bypass. Immediate remediation is required.")
        if counts["HIGH"]:
            return "HIGH", ("Findings permit access to sensitive data or custom code beyond "
                            "the tested identity's business need. Prompt remediation is required.")
        if counts["MEDIUM"]:
            return "MEDIUM", ("Findings materially assist an attacker in reconnaissance and "
                              "target selection, but none directly disclose credentials or data "
                              "on their own.")
        if counts["LOW"]:
            return "LOW", ("Only low-severity observations were identified. These are largely "
                           "inherent to the platform and should inform threat modelling rather "
                           "than drive remediation.")
        return "MINIMAL", ("No weaknesses were identified by the checks that completed. Review "
                           "the coverage section for checks that did not run.")

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def write_json(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=str)


def load_json_if_exists(path):
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (ValueError, OSError):
        return None


def write_csv(rows, path, columns):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(columns)
        for row in rows:
            w.writerow([row.get(c, "") for c in columns])


def display_name_text(field):
    labels = (field or {}).get("LocalizedLabels") or []
    return labels[0].get("Label") if labels else None


def api(base_url, path):
    return "%s/api/data/%s/%s" % (base_url, API_VERSION, path.lstrip("/"))


def banner(step, total, title):
    print("\n[%s/%s] %s" % (step, total, title))


def status_word(res):
    if res.get("error"):
        return "ERROR: %s" % res["error"][:70]
    if res.get("throttled"):
        return "429 throttled (inconclusive)"
    return "HTTP %s" % res.get("status")


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def step_service_document(http, asm, base_url):
    banner(1, 14, "Service document -- table inventory")
    res = http.get(api(base_url, ""))
    if res["status"] != 200 or not isinstance(res["body"], dict):
        print("    %s -- not reachable" % status_word(res))
        asm.add("DISC-001", ST_ERROR if res["error"] else ST_INFO,
                "The service document could not be retrieved (%s)." % status_word(res))
        return []

    sets = res["body"].get("value", []) or []
    print("    OK -- %d EntitySet(s) published" % len(sets))
    write_json(sets, os.path.join(asm.out_dir, "service_document.json"))
    asm.inventory["entity_sets"] = sets
    asm.add("DISC-001", ST_OPEN,
            "The service document returned %d EntitySet names to the tested identity without "
            "requiring any metadata privilege." % len(sets),
            evidence=[{"request": "GET %s" % api(base_url, ""), "status": 200,
                       "note": "%d EntitySets returned" % len(sets)}])
    return sets


def parse_operations(xml_text):
    root = ET.fromstring(xml_text)
    ops = {}
    for tag in ("Function", "Action"):
        for el in root.iter("{%s}%s" % (NS["edm"], tag)):
            name = el.get("Name")
            params = [{"name": p.get("Name"), "type": p.get("Type")}
                      for p in el.findall("edm:Parameter", NS)]
            ret = el.find("edm:ReturnType", NS)
            ops.setdefault(name, []).append({
                "kind": tag,
                "is_bound": el.get("IsBound", "false").lower() == "true",
                "parameters": params,
                "return_type": ret.get("Type") if ret is not None else None,
            })
    return ops


def fetch_custom_prefixes(http, base_url):
    """
    Derives publisher customisation prefixes from the publishers table, which
    turns the custom-vs-built-in heuristic into ground truth. Failure here is
    expected on restricted identities and is handled silently.
    """
    res = http.get_all(api(base_url, "publishers?$select=uniquename,customizationprefix"))
    prefixes = []
    for row in res.get("rows", []):
        p = row.get("customizationprefix")
        if p:
            prefixes.append("%s_" % p)
    return sorted(set(prefixes)), res.get("rows", [])


def fetch_authoritative_custom_names(http, base_url):
    """
    Classic custom Actions are workflows with category 3 -- NOT category 5,
    which is a modern Power Automate cloud flow. Both are collected: the former
    to classify Actions in $metadata, the latter because its clientdata column
    is a common home for embedded credentials.
    """
    names = set()
    flows = []
    res = http.get_all(api(base_url, "workflows?$select=uniquename,name,category,statecode"))
    for row in res.get("rows", []):
        if row.get("category") == 3 and row.get("uniquename"):
            names.add(row["uniquename"])
        if row.get("category") == 5:
            flows.append(row)
    res2 = http.get_all(api(base_url, "customapis?$select=uniquename,name"))
    for row in res2.get("rows", []):
        if row.get("uniquename"):
            names.add(row["uniquename"])
    return names, flows


def is_custom_name(name, prefixes=None):
    if prefixes:
        lname = (name or "").lower()
        return any(lname.startswith(p.lower()) for p in prefixes)
    return bool(DEFAULT_CUSTOM_PREFIX_RE.match(name or ""))


def step_metadata_operations(http, asm, base_url, custom_prefixes):
    banner(2, 14, "$metadata -- Function and Action definitions")
    res = http.get(api(base_url, "$metadata"), accept="application/xml", timeout=120,
                   parse_json=False)
    if res["status"] != 200 or not res["text"]:
        print("    %s -- metadata not retrievable" % status_word(res))
        asm.add("SURF-001", ST_ERROR, "$metadata could not be retrieved (%s)." % status_word(res))
        return []
    try:
        ops = parse_operations(res["text"])
    except ET.ParseError as e:
        print("    ERROR parsing metadata: %s" % e)
        asm.add("SURF-001", ST_ERROR, "$metadata was retrieved but could not be parsed: %s" % e)
        return []

    print("    OK -- %d distinct Function/Action name(s)" % len(ops))

    print("    Resolving authoritative custom names (publishers, workflows, customapis) ...")
    derived_prefixes, publishers = fetch_custom_prefixes(http, base_url)
    if derived_prefixes:
        print("    Publisher prefixes discovered: %s" % ", ".join(derived_prefixes))
        custom_prefixes = sorted(set((custom_prefixes or []) + derived_prefixes))
    authoritative, modern_flows = fetch_authoritative_custom_names(http, base_url)
    if authoritative:
        print("    %d name(s) confirmed custom via workflows/customapis" % len(authoritative))

    asm.inventory["publishers"] = publishers
    asm.inventory["custom_prefixes"] = custom_prefixes or []
    asm.inventory["modern_flows"] = modern_flows

    rows = []
    for name, sigs in ops.items():
        for sig in sigs:
            rows.append({
                "Name": name, "Kind": sig["kind"], "IsBound": sig["is_bound"],
                "ReturnType": sig["return_type"] or "",
                "IsCustom": name in authoritative or is_custom_name(name, custom_prefixes),
                "ParamCount": len(sig["parameters"]),
                "Parameters": sig["parameters"],
            })

    cols = ["Name", "Kind", "IsBound", "ReturnType", "IsCustom", "ParamCount"]
    write_json(rows, os.path.join(asm.out_dir, "operations_all.json"))
    write_csv(rows, os.path.join(asm.out_dir, "operations_all.csv"), cols)

    custom_rows = [r for r in rows if r["IsCustom"]]
    custom_functions = [r for r in custom_rows if r["Kind"] == "Function"]
    custom_actions = [r for r in custom_rows if r["Kind"] == "Action"]

    write_json(custom_functions, os.path.join(asm.out_dir, "functions_custom.json"))
    write_csv(custom_functions, os.path.join(asm.out_dir, "functions_custom.csv"), cols)
    write_json(custom_actions, os.path.join(asm.out_dir, "actions_custom.json"))
    write_csv(custom_actions, os.path.join(asm.out_dir, "actions_custom.csv"), cols)

    for fname, items in (("functions_custom_names.txt", custom_functions),
                         ("actions_custom_names.txt", custom_actions)):
        names = sorted({r["Name"] for r in items})
        with open(os.path.join(asm.out_dir, fname), "w") as f:
            f.write("\n".join(names) + ("\n" if names else ""))

    asm.inventory["operations"] = rows
    print("    %d custom operation signature(s): %d Function(s), %d Action(s)"
          % (len(custom_rows), len({r["Name"] for r in custom_functions}),
             len({r["Name"] for r in custom_actions})))

    if custom_actions:
        asm.add("SURF-001", ST_INFO,
                "%d custom Action(s) are exposed to the tested identity. Actions modify state "
                "and are not invoked by this tool; each requires manual authorisation testing."
                % len({r["Name"] for r in custom_actions}),
                affected=sorted({r["Name"] for r in custom_actions}))
    else:
        asm.add("SURF-001", ST_PASS, "No custom Actions were identified in the metadata document.")

    if modern_flows:
        print("    %d modern Power Automate flow(s) visible" % len(modern_flows))
    return rows


def step_entity_definitions(http, asm, base_url):
    banner(3, 14, "EntityDefinitions -- schema inventory")
    url = api(base_url, "EntityDefinitions?$select=LogicalName,DisplayName,IsCustomEntity,"
                        "EntitySetName,ObjectTypeCode,IsAuditEnabled,IsPrivate")
    res = http.get(url, timeout=120)
    if res["status"] != 200 or not isinstance(res["body"], dict):
        print("    %s -- not reachable (metadata privilege?)" % status_word(res))
        asm.add("DISC-002", ST_PASS if res["status"] in (401, 403) else ST_ERROR,
                "EntityDefinitions returned %s for the tested identity." % status_word(res))
        return []

    entities = res["body"].get("value", []) or []
    rows = [{
        "LogicalName": e.get("LogicalName", ""),
        "DisplayName": display_name_text(e.get("DisplayName")) or "",
        "IsCustomEntity": e.get("IsCustomEntity"),
        "EntitySetName": e.get("EntitySetName", ""),
        "ObjectTypeCode": e.get("ObjectTypeCode"),
        "IsAuditEnabled": ((e.get("IsAuditEnabled") or {}).get("Value")
                           if isinstance(e.get("IsAuditEnabled"), dict) else e.get("IsAuditEnabled")),
        "IsPrivate": e.get("IsPrivate"),
    } for e in entities]

    cols = ["LogicalName", "DisplayName", "IsCustomEntity", "EntitySetName",
            "ObjectTypeCode", "IsAuditEnabled", "IsPrivate"]
    write_json(rows, os.path.join(asm.out_dir, "entities_all.json"))
    write_csv(rows, os.path.join(asm.out_dir, "entities_all.csv"), cols)

    custom = [r for r in rows if r["IsCustomEntity"] is True]
    write_json(custom, os.path.join(asm.out_dir, "entities_custom.json"))
    write_csv(custom, os.path.join(asm.out_dir, "entities_custom.csv"), cols)

    asm.inventory["entities"] = rows
    print("    OK -- %d table(s): %d custom, %d built-in"
          % (len(rows), len(custom), len(rows) - len(custom)))

    unaudited = [r["LogicalName"] for r in custom if r["IsAuditEnabled"] is False]
    detail = ("Full schema metadata was returned to the tested identity: %d tables, of which "
              "%d are bespoke to this organisation." % (len(rows), len(custom)))
    if unaudited:
        detail += (" %d custom table(s) have auditing disabled, so reads and writes against them "
                   "leave no platform audit record." % len(unaudited))
    asm.add("DISC-002", ST_OPEN, detail,
            evidence=[{"request": "GET %s" % url, "status": 200,
                       "note": "%d tables returned" % len(rows)}])
    return custom


def step_attribute_metadata(http, asm, base_url, custom_entities, limit):
    """
    Column names are metadata and are readable even where the rows are not, so
    this locates credential-bearing columns across the whole custom schema --
    including on tables the tested identity cannot read.
    """
    ordered = sorted(custom_entities, key=config_table_priority)
    targets = ordered if limit in (0, None) else ordered[:limit]
    skipped = len(ordered) - len(targets)
    banner(4, 14, "Attribute metadata -- credential-bearing column discovery (%d of %d table(s))"
           % (len(targets), len(ordered)))
    if skipped:
        print("    NOTE: %d table(s) not analysed (--attr-limit %d). Config-sounding names were "
              "prioritised; pass --attr-limit 0 for all." % (skipped, limit))
    if not targets:
        asm.add("DISC-003", ST_SKIPPED, "No custom tables were available to enumerate.")
        return []

    flagged = []
    all_attrs = []
    for e in targets:
        ln = e["LogicalName"]
        url = api(base_url, "EntityDefinitions(LogicalName='%s')/Attributes"
                            "?$select=LogicalName,SchemaName,AttributeType,IsCustomAttribute"
                            % quote(ln, safe=""))
        res = http.get(url, timeout=60)
        if res["status"] != 200 or not isinstance(res["body"], dict):
            continue
        for a in res["body"].get("value", []) or []:
            name = a.get("LogicalName", "")
            rec = {"Entity": ln, "Attribute": name,
                   "AttributeType": a.get("AttributeType", ""),
                   "IsCustom": a.get("IsCustomAttribute")}
            all_attrs.append(rec)
            if is_secret_field_name(name):
                flagged.append(rec)
                print("    [!] %s.%s (%s)" % (ln, name, a.get("AttributeType", "")))

    write_json(all_attrs, os.path.join(asm.out_dir, "attributes_custom_entities.json"))
    if flagged:
        write_csv(flagged, os.path.join(asm.out_dir, "attributes_credential_named.csv"),
                  ["Entity", "Attribute", "AttributeType", "IsCustom"])
        asm.add("DISC-003", ST_OPEN,
                "%d column(s) across %d table(s) are named in a way that indicates they store "
                "credential material. Column metadata is readable even where the rows are not, "
                "so this identifies credential storage regardless of row-level access."
                % (len(flagged), len({f["Entity"] for f in flagged})),
                affected=["%s.%s" % (f["Entity"], f["Attribute"]) for f in flagged],
                evidence=[{"request": "GET EntityDefinitions(LogicalName='%s')/Attributes" % f["Entity"],
                           "status": 200, "note": "%s (%s)" % (f["Attribute"], f["AttributeType"])}
                          for f in flagged[:25]])
    else:
        print("    No credential-named columns found across the analysed tables.")
        detail = ("No column names matching credential keywords were found across %d custom "
                  "table(s)." % len(targets))
        if skipped:
            detail += (" %d further table(s) were not analysed because of the configured limit, "
                       "so this is not a complete result." % skipped)
        asm.add("DISC-003", ST_THROTTLED if skipped else ST_PASS, detail)

    # File and Image columns are downloadable blobs and are worth listing.
    blobs = [a for a in all_attrs if a["AttributeType"] in ("File", "Image")]
    if blobs:
        asm.inventory["blob_columns"] = blobs
        print("    %d File/Image column(s) found (downloadable at /<column>/$value)" % len(blobs))
    return flagged


# ---------------------------------------------------------------------------
# Identity and authorisation
# ---------------------------------------------------------------------------

def step_whoami(http, asm, base_url):
    banner(5, 14, "WhoAmI -- tested identity")
    res = http.get(api(base_url, "WhoAmI()"))
    if res["status"] != 200 or not isinstance(res["body"], dict):
        print("    %s" % status_word(res))
        asm.identity = {"error": status_word(res)}
        return {}
    body = res["body"]
    print("    OK -- UserId=%s BusinessUnitId=%s OrganizationId=%s"
          % (body.get("UserId"), body.get("BusinessUnitId"), body.get("OrganizationId")))
    write_json(body, os.path.join(asm.out_dir, "whoami.json"))
    asm.identity = {
        "UserId": body.get("UserId"),
        "BusinessUnitId": body.get("BusinessUnitId"),
        "OrganizationId": body.get("OrganizationId"),
    }

    # Resolve a friendly name and the roles actually assigned to this identity.
    uid = body.get("UserId")
    if uid:
        u = http.get(api(base_url, "systemusers(%s)?$select=fullname,domainname,"
                                   "internalemailaddress" % uid))
        if u["status"] == 200 and isinstance(u["body"], dict):
            asm.identity.update({
                "FullName": u["body"].get("fullname"),
                "DomainName": u["body"].get("domainname"),
                "Email": u["body"].get("internalemailaddress"),
            })
            print("    Identity: %s (%s)" % (u["body"].get("fullname"),
                                             u["body"].get("domainname")))
        r = http.get_all(api(base_url, "systemusers(%s)/systemuserroles_association"
                                       "?$select=name,roleid" % uid))
        if r["status"] == 200:
            rows = r.get("rows", [])
            asm.identity["Roles"] = [x.get("name") for x in rows if x.get("name")]
            asm.identity["RoleIds"] = [x.get("roleid") for x in rows if x.get("roleid")]
            if asm.identity["Roles"]:
                print("    Assigned roles: %s" % ", ".join(asm.identity["Roles"]))
    return asm.identity


def step_impersonation(http, asm, base_url, candidates, max_attempts):
    """
    The highest-value single check in the tool: one GET per candidate, and a
    changed UserId proves the tested identity can execute as another user.
    """
    banner(6, 14, "Impersonation test (MSCRMCallerID / CallerObjectId)")
    own = (asm.identity or {}).get("UserId")
    if not own:
        print("    SKIPPED -- WhoAmI did not return a UserId to compare against")
        asm.add("IMPR-001", ST_SKIPPED,
                "WhoAmI did not return a UserId, so impersonation could not be evaluated.")
        return []
    if not candidates:
        print("    SKIPPED -- no other user GUIDs available to test with")
        asm.add("IMPR-001", ST_SKIPPED,
                "No other user identifiers were retrievable, so impersonation could not be "
                "evaluated. Re-run with a readable user table, or supply a GUID manually.")
        return []

    successes = []
    attempts = 0
    for user in candidates:
        if attempts >= max_attempts:
            break
        uid = user.get("systemuserid")
        if not uid or uid.lower() == str(own).lower():
            continue
        attempts += 1
        label = user.get("fullname") or uid
        for header in ("MSCRMCallerID", "CallerObjectId"):
            res = http.get(api(base_url, "WhoAmI()"), extra_headers={header: uid})
            if res["status"] == 200 and isinstance(res["body"], dict):
                returned = str(res["body"].get("UserId", "")).lower()
                if returned and returned == uid.lower() and returned != str(own).lower():
                    print("    [!!] IMPERSONATION SUCCEEDED as %s via %s" % (label, header))
                    successes.append({"user": label, "systemuserid": uid, "header": header,
                                      "returned_userid": returned})
                    break
        else:
            print("    denied: %s" % label)

    write_json(successes, os.path.join(asm.out_dir, "impersonation_results.json"))
    if successes:
        asm.add("IMPR-001", ST_OPEN,
                "The tested identity successfully executed requests as %d other user(s) by "
                "supplying an impersonation header. The platform returned the impersonated "
                "user's UserId from WhoAmI, confirming the request ran in that user's security "
                "context. Every subsequent request can be issued as any user in the "
                "environment, including administrators." % len(successes),
                affected=["%s (%s via %s)" % (s["user"], s["systemuserid"], s["header"])
                          for s in successes],
                evidence=[{"request": "GET %s\n%s: %s" % (api(base_url, "WhoAmI()"),
                                                          s["header"], s["systemuserid"]),
                           "status": 200,
                           "note": "WhoAmI returned UserId=%s (impersonated), not %s (authenticated)"
                                   % (s["returned_userid"], own)} for s in successes[:5]])
    else:
        print("    %d candidate(s) tested, all denied" % attempts)
        asm.add("IMPR-001", ST_PASS,
                "Impersonation was attempted against %d user(s) using both the on-premises and "
                "online impersonation headers. All attempts were rejected, indicating the tested "
                "identity does not hold the 'Act on Behalf of Another User' privilege." % attempts)
    return successes


def step_roles_and_privileges(http, asm, base_url):
    banner(7, 14, "Security roles and privileges")
    roles = http.get_all(api(base_url, "roles?$select=name,roleid,_businessunitid_value"))
    if roles["status"] == 200:
        write_json(roles["rows"], os.path.join(asm.out_dir, "roles.json"))
        asm.inventory["roles"] = roles["rows"]
        print("    roles: %d record(s)%s" % (len(roles["rows"]),
                                             " (truncated)" if roles.get("truncated") else ""))
    else:
        print("    roles: %s" % status_word(roles))
        asm.inventory["roles"] = []

    privs = http.get_all(api(base_url, "privileges?$select=name,privilegeid,accessright"))
    if privs["status"] == 200:
        write_json(privs["rows"], os.path.join(asm.out_dir, "privileges.json"))
        asm.inventory["privileges"] = privs["rows"]
        print("    privileges: %d record(s)%s" % (len(privs["rows"]),
                                                  " (truncated)" if privs.get("truncated") else ""))
    else:
        print("    privileges: %s" % status_word(privs))
        asm.inventory["privileges"] = []


def step_users(http, asm, base_url, max_pages):
    banner(8, 14, "User directory enumeration")
    url = api(base_url, "systemusers?$select=fullname,domainname,internalemailaddress,"
                        "systemuserid,isdisabled,_businessunitid_value")
    res = http.get_all(url, max_pages=max_pages)
    if res["status"] != 200:
        print("    %s -- not reachable" % status_word(res))
        asm.add("ENUM-001", ST_PASS if res["status"] in (401, 403) else ST_ERROR,
                "The user table returned %s for the tested identity." % status_word(res))
        asm.inventory["users"] = []
        return []

    rows = res.get("rows", [])
    write_json(rows, os.path.join(asm.out_dir, "users.json"))
    write_csv(rows, os.path.join(asm.out_dir, "users.csv"),
              ["fullname", "domainname", "internalemailaddress", "systemuserid", "isdisabled"])
    asm.inventory["users"] = rows
    enabled = [u for u in rows if not u.get("isdisabled")]
    with_domain = [u for u in rows if u.get("domainname")]
    print("    OK -- %d user(s) retrieved across %d page(s)%s"
          % (len(rows), res.get("pages", 1), " (truncated)" if res.get("truncated") else ""))

    detail = ("The full user directory was readable: %d accounts (%d enabled), of which %d expose "
              "a domain logon name. This provides a complete, validated username list for "
              "credential attacks against the identity provider and seeds any impersonation "
              "attempt." % (len(rows), len(enabled), len(with_domain)))
    if res.get("truncated"):
        detail += (" Pagination was stopped at the configured page limit, so the true account "
                   "count is higher than reported here.")
    asm.add("ENUM-001", ST_OPEN, detail,
            evidence=[{"request": "GET %s" % url, "status": 200,
                       "note": "%d accounts returned over %d page(s)"
                               % (len(rows), res.get("pages", 1))}])
    return rows


# ---------------------------------------------------------------------------
# Sensitive table exposure
# ---------------------------------------------------------------------------

def probe_table(http, base_url, table, top):
    path = "%s?$top=%d" % (table["set"], top)
    if table.get("select"):
        path += "&$select=%s" % table["select"]
    res = http.get(api(base_url, path), timeout=45)
    records = []
    if res["status"] == 200 and isinstance(res["body"], dict):
        records = res["body"].get("value", []) or []
    return res, records


def step_sensitive_tables(http, asm, base_url, tables, top, step_no, label):
    banner(step_no, 14, "%s (%d table(s), read-only, $top=%d)" % (label, len(tables), top))
    rows = []
    grouped = {}

    for table in tables:
        res, records = probe_table(http, base_url, table, top)
        accessible = res["status"] == 200

        if res["error"]:
            word = "ERROR"
        elif res["throttled"]:
            word = "429 throttled -- INCONCLUSIVE"
        elif accessible:
            word = "ACCESSIBLE (%d record(s))" % len(records)
        elif res["status"] in (401, 403):
            word = "denied (expected)"
        elif res["status"] == 404:
            word = "not present"
        else:
            word = "HTTP %s" % res["status"]

        sev = CHECK_CATALOG.get(table["check"], {}).get("severity", "INFO")
        marker = "[!]" if accessible and sev in ("CRITICAL", "HIGH") else "   "
        print("    %s %-9s %-34s %s" % (marker, sev, table["label"], word))

        for rec in records:
            asm.secrets.extend(walk_for_secrets(rec, table["set"], table["label"],
                                                record_id_of(rec)))

        row = {
            "EntitySet": table["set"], "Label": table["label"], "Check": table["check"],
            "Severity": sev, "StatusCode": res["status"], "Accessible": accessible,
            "Throttled": res["throttled"], "SampleCount": len(records),
            "Error": res["error"], "Records": records,
        }
        rows.append(row)
        grouped.setdefault(table["check"], []).append(row)

    for check_id, group in grouped.items():
        open_rows = [g for g in group if g["Accessible"]]
        throttled_rows = [g for g in group if g["Throttled"]]
        absent = [g for g in group if g["StatusCode"] == 404]
        if open_rows:
            names = ", ".join("%s (%s)" % (g["Label"], g["EntitySet"]) for g in open_rows)
            total = sum(g["SampleCount"] for g in open_rows)
            asm.add(check_id, ST_OPEN,
                    "The tested identity was able to read %s. %d sample record(s) were retrieved "
                    "and are included as evidence." % (names, total),
                    affected=[g["EntitySet"] for g in open_rows],
                    evidence=[{"request": "GET %s" % api(base_url, "%s?$top=%d" % (g["EntitySet"], top)),
                               "status": g["StatusCode"],
                               "note": "%d record(s) returned" % g["SampleCount"],
                               "data": g["Records"][:3]} for g in open_rows])
        elif throttled_rows:
            asm.add(check_id, ST_THROTTLED,
                    "Service protection limits prevented this check from completing for: %s."
                    % ", ".join(g["EntitySet"] for g in throttled_rows))
        elif absent and len(absent) == len(group):
            asm.add(check_id, ST_SKIPPED,
                    "The relevant table(s) are not present in this environment (%s)."
                    % ", ".join(g["EntitySet"] for g in absent))
        else:
            asm.add(check_id, ST_PASS,
                    "Access was correctly denied to %s."
                    % ", ".join("%s (%s)" % (g["Label"], g["EntitySet"]) for g in group))

    write_json(rows, os.path.join(asm.out_dir, "sensitive_table_checks.json"))
    write_csv(rows, os.path.join(asm.out_dir, "sensitive_table_checks.csv"),
              ["EntitySet", "Label", "Check", "Severity", "StatusCode", "Accessible",
               "Throttled", "SampleCount", "Error"])
    flagged = sum(1 for r in rows if r["Accessible"])
    print("    --> %d/%d accessible to the tested identity" % (flagged, len(rows)))
    return rows


def step_portal_check(http, asm, base_url, top):
    banner(10, 14, "Power Pages / portal configuration")
    detect = http.get(api(base_url, "adx_websites?$top=1"), timeout=30)
    if detect["status"] == 404:
        print("    No portal installation detected (adx_websites not present) -- skipped")
        asm.add("EXPO-014", ST_SKIPPED,
                "No Power Pages / portal installation was detected in this environment.")
        return []

    rows = step_sensitive_tables(http, asm, base_url, PORTAL_TABLES, top, 10,
                                 "Portal tables")

    # The specific failure mode worth calling out: a Global-scope permission
    # bound to an anonymous web role.
    perms = [r for r in rows if r["EntitySet"] == "adx_entitypermissions" and r["Accessible"]]
    risky = []
    for r in perms:
        for rec in r["Records"]:
            scope = str(rec.get("adx_scope", ""))
            if scope in ("756150000", "1") or "global" in scope.lower():
                risky.append(rec)
    if risky:
        asm.add("EXPO-014", ST_OPEN, supersede=True, detail=
                "%d portal table permission(s) are configured with Global scope. A Global-scope "
                "permission associated with an anonymous web role exposes the entire table to "
                "unauthenticated internet users. Confirm the web role association for each."
                % len(risky),
                severity="CRITICAL",
                affected=[rec.get("adx_entityname") or rec.get("adx_name") or "(unnamed)"
                          for rec in risky],
                title_suffix="Global-scope permissions present")
    return rows


def step_environment_variables(http, asm, base_url):
    banner(11, 14, "Environment variables")
    defs = http.get_all(api(base_url, "environmentvariabledefinitions"
                                      "?$select=schemaname,displayname,type,defaultvalue"))
    vals = http.get_all(api(base_url, "environmentvariablevalues?$select=schemaname,value"))

    def_rows = defs.get("rows", []) if defs["status"] == 200 else []
    val_rows = vals.get("rows", []) if vals["status"] == 200 else []
    write_json(def_rows, os.path.join(asm.out_dir, "environment_variable_definitions.json"))
    write_json(val_rows, os.path.join(asm.out_dir, "environment_variable_values.json"))
    asm.inventory["env_var_definitions"] = def_rows
    asm.inventory["env_var_values"] = val_rows

    if defs["status"] != 200 and vals["status"] != 200:
        print("    definitions: %s, values: %s" % (status_word(defs), status_word(vals)))
        asm.add("SECR-002", ST_PASS if defs["status"] in (401, 403) else ST_ERROR,
                "Environment variable tables returned %s / %s for the tested identity."
                % (status_word(defs), status_word(vals)))
        return []

    print("    definitions: %d, values: %d" % (len(def_rows), len(val_rows)))

    flagged = []
    # The telltale name is in the definition; the secret is in the value row.
    # A per-column name scan alone would never correlate the two.
    for row in val_rows:
        name = row.get("schemaname", "")
        value = row.get("value")
        if value in (None, "", []):
            continue
        hits = scan_value(str(value))
        if is_secret_field_name(name) or hits:
            flagged.append({"Variable": name, "Where": "value", "Value": str(value)[:400],
                            "Why": hits[0][1] if hits else "variable name matches credential keyword"})
    for row in def_rows:
        name = row.get("schemaname", "")
        value = row.get("defaultvalue")
        if value in (None, "", []):
            continue
        hits = scan_value(str(value))
        if is_secret_field_name(name) or hits:
            flagged.append({"Variable": name, "Where": "defaultvalue", "Value": str(value)[:400],
                            "Why": hits[0][1] if hits else "variable name matches credential keyword"})

    if flagged:
        for f in flagged:
            print("    [!] %s (%s): %s" % (f["Variable"], f["Where"], f["Why"]))
        write_csv(flagged, os.path.join(asm.out_dir, "environment_variable_findings.csv"),
                  ["Variable", "Where", "Value", "Why"])
        asm.add("SECR-002", ST_OPEN,
                "%d environment variable(s) hold a literal value that appears to be credential "
                "material. The correct pattern for a secret is a variable of type 'Secret' "
                "referencing Azure Key Vault, where the value never enters Dataverse."
                % len(flagged),
                affected=[f["Variable"] for f in flagged],
                evidence=[{"request": "GET %s" % api(base_url, "environmentvariablevalues"),
                           "status": 200,
                           "note": "%s (%s): %s" % (f["Variable"], f["Where"], f["Why"]),
                           "data": f["Value"]} for f in flagged[:10]])
    else:
        asm.add("SECR-002", ST_PASS,
                "No environment variable was found holding plaintext credential material "
                "(%d definition(s), %d value(s) reviewed)." % (len(def_rows), len(val_rows)))
    return flagged


# ---------------------------------------------------------------------------
# Deep content probes
# ---------------------------------------------------------------------------

def _decode_content(blob):
    """Decodes a base64 column, transparently handling gzip."""
    try:
        raw = base64.b64decode(blob)
    except Exception:
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return None


def step_web_resources(http, asm, base_url, limit):
    print("\n    Web resources -- retrieving and scanning client-side source ...")
    res = http.get_all(api(base_url, "webresourceset?$select=name,displayname,webresourcetype,"
                                     "content&$filter=webresourcetype eq 3 or webresourcetype eq 1"
                                     "&$top=%d" % limit), max_pages=3)
    if res["status"] != 200:
        print("      %s" % status_word(res))
        asm.add("EXPO-007", ST_PASS if res["status"] in (401, 403) else ST_ERROR,
                "Web resource content returned %s for the tested identity." % status_word(res))
        return []

    rows = res.get("rows", [])
    hits = []
    for wr in rows:
        source = _decode_content(wr.get("content") or "")
        if not source:
            continue
        name = wr.get("name") or wr.get("displayname") or "(unnamed)"
        for confidence, rule, snippet in scan_value(source):
            hits.append({"Resource": name, "Confidence": confidence, "Rule": rule,
                         "Evidence": snippet})
        # Internal hostnames and endpoints are valuable even without a secret.
        for m in re.finditer(r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s\"'<>)]{0,80})?", source):
            host = urlparse(m.group(0)).netloc.lower()
            if host and not any(host.endswith(d) for d in (
                    "microsoft.com", "microsoftonline.com", "dynamics.com", "office.com",
                    "azureedge.net", "w3.org", "jquery.com", "googleapis.com", "github.com")):
                hits.append({"Resource": name, "Confidence": "endpoint",
                             "Rule": "non-Microsoft endpoint referenced in client-side code",
                             "Evidence": m.group(0)[:200]})

    # De-duplicate noisy repeats of the same endpoint in the same resource.
    seen = set()
    deduped = []
    for h in hits:
        key = (h["Resource"], h["Rule"], h["Evidence"][:80])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(h)

    write_json(deduped, os.path.join(asm.out_dir, "webresource_findings.json"))
    print("      %d resource(s) retrieved, %d observation(s)" % (len(rows), len(deduped)))

    strong = [h for h in deduped if h["Confidence"] in ("pattern", "keyword")]
    if rows:
        detail = ("%d web resource(s) containing client-side code were retrieved in full. "
                  % len(rows))
        if strong:
            detail += ("%d of them contain credential material or hardcoded keys. "
                       % len({h["Resource"] for h in strong}))
        endpoints = {h["Evidence"] for h in deduped if h["Confidence"] == "endpoint"}
        if endpoints:
            detail += ("%d distinct non-Microsoft endpoint(s) are referenced, disclosing "
                       "internal hostnames and integration targets." % len(endpoints))
        asm.add("EXPO-007", ST_OPEN, detail, supersede=True,
                severity="CRITICAL" if strong else "HIGH",
                affected=sorted({h["Resource"] for h in deduped})[:50],
                evidence=[{"request": "GET %s" % api(base_url, "webresourceset(...)?$select=content"),
                           "status": 200,
                           "note": "%s -- %s (%s)" % (h["Resource"], h["Rule"], h["Confidence"]),
                           "data": h["Evidence"]} for h in (strong or deduped)[:15]])
    else:
        asm.add("EXPO-007", ST_PASS, "No web resource content was retrievable.")
    return deduped


def step_report_definitions(http, asm, base_url, limit):
    print("\n    SSRS report definitions -- extracting and scanning RDL ...")
    res = http.get_all(api(base_url, "reports?$select=name,filename,bodybinary,bodytext"
                                     "&$top=%d" % limit), max_pages=3)
    if res["status"] != 200:
        print("      %s" % status_word(res))
        return []

    rows = res.get("rows", [])
    hits = []
    for rep in rows:
        name = rep.get("name") or rep.get("filename") or "(unnamed)"
        rdl = _decode_content(rep.get("bodybinary") or "") or rep.get("bodytext") or ""
        if not rdl:
            continue
        for confidence, rule, snippet in scan_value(rdl):
            hits.append({"Report": name, "Confidence": confidence, "Rule": rule,
                         "Evidence": snippet})
        # ConnectString and embedded queries are the reason this check exists.
        for m in re.finditer(r"<ConnectString>(.{0,400}?)</ConnectString>", rdl, re.S | re.I):
            hits.append({"Report": name, "Confidence": "pattern",
                         "Rule": "RDL data source connection string",
                         "Evidence": m.group(1).strip()[:300]})
        for m in re.finditer(r"<CommandText>(.{0,300}?)</CommandText>", rdl, re.S | re.I):
            hits.append({"Report": name, "Confidence": "schema",
                         "Rule": "embedded report query (discloses backing schema)",
                         "Evidence": " ".join(m.group(1).split())[:300]})

    # The same connection string can match both the generic SQL pattern and the
    # RDL-specific one; collapse those so the finding text counts strings, not rules.
    seen = set()
    deduped = []
    for h in hits:
        key = (h["Report"], re.sub(r"\s+", "", h["Evidence"])[:120])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(h)
    hits = deduped

    write_json(hits, os.path.join(asm.out_dir, "report_definition_findings.json"))
    print("      %d report(s) retrieved, %d observation(s)" % (len(rows), len(hits)))

    if hits:
        conn = [h for h in hits if "connection string" in h["Rule"]]
        creds = [h for h in hits if h["Confidence"] == "pattern" and h not in conn]
        detail = ("%d report definition(s) were retrieved and their RDL parsed. "
                  % len({h["Report"] for h in hits}))
        if conn:
            detail += "%d data source connection string(s) were recovered. " % len(conn)
        if creds:
            detail += "%d credential pattern(s) were matched inside the definitions. " % len(creds)
        queries = [h for h in hits if h["Confidence"] == "schema"]
        if queries:
            detail += ("%d embedded quer(y/ies) disclose the backing database schema."
                       % len(queries))
        asm.add("EXPO-003", ST_OPEN, detail, supersede=True,
                affected=sorted({h["Report"] for h in hits})[:50],
                evidence=[{"request": "GET %s" % api(base_url, "reports(...)?$select=bodybinary"),
                           "status": 200,
                           "note": "%s -- %s" % (h["Report"], h["Rule"]),
                           "data": h["Evidence"]} for h in hits[:15]])
    return hits


def step_trace_logs(http, asm, base_url, limit):
    print("\n    Plug-in trace logs -- scanning message blocks ...")
    res = http.get_all(api(base_url, "plugintracelogs?$select=messageblock,exceptiondetails,"
                                     "typename,primaryentity,createdon&$top=%d" % limit),
                       max_pages=3)
    if res["status"] != 200:
        print("      %s" % status_word(res))
        return []
    rows = res.get("rows", [])
    before = len(asm.secrets)
    for rec in rows:
        asm.secrets.extend(walk_for_secrets(rec, "plugintracelog", "Plug-in Trace Log",
                                            record_id_of(rec)))
    gained = len(asm.secrets) - before
    print("      %d log entr(y/ies) retrieved, %d observation(s)" % (len(rows), gained))
    if rows:
        asm.add("EXPO-004", ST_OPEN, supersede=True, detail=
                "%d plug-in trace log %s readable, and %d observation(s) of credential or "
                "sensitive content were made within them. Trace logging is enabled in this "
                "environment." % (len(rows), "entry was" if len(rows) == 1 else "entries were",
                                  gained),
                severity="CRITICAL" if gained else "HIGH",
                evidence=[{"request": "GET %s" % api(base_url, "plugintracelogs?$top=%d" % limit),
                           "status": 200,
                           "note": "%s on %s" % (r.get("typename"), r.get("primaryentity")),
                           "data": (r.get("messageblock") or "")[:600]} for r in rows[:5]])
    return rows


def step_blob_columns(http, asm, base_url, entities, limit):
    """Lists File/Image columns, which are downloadable at /<column>/$value."""
    blobs = asm.inventory.get("blob_columns") or []
    if not blobs:
        return []
    print("\n    File/Image columns -- %d downloadable blob column(s) identified" % len(blobs))
    for b in blobs[:limit]:
        print("      %s.%s (%s) -> GET %s(<id>)/%s/$value"
              % (b["Entity"], b["Attribute"], b["AttributeType"],
                 b["Entity"], b["Attribute"]))
    return blobs


# ---------------------------------------------------------------------------
# Access matrix
# ---------------------------------------------------------------------------

CONFIG_TABLE_NAME_HINTS = (
    "config", "setting", "parameter", "param", "credential", "secret", "integration",
    "connection", "endpoint", "apikey", "token", "auth", "property", "environment",
    "global", "option", "preference", "constant", "lookup", "registry", "vault",
)


def config_table_priority(entity):
    """
    Orders tables so that anything whose NAME suggests configuration is analysed
    first. Where a cap applies it should fall on the least interesting tables,
    not on whichever ones the metadata endpoint happened to return last.
    """
    name = ("%s %s" % (entity.get("LogicalName", ""),
                       entity.get("DisplayName", ""))).lower()
    return 0 if any(h in name for h in CONFIG_TABLE_NAME_HINTS) else 1


def has_key_value_shape(records):
    """
    Decides whether a table is a key/value configuration table, from the records
    already retrieved. Such a table is worth reading in full rather than
    sampling: a ten-row sample of a two-hundred-row settings table will usually
    miss the handful of rows that hold credentials, and those rows are the whole
    reason to look at it.
    """
    for rec in records[:10]:
        if not isinstance(rec, dict):
            continue
        plain = [c for c in rec
                 if not c.startswith("@") and not (c.startswith("_") and c.endswith("_value"))
                 and c.lower() not in DATAVERSE_SYSTEM_COLUMNS]
        has_key = any(any(h in c.lower() for h in KEY_COLUMN_HINTS)
                      and not c.lower().endswith("id")
                      and isinstance(rec.get(c), str) for c in plain)
        has_value = any(any(h in c.lower() for h in VALUE_COLUMN_HINTS)
                        and not c.lower().endswith("id") for c in plain)
        if has_key and has_value:
            return True
    return False


def step_entity_access(http, asm, base_url, custom_entities, top, config_top=500,
                       force_tables=()):
    banner(12, 14, "Access matrix -- live GET against %d custom table(s), $top=%d"
           % (len(custom_entities), top))
    rows = []
    for e in custom_entities:
        ln = e["LogicalName"]
        eset = e.get("EntitySetName") or "%ss" % ln
        res = http.get(api(base_url, "%s?$top=%d&$count=true" % (eset, top)), timeout=45)
        records = []
        total_rows = None
        if res["status"] == 200 and isinstance(res["body"], dict):
            records = res["body"].get("value", []) or []
            total_rows = res["body"].get("@odata.count")

        if res["error"]:
            word, accessible = "ERROR (%s)" % res["error"][:60], False
        elif res["throttled"]:
            word, accessible = "429 throttled -- INCONCLUSIVE", False
        elif res["status"] == 200:
            word, accessible = "200 OK, %d record(s)" % len(records), True
        elif res["status"] in (401, 403):
            word, accessible = "%s denied" % res["status"], False
        elif res["status"] == 404:
            word, accessible = "404 not found", False
        else:
            word, accessible = "HTTP %s" % res["status"], False

        print("    %-44s %s" % ("%s (%s)" % (ln, eset), word))

        deepened = False
        deep_reason = ""
        if accessible and records and config_top > len(records):
            forced = ln in force_tables or eset in force_tables
            if forced:
                deep_reason = "requested with --tables"
            elif has_key_value_shape(records):
                deep_reason = "key/value configuration shape"
            elif config_table_priority(e) == 0:
                deep_reason = "table name suggests configuration"
            else:
                # Any credential signal at all in the sample justifies reading the
                # rest: the sample is 10 rows of a table that may hold thousands.
                for rec in records:
                    if walk_for_secrets(rec, "probe", ln):
                        deep_reason = "credential signal in the sample"
                        break

            if deep_reason:
                deep = http.get_all(api(base_url, "%s?$top=%d" % (eset, config_top)),
                                    max_pages=5, timeout=90)
                if deep["status"] == 200 and len(deep.get("rows", [])) > len(records):
                    records = deep["rows"]
                    deepened = True
                    print("        %s -- read %d row(s) in full" % (deep_reason, len(records)))

        for rec in records:
            asm.secrets.extend(walk_for_secrets(rec, "entity", ln, record_id_of(rec)))

        rows.append({"LogicalName": ln, "EntitySetName": eset,
                     "StatusCode": res["status"], "Accessible": accessible,
                     "Throttled": res["throttled"], "SampleCount": len(records),
                     "TotalRows": total_rows if total_rows is not None else "",
                     "Coverage": ("all" if (total_rows is not None and len(records) >= total_rows)
                                  else ("%d of %s" % (len(records), total_rows)
                                        if total_rows is not None else "unknown")),
                     "DeepReadReason": deep_reason, "ConfigTable": deepened,
                     "Error": res["error"],
                     # Only a slice is kept as report evidence; every row was scanned.
                     "Records": records[:25]})

    write_json(rows, os.path.join(asm.out_dir, "entity_access_matrix.json"))
    write_csv(rows, os.path.join(asm.out_dir, "entity_access_matrix.csv"),
              ["LogicalName", "EntitySetName", "StatusCode", "Accessible", "Throttled",
               "SampleCount", "TotalRows", "Coverage", "DeepReadReason", "ConfigTable",
               "Error"])

    accessible = [r for r in rows if r["Accessible"]]
    throttled = [r for r in rows if r["Throttled"]]
    with_data = [r for r in accessible if r["SampleCount"] > 0]
    partial = [r for r in accessible
               if isinstance(r.get("TotalRows"), int) and r["SampleCount"] < r["TotalRows"]]
    if partial:
        print("    NOTE: %d readable table(s) were only sampled, not read in full:" % len(partial))
        for r in sorted(partial, key=lambda x: -x["TotalRows"])[:10]:
            print("        %-38s %s row(s) read of %s"
                  % (r["LogicalName"][:38], r["SampleCount"], r["TotalRows"]))
        print("        Raise --access-top, or name them with --tables, to read these in full.")
    print("    --> %d/%d readable, %d returned data, %d inconclusive (throttled)"
          % (len(accessible), len(rows), len(with_data), len(throttled)))

    detail = ("%d of %d custom tables are readable by the tested identity; %d returned data in "
              "the sample. Each readable table should be checked against the identity's business "
              "need." % (len(accessible), len(rows), len(with_data)))
    if partial:
        detail += (" %d readable table(s) hold more rows than were retrieved, so credential "
                   "detection over their contents is incomplete; the Coverage column records "
                   "how much of each was read." % len(partial))
    asm.add("AUTHZ-005", ST_INFO, detail,
            affected=["%s (%s)" % (r["LogicalName"], r.get("Coverage", "unknown"))
                      for r in accessible])
    if throttled:
        asm.add("CFG-002", ST_THROTTLED,
                "%d table(s) could not be assessed because service protection limits were reached "
                "after the retry budget was exhausted. These are untested, not inaccessible."
                % len(throttled),
                affected=[r["LogicalName"] for r in throttled])
    return rows


def step_expand_pivot(http, asm, base_url, access_rows, entities, limit):
    """
    Retries each denied table through a readable related table. Table-level
    privileges are not always enforced across relationship traversal, so a
    denied direct read is not proof the data is unreachable.
    """
    denied = [r for r in access_rows if not r["Accessible"] and r["StatusCode"] in (401, 403)]
    readable = [r for r in access_rows if r["Accessible"]]
    if not denied or not readable:
        asm.add("AUTHZ-004", ST_SKIPPED,
                "No combination of denied and readable tables was available to test relationship "
                "traversal.")
        return []

    print("\n    Relationship traversal -- retrying %d denied table(s) via $expand ..."
          % min(len(denied), limit))
    successes = []
    for target in denied[:limit]:
        tln = target["LogicalName"]
        rel = http.get(api(base_url, "EntityDefinitions(LogicalName='%s')"
                                     "/ManyToOneRelationships?$select=ReferencingEntity,"
                                     "ReferencingEntityNavigationPropertyName,ReferencedEntity"
                           % quote(tln, safe="")), timeout=45)
        if rel["status"] != 200 or not isinstance(rel["body"], dict):
            continue
        readable_names = {r["LogicalName"]: r for r in readable}
        for r in (rel["body"].get("value", []) or [])[:10]:
            src = r.get("ReferencingEntity")
            nav = r.get("ReferencingEntityNavigationPropertyName")
            if not src or not nav or src not in readable_names:
                continue
            src_set = readable_names[src]["EntitySetName"]
            url = api(base_url, "%s?$top=3&$expand=%s" % (src_set, nav))
            res = http.get(url, timeout=45)
            if res["status"] == 200 and isinstance(res["body"], dict):
                vals = res["body"].get("value", []) or []
                leaked = [v.get(nav) for v in vals if v.get(nav)]
                if leaked:
                    print("      [!] %s reachable via %s -> $expand=%s" % (tln, src, nav))
                    successes.append({"target": tln, "via": src, "nav": nav, "url": url,
                                      "sample": leaked[:2]})
                    for item in leaked:
                        asm.secrets.extend(walk_for_secrets(item, "expand", tln))
                    break

    write_json(successes, os.path.join(asm.out_dir, "expand_pivot_results.json"))
    if successes:
        asm.add("AUTHZ-004", ST_OPEN,
                "%d table(s) that denied a direct read returned data when accessed through a "
                "relationship from a readable table. Table-level access control is therefore not "
                "enforced consistently across relationship traversal." % len(successes),
                affected=["%s via %s" % (s["target"], s["via"]) for s in successes],
                evidence=[{"request": "GET %s" % s["url"], "status": 200,
                           "note": "direct read of %s was denied; expansion from %s returned data"
                                   % (s["target"], s["via"]),
                           "data": s["sample"]} for s in successes[:10]])
    else:
        print("      No traversal bypass identified.")
        asm.add("AUTHZ-004", ST_PASS,
                "Relationship traversal was tested against %d denied table(s) via $expand from "
                "readable related tables. No bypass was identified." % min(len(denied), limit))
    return successes


def effective_privileges(http, asm, base_url):
    """
    Derives the privilege set the tested identity actually holds: directly
    assigned security roles plus roles inherited through team membership, then
    the privileges those roles grant.

    Entirely GET. Returns (privilege_name_set, diagnostic_note). The note
    matters as much as the set -- if roleprivileges is denied, the matrix must
    say "undetermined" rather than silently reporting everything as denied.
    """
    uid = (asm.identity or {}).get("UserId")
    if not uid:
        return None, "WhoAmI did not return a UserId"

    role_ids = list((asm.identity or {}).get("RoleIds") or [])
    role_names = list((asm.identity or {}).get("Roles") or [])

    # Roles inherited via team membership are easy to overlook and are a common
    # route to privileges a user's directly assigned roles do not show.
    teams = http.get_all(api(base_url, "systemusers(%s)/teammembership_association"
                                       "?$select=teamid,name" % uid), max_pages=3)
    team_count = 0
    if teams["status"] == 200:
        for team in teams.get("rows", []):
            tid = team.get("teamid")
            if not tid:
                continue
            team_count += 1
            tr = http.get_all(api(base_url, "teams(%s)/teamroles_association"
                                            "?$select=roleid,name" % tid), max_pages=2)
            if tr["status"] == 200:
                for row in tr.get("rows", []):
                    if row.get("roleid") and row["roleid"] not in role_ids:
                        role_ids.append(row["roleid"])
                        role_names.append("%s (via team %s)"
                                          % (row.get("name") or "?", team.get("name") or tid))
    asm.identity["EffectiveRoles"] = role_names
    if team_count:
        print("    %d team membership(s) contributing roles" % team_count)

    if not role_ids:
        return None, "no security roles could be resolved for the tested identity"

    # One filtered request rather than one per role.
    clauses = " or ".join("_roleid_value eq %s" % r for r in role_ids[:40])
    rp = http.get_all(api(base_url, "roleprivileges?$select=_roleid_value,_privilegeid_value,"
                                    "privilegedepthmask&$filter=%s" % quote(clauses, safe=" eq_or")),
                      max_pages=10)
    if rp["status"] != 200:
        return None, ("the role-privilege table returned %s, so the identity's privilege set "
                      "could not be resolved" % status_word(rp))

    priv_ids = {row.get("_privilegeid_value") for row in rp.get("rows", [])
                if row.get("_privilegeid_value")}
    if not priv_ids:
        return set(), "the identity's roles grant no privileges that could be read"

    by_id = {p.get("privilegeid"): p.get("name")
             for p in (asm.inventory.get("privileges") or []) if p.get("privilegeid")}
    names = {by_id[pid] for pid in priv_ids if pid in by_id and by_id[pid]}

    missing = len(priv_ids) - len(names)
    note = "%d privilege(s) resolved from %d role(s)" % (len(names), len(role_ids))
    if missing:
        note += "; %d privilege id(s) could not be resolved to a name" % missing
    return names, note


def step_operation_authorization(http, asm, base_url, operations):
    """
    Answers "can this identity call this operation?" without invoking anything
    that changes state.

    Actions are POST and are never sent, so their reachability is derived purely
    from the privilege model: the execute privilege recorded against each Custom
    API, cross-referenced with the privileges the identity holds.

    Functions are GET and side-effect-free by convention, so they can be probed
    directly -- and the status code discriminates: 403 is a denial, 400 means
    the authorisation check was passed and only the supplied parameters were
    rejected, which is itself proof of access.
    """
    print("\n[*] Custom operation authorisation matrix (read-only) ...")

    custom_ops = [o for o in operations if o["IsCustom"]]
    if not custom_ops:
        asm.add("SURF-003", ST_SKIPPED, "No custom operations were discovered to assess.")
        return []

    # Custom API definitions carry the execute privilege directly.
    capi = http.get_all(api(base_url, "customapis?$select=uniquename,name,isfunction,"
                                      "executeprivilegename,bindingtype,"
                                      "boundentitylogicalname,isprivate"), max_pages=5)
    api_by_name = {}
    if capi["status"] == 200:
        for row in capi.get("rows", []):
            if row.get("uniquename"):
                api_by_name[row["uniquename"]] = row
        print("    %d Custom API definition(s) read" % len(api_by_name))
    else:
        print("    customapis: %s" % status_word(capi))

    # Additional privilege gates, if that table is readable.
    extra_privs = {}
    cap = http.get_all(api(base_url, "customapiprivileges?$select=_customapiid_value,"
                                     "_customapiprivilegeid_value"), max_pages=5)
    if cap["status"] == 200 and cap.get("rows"):
        print("    %d additional Custom API privilege binding(s)" % len(cap["rows"]))

    held, note = effective_privileges(http, asm, base_url)
    if held is None:
        print("    privilege set: UNDETERMINED -- %s" % note)
    else:
        print("    privilege set: %s" % note)

    rows = []
    for op in custom_ops:
        name = op["Name"]
        definition = api_by_name.get(name)
        required = (definition or {}).get("executeprivilegename") or ""
        is_fn = op["Kind"] == "Function"

        if definition is None:
            source = "metadata only"
        elif definition.get("isfunction"):
            source = "Custom API (Function)"
        else:
            source = "Custom API (Action)"

        if definition is not None and not required:
            verdict, basis = "UNGATED", "the Custom API defines no execute privilege"
        elif required and held is not None:
            if required in held:
                verdict, basis = "CALLABLE", "identity holds %s" % required
            else:
                verdict, basis = "DENIED", "identity does not hold %s" % required
        elif required:
            verdict, basis = "UNDETERMINED", "gated by %s; %s" % (required, note)
        else:
            verdict, basis = "UNDETERMINED", ("no Custom API definition was readable for this "
                                              "operation; it may be a classic custom Action, "
                                              "whose authorisation derives from the operations "
                                              "it performs internally")

        rows.append({"Name": name, "Kind": op["Kind"], "Source": source,
                     "BindingType": (definition or {}).get("bindingtype", ""),
                     "RequiredPrivilege": required or "(none)",
                     "Verdict": verdict, "Basis": basis, "ProbeStatus": "",
                     "ProbeMeaning": "not probed (Actions are never invoked)" if not is_fn else ""})

    write_json(rows, os.path.join(asm.out_dir, "operation_authorization.json"))
    write_csv(rows, os.path.join(asm.out_dir, "operation_authorization.csv"),
              ["Name", "Kind", "Source", "BindingType", "RequiredPrivilege", "Verdict",
               "Basis", "ProbeStatus", "ProbeMeaning"])
    asm.inventory["operation_authorization"] = rows

    for r in rows:
        marker = "[!]" if r["Verdict"] in ("UNGATED", "CALLABLE") else "   "
        print("    %s %-11s %-38s %s" % (marker, r["Verdict"], r["Name"][:38], r["Basis"][:60]))

    ungated = [r for r in rows if r["Verdict"] == "UNGATED"]
    if ungated:
        ungated_actions = [r for r in ungated if r["Kind"] == "Action"]
        asm.add("SURF-002", ST_OPEN,
                "%d Custom API(s) define no execute privilege and are therefore callable by any "
                "authenticated principal, %d of which are state-changing Actions. Where such an "
                "operation performs privileged work internally, it bypasses the table-level "
                "security model entirely and will not appear in any review of security roles."
                % (len(ungated), len(ungated_actions)),
                severity="HIGH" if ungated_actions else "MEDIUM",
                affected=["%s (%s)" % (r["Name"], r["Kind"]) for r in ungated],
                evidence=[{"request": "GET %s" % api(base_url, "customapis?$select=uniquename,"
                                                               "executeprivilegename"),
                           "status": 200,
                           "note": "%s: executeprivilegename is empty" % r["Name"]}
                          for r in ungated[:15]])
    elif api_by_name:
        asm.add("SURF-002", ST_PASS,
                "Every Custom API readable in this environment (%d) defines an execute privilege."
                % len(api_by_name))
    else:
        asm.add("SURF-002", ST_SKIPPED,
                "The customapis table was not readable (%s), so execute privileges could not be "
                "assessed." % status_word(capi))

    callable_ops = [r for r in rows if r["Verdict"] in ("CALLABLE", "UNGATED")]
    undetermined = [r for r in rows if r["Verdict"] == "UNDETERMINED"]
    detail = ("%d of %d custom operations are reachable by the tested identity; %d are denied."
              % (len(callable_ops), len(rows),
                 sum(1 for r in rows if r["Verdict"] == "DENIED")))
    if undetermined:
        detail += (" %d could not be determined from the readable privilege model and need "
                   "manual confirmation." % len(undetermined))
    asm.add("SURF-003", ST_INFO, detail,
            affected=["%s [%s]" % (r["Name"], r["Verdict"]) for r in rows])
    return rows


PROBE_MEANING = {
    200: "callable -- the operation executed and returned data",
    400: "AUTHORISED -- the authorisation check passed; only the supplied parameters "
         "were rejected",
    401: "denied -- authentication was rejected",
    403: "denied -- the identity lacks the privilege gating this operation",
    404: "not found -- the operation name did not resolve",
    500: "authorised -- the operation executed and failed internally, which means the "
         "authorisation check was passed",
}


def step_operation_implementation(http, asm, base_url, auth_rows):
    """
    Resolves each custom operation to the C# that implements it.

    A custom Function is in practice always a Custom API, and Custom APIs are
    implemented by a plug-in -- a compiled .NET assembly stored in the
    environment. The chain is:

        sdkmessage.name (== the operation's unique name)
          -> sdkmessageprocessingstep._sdkmessageid_value
          -> _plugintypeid_value
          -> plugintype.typename + _pluginassemblyid_value
          -> pluginassembly.name, and whether its content is retrievable

    Every link can be denied independently, so the result records which link
    broke rather than reporting "no implementation" when the truth is "could
    not look".
    """
    print("\n[*] Resolving custom operation implementations ...")
    names = sorted({r["Name"] for r in auth_rows})
    if not names:
        asm.add("SURF-004", ST_SKIPPED, "No custom operations were available to trace.")
        return []

    def or_filter(field, values, quoted=True):
        parts = ["%s eq %s" % (field, ("'%s'" % v) if quoted else v) for v in values]
        return quote(" or ".join(parts), safe=" eq'_or")

    broke = None

    msgs = http.get_all(api(base_url, "sdkmessages?$select=name,sdkmessageid&$filter=%s"
                            % or_filter("name", names[:40])), max_pages=3)
    if msgs["status"] != 200:
        broke = "sdkmessages returned %s" % status_word(msgs)
        msg_rows = []
    else:
        msg_rows = msgs.get("rows", [])
    msg_by_id = {m["sdkmessageid"]: m.get("name") for m in msg_rows if m.get("sdkmessageid")}
    print("    %d SDK message(s) matched the custom operation names" % len(msg_by_id))

    steps_by_msg = {}
    if msg_by_id:
        st = http.get_all(api(base_url, "sdkmessageprocessingsteps?$select=name,stage,mode,"
                                        "_sdkmessageid_value,_plugintypeid_value&$filter=%s"
                              % or_filter("_sdkmessageid_value", list(msg_by_id)[:40],
                                          quoted=False)), max_pages=3)
        if st["status"] != 200:
            broke = broke or "sdkmessageprocessingsteps returned %s" % status_word(st)
        else:
            for row in st.get("rows", []):
                mid = row.get("_sdkmessageid_value")
                if mid:
                    steps_by_msg.setdefault(mid, []).append(row)
            print("    %d plug-in step(s) registered against those messages"
                  % sum(len(v) for v in steps_by_msg.values()))

    type_ids = {r.get("_plugintypeid_value") for v in steps_by_msg.values() for r in v
                if r.get("_plugintypeid_value")}
    types = {}
    if type_ids:
        pt = http.get_all(api(base_url, "plugintypes?$select=plugintypeid,typename,friendlyname,"
                                        "assemblyname,_pluginassemblyid_value&$filter=%s"
                              % or_filter("plugintypeid", list(type_ids)[:40], quoted=False)),
                          max_pages=3)
        if pt["status"] != 200:
            broke = broke or "plugintypes returned %s" % status_word(pt)
        else:
            types = {r["plugintypeid"]: r for r in pt.get("rows", []) if r.get("plugintypeid")}
            print("    %d plug-in type(s) resolved" % len(types))

    asm_ids = {t.get("_pluginassemblyid_value") for t in types.values()
               if t.get("_pluginassemblyid_value")}
    assemblies = {}
    for aid in list(asm_ids)[:25]:
        meta = http.get(api(base_url, "pluginassemblies(%s)?$select=name,version,isolationmode"
                            % aid), timeout=30)
        entry = {"name": None, "retrievable": "unknown", "bytes": 0}
        if meta["status"] == 200 and isinstance(meta["body"], dict):
            entry["name"] = meta["body"].get("name")
            entry["version"] = meta["body"].get("version")
            # The question that matters: are the compiled bytes readable?
            content = http.get(api(base_url, "pluginassemblies(%s)?$select=content" % aid),
                               timeout=60)
            if content["status"] == 200 and isinstance(content["body"], dict) \
                    and content["body"].get("content"):
                entry["retrievable"] = "yes"
                entry["bytes"] = len(content["body"]["content"])
            elif content["status"] in (401, 403):
                entry["retrievable"] = "no"
        elif meta["status"] in (401, 403):
            entry["retrievable"] = "no"
            broke = broke or "pluginassemblies returned %s" % status_word(meta)
        assemblies[aid] = entry

    rows = []
    name_to_msgid = {v: k for k, v in msg_by_id.items()}
    for entry in auth_rows:
        op = entry["Name"]
        mid = name_to_msgid.get(op)
        impl, assembly_name, retrievable = "", "", "unknown"

        for step_row in steps_by_msg.get(mid, []):
            t = types.get(step_row.get("_plugintypeid_value"))
            if not t:
                continue
            impl = t.get("typename") or t.get("friendlyname") or ""
            a = assemblies.get(t.get("_pluginassemblyid_value")) or {}
            assembly_name = a.get("name") or t.get("assemblyname") or ""
            retrievable = a.get("retrievable", "unknown")
            break

        if not impl:
            if broke:
                impl, retrievable = "(not resolved)", "unknown"
            elif mid is None:
                impl = "(no SDK message -- likely a classic Process Action)"
                retrievable = "n/a"
            else:
                impl = "(no plug-in step registered)"
                retrievable = "n/a"

        entry["ImplementedBy"] = impl
        entry["Assembly"] = assembly_name
        entry["SourceRetrievable"] = retrievable
        rows.append(entry)

        marker = "[!]" if retrievable == "yes" else "   "
        print("    %s %-36s %-40s source: %s"
              % (marker, op[:36], impl[:40], retrievable))

    write_json(rows, os.path.join(asm.out_dir, "operation_authorization.json"))
    write_csv(rows, os.path.join(asm.out_dir, "operation_authorization.csv"),
              ["Name", "Kind", "Source", "BindingType", "RequiredPrivilege", "Verdict",
               "Basis", "ProbeStatus", "ProbeMeaning", "ImplementedBy", "Assembly",
               "SourceRetrievable"])
    asm.inventory["operation_authorization"] = rows

    exposed = [r for r in rows if r["SourceRetrievable"] == "yes"]
    reachable_exposed = [r for r in exposed if r["Verdict"] in ("CALLABLE", "UNGATED")]

    if exposed:
        detail = ("The implementing assembly is retrievable for %d custom operation(s), so their "
                  "compiled code can be decompiled to near-original source." % len(exposed))
        if reachable_exposed:
            detail += (" %d of these are also callable by the tested identity, which means the "
                       "operation can be both read and invoked: %s."
                       % (len(reachable_exposed),
                          ", ".join(r["Name"] for r in reachable_exposed[:8])))
        asm.add("SURF-004", ST_INFO, detail,
                affected=["%s -> %s (%s)" % (r["Name"], r["ImplementedBy"], r["Assembly"])
                          for r in exposed])
    elif broke:
        asm.add("SURF-004", ST_SKIPPED,
                "Operation implementations could not be traced: %s. The operations are not "
                "necessarily unimplemented -- the registration tables were simply not readable."
                % broke)
    else:
        asm.add("SURF-004", ST_PASS,
                "No implementing assembly was retrievable for any custom operation; their "
                "compiled code is not exposed to the tested identity.")
    return rows


def step_probe_functions(http, asm, base_url, operations):
    """
    Functions are GET and side-effect-free by OData convention, so unlike
    Actions they can be called to settle whether the identity may call them.

    The status code discriminates more finely than callable/not. A 403 is a
    denial. A 400 means the request got past the authorisation check and was
    rejected only on its parameters -- which proves access just as firmly as a
    200, without the operation having returned anything. That is what makes it
    possible to assess parameterised Functions safely rather than only the
    zero-argument ones.
    """
    banner(13, 14, "Custom Function authorisation probe")
    candidates = [r for r in operations
                  if r["IsCustom"] and r["Kind"] == "Function" and not r["IsBound"]]
    if not candidates:
        print("    No unbound custom Functions to probe -- skipped")
        return []

    zero_arg = [c for c in candidates if c.get("ParamCount") == 0]
    print("    Probing %d Function(s) (%d zero-argument, %d with placeholder parameters). "
          "Side-effect-free by OData convention; Actions are never invoked."
          % (len(candidates), len(zero_arg), len(candidates) - len(zero_arg)))

    entities = asm.inventory.get("entities") or []
    entity_index = {e["LogicalName"].lower(): (e.get("EntitySetName") or "%ss" % e["LogicalName"])
                    for e in entities if e.get("LogicalName")}

    rows = []
    before = len(asm.secrets)
    for c in candidates:
        name = c["Name"]
        _, path, _, _ = build_operation_request(c, entity_index, {}, "")
        res = http.get("%s%s" % (base_url, path), timeout=45)
        status = res["status"]
        meaning = PROBE_MEANING.get(status, "HTTP %s -- interpret manually" % status)
        if res["error"]:
            meaning = "request failed: %s" % res["error"][:60]

        verdict = "UNKNOWN"
        if status in (200, 400, 500):
            verdict = "CALLABLE"
        elif status in (401, 403):
            verdict = "DENIED"

        marker = "[!]" if verdict == "CALLABLE" else "   "
        print("    %s %-44s %-9s %s" % (marker, "%s()" % name[:44],
                                        status if status is not None else "ERR", meaning[:58]))

        if status == 200 and res["body"] is not None:
            asm.secrets.extend(walk_for_secrets(res["body"], "function", name))

        rows.append({"Name": name, "StatusCode": status, "Verdict": verdict,
                     "Meaning": meaning, "ParamCount": c.get("ParamCount", 0),
                     "Error": res["error"], "Response": res["body"]})

    write_json(rows, os.path.join(asm.out_dir, "function_probe_results.json"))
    write_csv(rows, os.path.join(asm.out_dir, "function_probe_results.csv"),
              ["Name", "ParamCount", "StatusCode", "Verdict", "Meaning", "Error"])
    asm.inventory["function_probes"] = rows

    # Feed the probe result back into the authorisation matrix, which for
    # Functions is now evidence rather than inference.
    matrix = asm.inventory.get("operation_authorization") or []
    by_name = {r["Name"]: r for r in rows}
    for entry in matrix:
        probe = by_name.get(entry["Name"])
        if not probe:
            continue
        entry["ProbeStatus"] = probe["StatusCode"]
        entry["ProbeMeaning"] = probe["Meaning"]
        if probe["Verdict"] in ("CALLABLE", "DENIED"):
            model_verdict = entry["Verdict"]
            model_basis = entry["Basis"]
            # Observed behaviour beats inference from the privilege model. Where
            # the two disagree, keep both: a model that says "callable" against a
            # probe that says 403 means something gates this operation beyond the
            # privilege recorded against it, which is worth knowing.
            entry["Verdict"] = probe["Verdict"]
            if model_verdict in ("CALLABLE", "DENIED", "UNGATED") \
                    and model_verdict != probe["Verdict"]:
                entry["Basis"] = ("probed over GET: HTTP %s -- NOTE: the privilege model "
                                  "predicted %s (%s), so an additional gate applies beyond the "
                                  "recorded execute privilege"
                                  % (probe["StatusCode"], model_verdict, model_basis))
            else:
                entry["Basis"] = "probed over GET: HTTP %s" % probe["StatusCode"]
    if matrix:
        write_json(matrix, os.path.join(asm.out_dir, "operation_authorization.json"))
        write_csv(matrix, os.path.join(asm.out_dir, "operation_authorization.csv"),
                  ["Name", "Kind", "Source", "BindingType", "RequiredPrivilege", "Verdict",
                   "Basis", "ProbeStatus", "ProbeMeaning", "ImplementedBy", "Assembly",
                   "SourceRetrievable"])

    gained = len(asm.secrets) - before
    callable_n = sum(1 for r in rows if r["Verdict"] == "CALLABLE")
    print("    --> %d/%d callable by the tested identity, %d credential observation(s)"
          % (callable_n, len(rows), gained))
    return rows


# ---------------------------------------------------------------------------
# Legacy endpoints, discovery, anonymous baseline
# ---------------------------------------------------------------------------

def step_legacy_endpoints(http, asm, base_url):
    banner(14, 14, "Legacy and alternate endpoints")
    host_root = "%s://%s" % (urlparse(base_url).scheme, urlparse(base_url).netloc)
    org_path = urlparse(base_url).path.rstrip("/")

    targets = [
        ("2011 SOAP organisation service", "%s/XRMServices/2011/Organization.svc" % base_url),
        ("2011 OData v2 (OrganizationData.svc)",
         "%s/XRMServices/2011/OrganizationData.svc/" % base_url),
        ("2011 discovery service", "%s/XRMServices/2011/Discovery.svc" % host_root),
    ]
    for ver in ("v8.0", "v8.2", "v9.0", "v9.2"):
        targets.append(("Web API %s" % ver, "%s%s/api/data/%s/" % (host_root, org_path, ver)))

    reachable = []
    for label, url in targets:
        res = http.get(url, accept="application/xml, application/json", timeout=30,
                       parse_json=False)
        ok = res["status"] in (200, 400)  # 400 often means "reachable, bad verb/payload"
        print("    %-40s %s" % (label, status_word(res) if not ok else
                                "REACHABLE (HTTP %s)" % res["status"]))
        if ok:
            reachable.append({"label": label, "url": url, "status": res["status"]})

    write_json(reachable, os.path.join(asm.out_dir, "legacy_endpoints.json"))
    if reachable:
        asm.add("DISC-005", ST_OPEN,
                "%d deprecated or alternate endpoint(s) responded. Authorisation is enforced "
                "along different code paths on these interfaces, and they commonly fall outside "
                "monitoring and WAF rules written for the current API path. Access-control "
                "testing should be repeated against each." % len(reachable),
                affected=["%s (%s)" % (r["label"], r["status"]) for r in reachable],
                evidence=[{"request": "GET %s" % r["url"], "status": r["status"],
                           "note": r["label"]} for r in reachable])
    else:
        asm.add("DISC-005", ST_PASS,
                "No deprecated or alternate endpoint responded to an unauthenticated-shape probe.")
    return reachable


def step_discovery(http, asm, base_url):
    print("\n    Deployment discovery -- enumerating sibling organisations ...")
    host_root = "%s://%s" % (urlparse(base_url).scheme, urlparse(base_url).netloc)
    orgs = []
    for url in ("%s/api/discovery/v9.1/Instances" % host_root,
                "%s/api/discovery/v9.0/Instances" % host_root):
        res = http.get(url, timeout=30)
        if res["status"] == 200 and isinstance(res["body"], dict):
            for inst in res["body"].get("value", []) or []:
                orgs.append({"name": inst.get("UniqueName") or inst.get("FriendlyName"),
                             "url": inst.get("Url"), "source": url})
            break

    write_json(orgs, os.path.join(asm.out_dir, "discovery_instances.json"))
    if orgs:
        print("      %d organisation(s) visible to this identity" % len(orgs))
        for o in orgs[:10]:
            print("        %s -> %s" % (o["name"], o["url"]))
        asm.add("DISC-004", ST_OPEN,
                "The discovery endpoint returned %d organisation(s) reachable by the tested "
                "identity. Non-production copies frequently hold production data under weaker "
                "access control. These were enumerated but NOT accessed -- confirm each is in "
                "scope before testing it." % len(orgs),
                affected=["%s (%s)" % (o["name"], o["url"]) for o in orgs])
    else:
        print("      No sibling organisations enumerable.")
        asm.add("DISC-004", ST_PASS,
                "The discovery endpoints did not enumerate other organisations for this identity.")
    return orgs


def step_anon_baseline(asm, base_url, proxy, verify_ssl, allowed_hosts):
    """
    Repeats the core probes with no credentials whatsoever and diffs against
    the authenticated run. Anything that returns data in both is reachable
    anonymously, which converts an inventory into an immediate finding.
    """
    print("\n[*] Anonymous baseline -- repeating core probes with no credentials ...")
    anon_session = requests.Session()
    anon_session.verify = verify_ssl
    if proxy:
        p = proxy if "://" in proxy else "http://%s" % proxy
        anon_session.proxies.update({"http": p, "https": p})
    anon = Http(anon_session, token=None, extra_headers={}, allowed_hosts=allowed_hosts)

    probes = [
        ("service document", api(base_url, "")),
        ("WhoAmI", api(base_url, "WhoAmI()")),
        ("EntityDefinitions", api(base_url, "EntityDefinitions?$top=1")),
        ("systemusers", api(base_url, "systemusers?$top=1")),
        ("accounts", api(base_url, "accounts?$top=1")),
        ("contacts", api(base_url, "contacts?$top=1")),
        ("annotations", api(base_url, "annotations?$top=1")),
    ]
    exposed = []
    for label, url in probes:
        res = anon.get(url, timeout=30)
        got_data = (res["status"] == 200 and isinstance(res["body"], dict)
                    and (res["body"].get("value") or res["body"].get("UserId")))
        print("    %-20s %s%s" % (label, status_word(res),
                                  "  <-- DATA RETURNED ANONYMOUSLY" if got_data else ""))
        if got_data:
            exposed.append({"label": label, "url": url, "status": res["status"]})

    write_json(exposed, os.path.join(asm.out_dir, "anonymous_baseline.json"))
    if exposed:
        asm.add("CFG-001", ST_OPEN,
                "%d endpoint(s) returned data to a session with no credentials, no cookies and "
                "no Authorization header. There is no access control left to bypass on these "
                "endpoints." % len(exposed),
                affected=["%s (%s)" % (e["label"], e["url"]) for e in exposed],
                evidence=[{"request": "GET %s" % e["url"], "status": e["status"],
                           "note": "no credentials supplied; data returned"} for e in exposed])
    else:
        asm.add("CFG-001", ST_PASS,
                "No core endpoint returned data to an unauthenticated session. Authentication is "
                "being enforced on the probed paths.")
    return exposed


# ---------------------------------------------------------------------------
# Secret consolidation
# ---------------------------------------------------------------------------

CONFIDENCE_SEVERITY = {
    "pattern": "CRITICAL",
    "keyvalue": "HIGH",
    "name": "HIGH",
    "keyword": "MEDIUM",
    "entropy": "LOW",
    "endpoint": "LOW",
    "schema": "MEDIUM",
}


def consolidate_secrets(asm, base_url):
    """
    Collapses the raw detector output into one finding, severity-rated by the
    strongest evidence present. A shape-matched credential is far stronger
    evidence than a keyword appearing near a value, and the report should say
    so rather than presenting every hit as equivalent.
    """
    if not asm.secrets:
        asm.add("SECR-001", ST_PASS,
                "No credential material was identified in any data retrieved during the "
                "assessment. Note that this covers only data the tested identity could read, "
                "and that a secret stored under an unrecognised format may not be detected.")
        return

    seen = set()
    deduped = []
    for s in asm.secrets:
        key = (s["Source"], s["Field"], s["Rule"], s["Evidence"][:100])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(s)
    asm.secrets = deduped

    write_json(deduped, os.path.join(asm.out_dir, "secret_findings.json"))
    write_csv(deduped, os.path.join(asm.out_dir, "secret_findings.csv"),
              ["Source", "Context", "RecordId", "Field", "Confidence", "Rule", "Evidence"])

    by_conf = Counter(s["Confidence"] for s in deduped)
    strongest = "LOW"
    for conf in ("pattern", "keyvalue", "name", "keyword", "schema", "entropy", "endpoint"):
        if by_conf.get(conf):
            strongest = CONFIDENCE_SEVERITY.get(conf, "LOW")
            break

    summary = ", ".join("%d %s" % (n, c) for c, n in by_conf.most_common())
    strong = [s for s in deduped if s["Confidence"] == "pattern"]

    detail = ("%d distinct observation(s) of potential credential material were identified in "
              "data retrieved during the assessment (%s). " % (len(deduped), summary))
    if strong:
        detail += ("%d of these matched the structural shape of a known credential format -- "
                   "these are high-confidence and should be treated as live credentials until "
                   "proven otherwise. " % len(strong))
    detail += ("Keyword and entropy observations are leads requiring manual confirmation rather "
               "than confirmed findings.")

    asm.add("SECR-001", ST_OPEN, detail, severity=strongest,
            affected=sorted({"%s: %s" % (s["Context"], s["Field"]) for s in deduped})[:60],
            evidence=[{"request": "(from retrieved data) %s -> %s" % (s["Source"], s["Field"]),
                       "status": 200,
                       "note": "%s [%s]" % (s["Rule"], s["Confidence"]),
                       "data": s["Evidence"]} for s in (strong or deduped)[:20]])

# ---------------------------------------------------------------------------
# HTML REPORT
# ---------------------------------------------------------------------------
# A self-contained, offline assessment report. No external fonts, scripts or
# stylesheets, so it opens from disk, survives being e-mailed, and prints to
# PDF without a network connection.
# ---------------------------------------------------------------------------

REPORT_CSS = r"""
:root{
  --bg:#eef1f5; --surface:#fff; --surface-2:#f7f9fc; --surface-3:#eef2f7;
  --border:#d8dee6; --border-strong:#bcc5d0;
  --text:#11161c; --text-2:#3d4854; --muted:#68727e;
  --accent:#1f4e79; --accent-soft:#e8eff6;
  --crit:#a01212; --crit-bg:#fdeaea; --crit-br:#f0b4b4;
  --high:#b24405; --high-bg:#fef0e7; --high-br:#f3c3a3;
  --med:#8a6100;  --med-bg:#fdf6e3;  --med-br:#ecd79a;
  --low:#1d4ed8;  --low-bg:#edf2ff;  --low-br:#bdccf5;
  --info:#44515f; --info-bg:#f0f3f7; --info-br:#ccd5e0;
  --pass:#15803d; --pass-bg:#ebfaf0; --pass-br:#aee0bf;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#0d1117; --surface:#151b23; --surface-2:#1b222c; --surface-3:#222b36;
    --border:#2b333d; --border-strong:#3a444f;
    --text:#e8ecf1; --text-2:#c2cad4; --muted:#8b96a3;
    --accent:#6ea8da; --accent-soft:#17283a;
    --crit:#ff8080; --crit-bg:#2a1414; --crit-br:#5e2525;
    --high:#ffab70; --high-bg:#2a1b10; --high-br:#5e3a1d;
    --med:#e8c35c;  --med-bg:#262013;  --med-br:#564624;
    --low:#8fb3ff;  --low-bg:#141c2e;  --low-br:#2a3a5e;
    --info:#9aa6b4; --info-bg:#1a202a; --info-br:#333d49;
    --pass:#5fd38a; --pass-bg:#122018; --pass-br:#24472f;
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0; background:var(--bg); color:var(--text); font-family:var(--sans);
  font-size:15px; line-height:1.6; -webkit-font-smoothing:antialiased;
  overflow-x:hidden;
}
.wrap{max-width:1180px; margin:0 auto; padding:0 24px 80px}
section[id]{scroll-margin-top:68px}
.finding{scroll-margin-top:68px}

/* ---------- masthead ---------- */
.masthead{
  background:var(--accent); color:#fff; padding:30px 0 26px; margin-bottom:26px;
  border-bottom:4px solid rgba(0,0,0,.18);
}
@media (prefers-color-scheme:dark){ .masthead{background:#11243a} }
.masthead .wrap{padding-bottom:0}
.masthead .eyebrow{
  text-transform:uppercase; letter-spacing:.14em; font-size:.7rem; font-weight:700;
  opacity:.82; margin-bottom:8px;
}
.masthead h1{margin:0 0 6px; font-size:1.72rem; font-weight:650; letter-spacing:-.01em}
.masthead .sub{opacity:.88; font-size:.93rem}
.masthead .tools{margin-top:18px; display:flex; gap:8px; flex-wrap:wrap}
.btn{
  background:rgba(255,255,255,.14); color:#fff; border:1px solid rgba(255,255,255,.3);
  border-radius:6px; padding:6px 13px; font-size:.8rem; font-family:inherit;
  cursor:pointer; font-weight:550;
}
.btn:hover{background:rgba(255,255,255,.24)}

/* ---------- generic panel ---------- */
.panel{
  background:var(--surface); border:1px solid var(--border); border-radius:10px;
  margin-bottom:20px; overflow:hidden;
}
.panel > h2, .panel-head{
  margin:0; padding:14px 20px; font-size:1.02rem; font-weight:650;
  border-bottom:1px solid var(--border); background:var(--surface-2);
  display:flex; align-items:center; gap:10px; justify-content:space-between;
}
.panel-body{padding:18px 20px}
.panel-body > :first-child{margin-top:0}
.panel-body > :last-child{margin-bottom:0}

/* ---------- metadata grid ---------- */
.metagrid{
  display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:1px;
  background:var(--border);
}
.metagrid div{background:var(--surface); padding:12px 16px}
.metagrid dt{
  font-size:.68rem; text-transform:uppercase; letter-spacing:.09em; color:var(--muted);
  font-weight:700; margin:0 0 3px;
}
.metagrid dd{margin:0; font-size:.9rem; word-break:break-word; font-weight:500}
.metagrid dd.mono{font-family:var(--mono); font-size:.82rem}

/* ---------- risk posture ---------- */
.posture{
  display:flex; gap:20px; align-items:flex-start; padding:20px;
  border-left:6px solid var(--info); background:var(--info-bg);
}
.posture.p-CRITICAL{border-left-color:var(--crit); background:var(--crit-bg)}
.posture.p-HIGH{border-left-color:var(--high); background:var(--high-bg)}
.posture.p-MEDIUM{border-left-color:var(--med); background:var(--med-bg)}
.posture.p-LOW{border-left-color:var(--low); background:var(--low-bg)}
.posture.p-MINIMAL{border-left-color:var(--pass); background:var(--pass-bg)}
.posture-rating{flex:0 0 150px; text-align:center}
.posture-rating .word{font-size:1.5rem; font-weight:750; letter-spacing:-.01em; line-height:1.2}
.posture.p-CRITICAL .word{color:var(--crit)} .posture.p-HIGH .word{color:var(--high)}
.posture.p-MEDIUM .word{color:var(--med)} .posture.p-LOW .word{color:var(--low)}
.posture.p-MINIMAL .word{color:var(--pass)}
.posture-rating .cap{
  font-size:.64rem; text-transform:uppercase; letter-spacing:.11em;
  color:var(--muted); font-weight:700; margin-bottom:4px;
}
.posture-text{flex:1; font-size:.95rem; color:var(--text-2)}
.posture-text p{margin:0 0 10px} .posture-text p:last-child{margin:0}

/* ---------- KPI cards ---------- */
.kpis{display:grid; grid-template-columns:repeat(auto-fit,minmax(118px,1fr)); gap:1px; background:var(--border)}
.kpi{background:var(--surface); padding:14px 16px; text-align:left}
.kpi .n{font-size:1.55rem; font-weight:700; line-height:1.1; letter-spacing:-.02em}
.kpi .l{font-size:.71rem; color:var(--muted); text-transform:uppercase; letter-spacing:.07em;
        font-weight:650; margin-top:3px}
.kpi.k-CRITICAL .n{color:var(--crit)} .kpi.k-HIGH .n{color:var(--high)}
.kpi.k-MEDIUM .n{color:var(--med)} .kpi.k-LOW .n{color:var(--low)}
.kpi.k-INFO .n{color:var(--info)} .kpi.k-PASS .n{color:var(--pass)}
.kpi.zero .n{color:var(--muted); opacity:.45}

/* ---------- severity bar ---------- */
.sevbar{display:flex; height:22px; border-radius:5px; overflow:hidden; margin:4px 0 14px;
        border:1px solid var(--border)}
.sevbar span{display:block; font-size:.68rem; color:#fff; text-align:center; line-height:22px;
             font-weight:650}
.sb-CRITICAL{background:#a01212} .sb-HIGH{background:#c75a10} .sb-MEDIUM{background:#b08400}
.sb-LOW{background:#2f5fd0} .sb-INFO{background:#6b7784} .sb-PASS{background:#1a8445}
.sevlegend{display:flex; flex-wrap:wrap; gap:14px; font-size:.78rem; color:var(--muted)}
.sevlegend i{display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:5px}

/* ---------- nav ---------- */
nav.toc{
  position:sticky; top:0; z-index:20; background:var(--surface);
  border:1px solid var(--border); border-radius:10px; margin-bottom:20px;
  padding:9px 14px; display:flex; gap:4px; flex-wrap:wrap; align-items:center;
  box-shadow:0 1px 3px rgba(0,0,0,.05);
}
nav.toc a{
  color:var(--text-2); text-decoration:none; font-size:.82rem; padding:5px 10px;
  border-radius:5px; font-weight:550;
}
nav.toc a:hover{background:var(--surface-3); color:var(--text)}

/* ---------- controls ---------- */
.controls{display:flex; gap:8px; flex-wrap:wrap; align-items:center; padding:12px 20px;
          border-bottom:1px solid var(--border); background:var(--surface-2)}
.controls input[type=search]{
  flex:1; min-width:190px; padding:7px 11px; border:1px solid var(--border-strong);
  border-radius:6px; background:var(--surface); color:var(--text); font-family:inherit;
  font-size:.85rem;
}
.chip{
  border:1px solid var(--border-strong); background:var(--surface); color:var(--text-2);
  border-radius:20px; padding:5px 13px; font-size:.78rem; cursor:pointer; font-family:inherit;
  font-weight:600;
}
.chip[aria-pressed=true]{background:var(--accent); color:#fff; border-color:var(--accent)}

/* ---------- findings ---------- */
.finding{
  border:1px solid var(--border); border-left:5px solid var(--info);
  border-radius:9px; margin-bottom:14px; background:var(--surface); overflow:hidden;
}
.finding.s-CRITICAL{border-left-color:var(--crit)}
.finding.s-HIGH{border-left-color:var(--high)}
.finding.s-MEDIUM{border-left-color:var(--med)}
.finding.s-LOW{border-left-color:var(--low)}
.finding.s-INFO{border-left-color:var(--info)}
.finding > summary{
  cursor:pointer; padding:14px 18px; list-style:none; display:flex; gap:12px;
  align-items:flex-start; background:var(--surface-2);
}
.finding > summary::-webkit-details-marker{display:none}
.finding > summary:hover{background:var(--surface-3)}
.finding[open] > summary{border-bottom:1px solid var(--border)}
.f-marker{flex:0 0 auto; font-family:var(--mono); font-size:.74rem; color:var(--muted);
          padding-top:3px; min-width:72px; font-weight:600}
.f-title{flex:1; min-width:0; overflow-wrap:anywhere}
.f-title .t{font-weight:650; font-size:.98rem; display:block; margin-bottom:5px}
.f-tags{display:flex; gap:6px; flex-wrap:wrap; align-items:center}
.pill{
  font-size:.67rem; font-weight:750; letter-spacing:.05em; text-transform:uppercase;
  padding:2px 9px; border-radius:11px; border:1px solid transparent; white-space:nowrap;
}
.p-sev-CRITICAL{color:var(--crit); background:var(--crit-bg); border-color:var(--crit-br)}
.p-sev-HIGH{color:var(--high); background:var(--high-bg); border-color:var(--high-br)}
.p-sev-MEDIUM{color:var(--med); background:var(--med-bg); border-color:var(--med-br)}
.p-sev-LOW{color:var(--low); background:var(--low-bg); border-color:var(--low-br)}
.p-sev-INFO{color:var(--info); background:var(--info-bg); border-color:var(--info-br)}
.p-st-PASS{color:var(--pass); background:var(--pass-bg); border-color:var(--pass-br)}
.p-st-OPEN{color:var(--crit); background:var(--crit-bg); border-color:var(--crit-br)}
.p-st-SKIPPED,.p-st-ERROR,.p-st-THROTTLED,.p-st-INFO{
  color:var(--info); background:var(--info-bg); border-color:var(--info-br)}
.tag{font-size:.72rem; color:var(--muted); background:var(--surface-3);
     border:1px solid var(--border); border-radius:4px; padding:1px 7px; font-weight:550}
.f-body{padding:16px 18px 18px}
.lede{font-size:.95rem; color:var(--text); margin:0 0 16px; padding:12px 14px;
      background:var(--accent-soft); border-radius:7px; border:1px solid var(--border)}
.kv{display:grid; grid-template-columns:168px 1fr; gap:0; border-top:1px solid var(--border)}
.kv > dt{
  padding:11px 14px 11px 0; font-size:.72rem; text-transform:uppercase; letter-spacing:.07em;
  color:var(--muted); font-weight:750; border-bottom:1px solid var(--border);
}
.kv > dd{padding:11px 0 11px 4px; margin:0; font-size:.9rem; color:var(--text-2);
         border-bottom:1px solid var(--border); min-width:0; overflow-wrap:anywhere}
.kv > dd:last-child, .kv > dt:last-of-type{border-bottom:none}
@media (max-width:720px){
  .kv{grid-template-columns:1fr}
  .kv > dt{border-bottom:none; padding-bottom:2px}
  .kv > dd{padding-left:0}
}
ul.affected{margin:6px 0 0; padding-left:18px; columns:2; column-gap:26px; font-size:.84rem;
            font-family:var(--mono)}
@media (max-width:720px){ ul.affected{columns:1} }
ul.affected li{margin-bottom:2px; break-inside:avoid; overflow-wrap:anywhere;
               word-break:break-word}
.refs{margin:0; padding-left:18px; font-size:.86rem}
.refs a{color:var(--accent)}

/* ---------- evidence ---------- */
.ev{border:1px solid var(--border); border-radius:7px; margin:9px 0; overflow:hidden;
    background:var(--surface-2)}
.ev-head{padding:7px 12px; font-size:.76rem; color:var(--muted); border-bottom:1px solid var(--border);
         display:flex; gap:9px; align-items:center; flex-wrap:wrap; background:var(--surface-3)}
.ev-head .code{font-family:var(--mono); font-weight:700; color:var(--text-2)}
.ev pre{margin:0; padding:11px 12px; font-family:var(--mono); font-size:.76rem;
        overflow-x:auto; white-space:pre-wrap; word-break:break-word; color:var(--text-2);
        max-height:340px; overflow-y:auto}
.ev pre + pre{border-top:1px dashed var(--border)}

/* ---------- tables ---------- */
.tablewrap{overflow-x:auto; max-height:560px; overflow-y:auto}
.tablewrap.full{max-height:none; overflow-y:visible}
table{border-collapse:collapse; width:100%; font-size:.84rem}
thead th{
  position:sticky; top:0; background:var(--surface-3); color:var(--muted);
  text-align:left; font-size:.71rem; text-transform:uppercase; letter-spacing:.06em;
  padding:9px 12px; border-bottom:1px solid var(--border-strong); font-weight:750; z-index:1;
}
tbody td{padding:7px 12px; border-bottom:1px solid var(--border); white-space:nowrap;
         vertical-align:top}
tbody tr:nth-child(even){background:var(--surface-2)}
tbody tr:hover{background:var(--accent-soft)}
td.mono, .mono{font-family:var(--mono); font-size:.79rem}
td.wrap-cell{white-space:normal; min-width:240px; max-width:460px}
.empty{color:var(--muted); font-style:italic; padding:14px 0}

/* ---------- misc ---------- */
details.sub{border:1px solid var(--border); border-radius:8px; margin-bottom:12px;
            background:var(--surface)}
details.sub > summary{cursor:pointer; padding:11px 16px; font-weight:600; font-size:.92rem;
                      list-style:none; display:flex; justify-content:space-between; gap:10px;
                      background:var(--surface-2)}
details.sub > summary::-webkit-details-marker{display:none}
details.sub > summary::after{content:"▾"; color:var(--muted); font-size:.8rem}
details.sub[open] > summary::after{content:"▴"}
details.sub[open] > summary{border-bottom:1px solid var(--border)}
.count{color:var(--muted); font-size:.78rem; font-weight:500}
.note{font-size:.84rem; color:var(--muted); margin:0 0 12px}
footer.doc{margin-top:34px; padding-top:16px; border-top:1px solid var(--border);
           color:var(--muted); font-size:.8rem}
.scope-box{background:var(--surface-2); border:1px solid var(--border); border-radius:8px;
           padding:14px 16px; font-size:.87rem; color:var(--text-2)}
.scope-box strong{color:var(--text)}

/* ---------- print ---------- */
@media print{
  :root{--bg:#fff; --surface:#fff; --surface-2:#fff; --surface-3:#fff; --border:#999}
  body{font-size:10.5pt; background:#fff; color:#000}
  .masthead{background:#fff!important; color:#000; border-bottom:2px solid #000;
            padding:0 0 12px; margin-bottom:18px}
  .masthead .eyebrow{opacity:1} .masthead .tools, nav.toc, .controls{display:none!important}
  .wrap{max-width:none; padding:0}
  .panel, .finding, details.sub{break-inside:avoid; box-shadow:none}
  details{display:block!important}
  details > summary{list-style:none}
  details:not([open]) > *:not(summary){display:block!important}
  .tablewrap{max-height:none; overflow:visible}
  .ev pre{max-height:none; overflow:visible}
  a{color:#000; text-decoration:none}
  .finding{page-break-inside:avoid}
}
"""


def esc(x):
    return html.escape("" if x is None else str(x))


def html_table(rows, columns, wrap_columns=(), max_rows=500):
    if not rows:
        return "<p class='empty'>No data returned.</p>"
    head = "".join("<th>%s</th>" % esc(c) for c in columns)
    body = []
    for row in rows[:max_rows]:
        cells = []
        for c in columns:
            cls = " class='wrap-cell'" if c in wrap_columns else ""
            cells.append("<td%s>%s</td>" % (cls, esc(row.get(c, ""))))
        body.append("<tr>%s</tr>" % "".join(cells))
    extra = ""
    if len(rows) > max_rows:
        extra = ("<p class='note'>Showing the first %d of %d rows. The complete set is in the "
                 "accompanying CSV/JSON output.</p>" % (max_rows, len(rows)))
    return ("<div class='tablewrap'><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>"
            "</div>%s" % (head, "".join(body), extra))


def format_params(params):
    """Renders an operation's parameter list as 'name: Type' pairs. The parameter
    names and types are what a reviewer needs in order to reason about a custom
    Action's authorisation gate, so they belong in the table, not just a count."""
    if not params:
        return "(none)"
    out = []
    for p in params[:8]:
        t = (p.get("type") or "").replace("Microsoft.Dynamics.CRM.", "mscrm.")
        out.append("%s: %s" % (p.get("name") or "?", t))
    if len(params) > 8:
        out.append("... +%d more" % (len(params) - 8))
    return ", ".join(out)


def sub_section(title, count_label, body, open_by_default=False):
    return ("<details class='sub'%s><summary><span>%s</span>"
            "<span class='count'>%s</span></summary><div class='panel-body'>%s</div></details>"
            % (" open" if open_by_default else "", esc(title), esc(count_label), body))


def render_evidence(items):
    if not items:
        return ""
    out = []
    for ev in items:
        head = "<span class='code'>%s</span>" % esc(ev.get("request", ""))
        if ev.get("status") is not None:
            head += "<span class='tag'>HTTP %s</span>" % esc(ev["status"])
        note = ev.get("note")
        blocks = ""
        if note:
            blocks += "<pre>%s</pre>" % esc(note)
        if ev.get("data") is not None:
            data = ev["data"]
            if not isinstance(data, str):
                data = json.dumps(data, indent=2, default=str)
            if len(data) > 6000:
                data = data[:6000] + "\n... (truncated; full value in the JSON output)"
            blocks += "<pre>%s</pre>" % esc(data)
        out.append("<div class='ev'><div class='ev-head'>%s</div>%s</div>" % (head, blocks))
    return "".join(out)


def render_finding(result, index):
    cat = CHECK_CATALOG.get(result["check"], {})
    sev = result["severity"]
    searchable = " ".join([result["check"], result["title"], result["detail"],
                           cat.get("category", ""), " ".join(map(str, result["affected"]))]).lower()

    tags = ["<span class='pill p-sev-%s'>%s</span>" % (sev, esc(sev))]
    if cat.get("category"):
        tags.append("<span class='tag'>%s</span>" % esc(cat["category"]))
    if cat.get("cwe"):
        tags.append("<span class='tag'>%s</span>" % esc(cat["cwe"]))
    if result["affected"]:
        tags.append("<span class='tag'>%d affected</span>" % len(result["affected"]))

    kv = []
    if result["affected"]:
        shown = result["affected"][:80]
        more = ("<p class='note'>+ %d more (see the JSON output)</p>"
                % (len(result["affected"]) - len(shown))) if len(result["affected"]) > len(shown) else ""
        kv.append(("Affected", "<ul class='affected'>%s</ul>%s"
                   % ("".join("<li>%s</li>" % esc(a) for a in shown), more)))
    if cat.get("what"):
        kv.append(("What was tested", esc(cat["what"])))
    if cat.get("why"):
        kv.append(("Why it matters", esc(cat["why"])))
    if cat.get("impact"):
        kv.append(("Business impact", esc(cat["impact"])))
    if result["evidence"]:
        kv.append(("Evidence", render_evidence(result["evidence"])))
    if cat.get("remediation"):
        kv.append(("Remediation", esc(cat["remediation"])))
    if cat.get("references"):
        kv.append(("References", "<ul class='refs'>%s</ul>" % "".join(
            "<li><a href='%s' rel='noreferrer noopener' target='_blank'>%s</a></li>"
            % (esc(u), esc(t)) for t, u in cat["references"])))

    kv_html = "<dl class='kv'>%s</dl>" % "".join(
        "<dt>%s</dt><dd>%s</dd>" % (esc(k), v) for k, v in kv)

    return ("<details class='finding s-%s' data-sev='%s' data-text='%s'%s>"
            "<summary><span class='f-marker'>%s</span>"
            "<span class='f-title'><span class='t'>%s</span>"
            "<span class='f-tags'>%s</span></span></summary>"
            "<div class='f-body'><p class='lede'>%s</p>%s</div></details>"
            % (sev, sev, esc(searchable), " open" if index < 3 else "",
               esc(result["check"]), esc(result["title"]), "".join(tags),
               esc(result["detail"]), kv_html))


STATUS_LABEL = {
    ST_OPEN: "Finding", ST_PASS: "Passed", ST_INFO: "Informational",
    ST_SKIPPED: "Not tested", ST_ERROR: "Error", ST_THROTTLED: "Inconclusive",
}


def render_coverage(asm):
    """
    Everything that ran, whatever the outcome. A reader needs to know what was
    tested and held, and what did not run at all -- otherwise a clean report is
    indistinguishable from an incomplete one.
    """
    order = {ST_OPEN: 0, ST_THROTTLED: 1, ST_ERROR: 2, ST_SKIPPED: 3, ST_INFO: 4, ST_PASS: 5}
    rows = sorted(asm.results,
                  key=lambda r: (order.get(r["status"], 9),
                                 SEVERITY_RANK.get(r["severity"], 9), r["check"]))
    body = []
    for r in rows:
        cat = CHECK_CATALOG.get(r["check"], {})
        body.append(
            "<tr><td class='mono'>%s</td><td class='wrap-cell'>%s</td>"
            "<td>%s</td><td><span class='pill p-st-%s'>%s</span></td>"
            "<td><span class='pill p-sev-%s'>%s</span></td>"
            "<td class='wrap-cell'>%s</td></tr>"
            % (esc(r["check"]), esc(cat.get("title", r["title"])),
               esc(cat.get("category", "")), esc(r["status"]),
               esc(STATUS_LABEL.get(r["status"], r["status"])),
               esc(r["severity"]), esc(r["severity"]),
               esc(r["detail"][:400] + ("..." if len(r["detail"]) > 400 else ""))))
    return ("<div class='tablewrap full'><table><thead><tr><th>ID</th><th>Check</th><th>Category</th>"
            "<th>Outcome</th><th>Severity</th><th>Result detail</th></tr></thead>"
            "<tbody>%s</tbody></table></div>" % "".join(body))


def build_markdown(asm, base_url, posture, posture_text, counts):
    """Report text for pasting into a report template or ticketing system."""
    lines = [
        "# Dataverse / Dynamics 365 Security Assessment",
        "",
        "- **Target:** %s" % base_url,
        "- **Assessed:** %s" % asm.started.strftime("%Y-%m-%d %H:%M UTC"),
        "- **Tested identity:** %s" % (asm.identity.get("FullName")
                                       or asm.identity.get("UserId") or "unknown"),
        "- **Tool:** %s v%s (read-only, GET requests only)" % (TOOL_NAME, TOOL_VERSION),
        "- **Overall risk:** %s" % posture,
        "",
        posture_text,
        "",
        "## Findings summary",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for sev, n in counts.items():
        lines.append("| %s | %d |" % (sev, n))
    lines += ["", "## Findings", ""]
    for r in asm.findings():
        cat = CHECK_CATALOG.get(r["check"], {})
        lines += [
            "### [%s] %s -- %s" % (r["severity"], r["check"], cat.get("title", r["title"])),
            "",
            "**Observation.** %s" % r["detail"],
            "",
            "**Why it matters.** %s" % cat.get("why", ""),
            "",
            "**Impact.** %s" % cat.get("impact", ""),
            "",
            "**Remediation.** %s" % cat.get("remediation", ""),
            "",
        ]
        if r["affected"]:
            lines += ["**Affected:** %s" % ", ".join(map(str, r["affected"][:40])), ""]
    passed = asm.by_status(ST_PASS)
    if passed:
        lines += ["## Controls verified as effective", ""]
        for r in passed:
            lines.append("- **%s** -- %s" % (r["check"], r["detail"]))
        lines.append("")
    return "\n".join(lines)


def generate_html_report(asm, base_url, args):
    counts = asm.severity_counts()
    posture, posture_text = asm.risk_posture()
    findings = asm.findings()
    passed = asm.by_status(ST_PASS)
    inv = asm.inventory
    total_findings = sum(counts.values())

    # ---- masthead + document metadata ----
    ident = asm.identity or {}
    auth_mode = ("Bearer token" if args.token else
                 "NTLM (%s)" % args.username if args.username else
                 "Session cookie replay" if (args.cookie or args.cookie_file) else
                 "None supplied (proxy auto-auth or anonymous)")
    meta_items = [
        ("Target environment", base_url, True),
        ("Organisation ID", ident.get("OrganizationId") or "not resolved", True),
        ("Tested identity", ident.get("FullName") or ident.get("UserId") or "not resolved", False),
        ("Logon name", ident.get("DomainName") or ident.get("Email") or "not resolved", True),
        ("Assigned roles", ", ".join(ident.get("Roles") or []) or "not resolved", False),
        ("Authentication", auth_mode, False),
        ("Assessment started", asm.started.strftime("%Y-%m-%d %H:%M UTC"), False),
        ("Requests issued", "%d (all GET)" % asm.request_count, False),
    ]
    metagrid = "".join(
        "<div><dt>%s</dt><dd%s>%s</dd></div>"
        % (esc(label), " class='mono'" if mono else "", esc(value))
        for label, value, mono in meta_items)

    # ---- KPI cards ----
    kpi_items = [(s, counts[s]) for s in SEVERITY_ORDER]
    kpis = "".join(
        "<div class='kpi k-%s%s'><div class='n'>%d</div><div class='l'>%s</div></div>"
        % (sev, "" if n else " zero", n, esc(sev.title())) for sev, n in kpi_items)
    kpis += ("<div class='kpi k-PASS%s'><div class='n'>%d</div><div class='l'>Controls held</div>"
             "</div>" % ("" if passed else " zero", len(passed)))

    # ---- severity distribution ----
    if total_findings:
        segments = []
        for sev in SEVERITY_ORDER:
            n = counts[sev]
            if not n:
                continue
            pct = 100.0 * n / total_findings
            segments.append("<span class='sb-%s' style='width:%.2f%%' title='%s: %d'>%s</span>"
                            % (sev, pct, sev, n, n if pct > 6 else ""))
        sevbar = "<div class='sevbar'>%s</div>" % "".join(segments)
        legend = "".join(
            "<span><i class='sb-%s'></i>%s (%d)</span>" % (sev, esc(sev.title()), counts[sev])
            for sev in SEVERITY_ORDER if counts[sev])
        sevbar += "<div class='sevlegend'>%s</div>" % legend
    else:
        sevbar = "<p class='empty'>No findings were raised by the checks that completed.</p>"

    # ---- executive summary narrative ----
    narrative = []
    crit_high = [f for f in findings if f["severity"] in ("CRITICAL", "HIGH")]
    narrative.append(
        "This report covers a read-only security assessment of the Dataverse / Dynamics 365 "
        "environment at <span class='mono'>%s</span>, carried out on %s. Every request issued was "
        "an HTTP GET; no data was created, modified or deleted. The assessment evaluated %d "
        "distinct checks across discovery, authorisation, sensitive-table exposure and credential "
        "storage." % (esc(base_url), asm.started.strftime("%d %B %Y"), len(asm.results)))

    if crit_high:
        narrative.append(
            "<strong>%d finding(s) of high or critical severity were identified.</strong> These "
            "are listed first below and should be addressed before the remainder: %s."
            % (len(crit_high),
               "; ".join("%s (%s)" % (esc(CHECK_CATALOG.get(f["check"], {}).get("title", f["check"])),
                                      f["severity"].lower()) for f in crit_high[:6])))
    elif findings:
        narrative.append(
            "No critical or high-severity findings were identified. The %d finding(s) raised are "
            "medium severity or below and principally assist an attacker with reconnaissance "
            "rather than granting access to data or credentials directly." % len(findings))
    else:
        narrative.append(
            "No findings were raised by the checks that completed. Review the assessment coverage "
            "section before treating this as a clean result: checks that were skipped or could "
            "not complete are listed there.")

    if asm.secrets:
        strong = [s for s in asm.secrets if s["Confidence"] == "pattern"]
        narrative.append(
            "The credential detector produced %d observation(s) across the data retrieved, of "
            "which %d matched the structural shape of a known credential format. Pattern matches "
            "should be treated as live credentials until proven otherwise; keyword and entropy "
            "matches are leads for manual review."
            % (len(asm.secrets), len(strong)))

    if passed:
        narrative.append(
            "%d control(s) were verified as effective and are recorded in the coverage section, "
            "so that this assessment evidences what held as well as what did not."
            % len(passed))

    not_run = asm.by_status(ST_SKIPPED) + asm.by_status(ST_ERROR) + asm.by_status(ST_THROTTLED)
    if not_run:
        narrative.append(
            "<strong>Coverage note:</strong> %d check(s) did not complete (not requested, "
            "prerequisite absent, throttled, or an error occurred). These are untested rather "
            "than passed and are itemised in the coverage section." % len(not_run))

    narrative_html = "".join("<p>%s</p>" % n for n in narrative)

    # ---- findings section ----
    if findings:
        chips = "".join(
            "<button class='chip' data-filter='%s' aria-pressed='false'>%s (%d)</button>"
            % (sev, esc(sev.title()), counts[sev]) for sev in SEVERITY_ORDER if counts[sev])
        controls = ("<div class='controls'>"
                    "<input type='search' id='f-search' placeholder='Filter findings by text, "
                    "check ID, table name ...' aria-label='Filter findings'>"
                    "%s<button class='chip' id='f-clear'>Reset</button>"
                    "<button class='chip' id='f-expand'>Expand all</button>"
                    "<button class='chip' id='f-collapse'>Collapse all</button></div>" % chips)
        findings_html = "".join(render_finding(f, i) for i, f in enumerate(findings))
        findings_html += "<p class='empty' id='f-none' style='display:none'>No findings match the current filter.</p>"
    else:
        controls = ""
        findings_html = ("<div class='panel-body'><p class='empty'>No findings were raised. "
                         "See the coverage section for what was tested.</p></div>")

    # ---- custom implementation surface ----
    # This is the client's own code and schema, and it is the primary attack
    # surface of any assessment of a platform-based application: the platform
    # itself is Microsoft's to defend, what was built on top of it is not.
    # It therefore gets a top-level section of its own rather than being filed
    # under general inventory.
    entities = inv.get("entities") or []
    operations = inv.get("operations") or []
    custom_actions = [r for r in operations if r["IsCustom"] and r["Kind"] == "Action"]
    custom_functions = [r for r in operations if r["IsCustom"] and r["Kind"] == "Function"]
    builtin_actions = [r for r in operations if not r["IsCustom"] and r["Kind"] == "Action"]
    builtin_functions = [r for r in operations if not r["IsCustom"] and r["Kind"] == "Function"]
    custom_entities_inv = [e for e in entities if e["IsCustomEntity"] is True]
    probe_results = {r["Name"]: r for r in (inv.get("function_probes") or [])}

    for op in operations:
        op["Signature"] = format_params(op.get("Parameters"))
        probe = probe_results.get(op["Name"])
        op["Probed"] = ("HTTP %s" % probe.get("StatusCode")) if probe else ""

    op_cols = ["Name", "IsBound", "Signature", "ReturnType", "ParamCount"]
    surface_html = ""

    auth_rows = inv.get("operation_authorization") or []
    if auth_rows:
        reachable = [r for r in auth_rows if r["Verdict"] in ("CALLABLE", "UNGATED")]
        undet = [r for r in auth_rows if r["Verdict"] == "UNDETERMINED"]
        label = "%d of %d reachable by the tested identity" % (len(reachable), len(auth_rows))
        if undet:
            label += ", %d undetermined" % len(undet)
        surface_html += sub_section(
            "Operation authorisation matrix -- can this identity call it?", label,
            "<p class='note'><strong>UNGATED</strong> means the Custom API defines no execute "
            "privilege, so any authenticated principal can call it. <strong>CALLABLE</strong> "
            "means the identity holds the gating privilege, or a GET probe confirmed access. "
            "<strong>DENIED</strong> means the privilege is absent or the probe returned 403. "
            "<strong>UNDETERMINED</strong> means the privilege model was not readable, or the "
            "operation is a classic custom Action whose authorisation derives from the "
            "operations it performs internally -- confirm those manually. Actions were never "
            "invoked; their verdict comes from the privilege model alone. For Functions a "
            "probe status of 400 counts as authorised, because the request passed the "
            "authorisation check and was rejected only on its parameters.</p>"
            + html_table(auth_rows, ["Name", "Kind", "Verdict", "RequiredPrivilege",
                                     "ImplementedBy", "Assembly", "SourceRetrievable", "Basis"],
                         ("Basis", "ImplementedBy")), True)

    if custom_actions:
        surface_html += sub_section(
            "Custom Actions -- state-changing, never invoked by this tool",
            "%d signature(s)" % len(custom_actions),
            "<p class='note'>Actions modify state and are the highest-value target in a "
            "custom implementation: each is bespoke privileged logic exposed directly over the "
            "API, and frequently performs an operation the caller could not perform through "
            "table privileges alone. For each one, establish what privilege gates it against "
            "what privilege the operation it performs actually requires. Request skeletons are "
            "in the appendix; review before sending.</p>"
            + html_table(custom_actions, op_cols), True)

    if custom_functions:
        surface_html += sub_section(
            "Custom Functions -- read-only by OData convention",
            "%d signature(s)%s" % (len(custom_functions),
                                   ", probe results shown" if probe_results else ""),
            "<p class='note'>Functions are side-effect-free by convention rather than by "
            "enforcement. Those taking no arguments were probed where --probe-functions was "
            "passed; the rest require manual testing with supplied parameters.</p>"
            + html_table(custom_functions,
                         op_cols + (["Probed"] if probe_results else [])), True)

    if custom_entities_inv:
        surface_html += sub_section(
            "Custom tables", "%d of %d total" % (len(custom_entities_inv), len(entities)),
            "<p class='note'>Tables built for this organisation. Auditing status is shown "
            "because a custom table with auditing disabled leaves no platform record of reads "
            "or writes against it.</p>"
            + html_table(custom_entities_inv,
                         ["LogicalName", "DisplayName", "EntitySetName", "ObjectTypeCode",
                          "IsAuditEnabled"]), True)

    if inv.get("modern_flows"):
        surface_html += sub_section(
            "Power Automate flows", "%d flow(s)" % len(inv["modern_flows"]),
            "<p class='note'>Custom automation. The clientdata column of each flow holds the "
            "full definition, including connector endpoints and any credential placed inline "
            "in an HTTP action.</p>"
            + html_table(inv["modern_flows"], ["name", "uniquename", "category", "statecode"]))

    if inv.get("blob_columns"):
        surface_html += sub_section(
            "File / Image columns", "%d column(s)" % len(inv["blob_columns"]),
            "<p class='note'>Downloadable at "
            "<span class='mono'>GET &lt;entityset&gt;(&lt;id&gt;)/&lt;column&gt;/$value</span>.</p>"
            + html_table(inv["blob_columns"], ["Entity", "Attribute", "AttributeType", "IsCustom"]))

    if not surface_html:
        surface_html = ("<p class='empty'>No custom operations or tables were discovered. Either "
                        "this environment carries no customisation, or metadata was not readable "
                        "by the tested identity -- check the coverage section.</p>")

    # ---- general inventory ----
    inventory_html = ""
    if entities:
        inventory_html += sub_section(
            "All tables (including built-in)", "%d total, %d custom"
            % (len(entities), len(custom_entities_inv)),
            html_table(entities, ["LogicalName", "DisplayName", "EntitySetName",
                                  "ObjectTypeCode", "IsCustomEntity", "IsAuditEnabled"]))
    if builtin_functions:
        inventory_html += sub_section(
            "All Functions (including built-in platform messages)",
            "%d built-in, %d custom" % (len(builtin_functions), len(custom_functions)),
            html_table(builtin_functions + custom_functions,
                       ["Name", "IsBound", "Signature", "ReturnType", "IsCustom", "ParamCount"]))
    if builtin_actions:
        inventory_html += sub_section(
            "All Actions (including built-in platform messages)",
            "%d built-in, %d custom" % (len(builtin_actions), len(custom_actions)),
            html_table(builtin_actions + custom_actions,
                       ["Name", "IsBound", "Signature", "ReturnType", "IsCustom", "ParamCount"]))
    if inv.get("roles"):
        inventory_html += sub_section("Security roles", "%d" % len(inv["roles"]),
                                      html_table(inv["roles"], ["name", "roleid",
                                                                "_businessunitid_value"]))
    if inv.get("privileges"):
        inventory_html += sub_section("Privileges", "%d" % len(inv["privileges"]),
                                      html_table(inv["privileges"], ["name", "privilegeid",
                                                                     "accessright"]))
    if inv.get("users"):
        inventory_html += sub_section("User directory", "%d account(s)" % len(inv["users"]),
                                      html_table(inv["users"], ["fullname", "domainname",
                                                                "internalemailaddress",
                                                                "systemuserid", "isdisabled"]))
    if inv.get("env_var_definitions") or inv.get("env_var_values"):
        inventory_html += sub_section(
            "Environment variables",
            "%d definition(s), %d value(s)" % (len(inv.get("env_var_definitions") or []),
                                               len(inv.get("env_var_values") or [])),
            html_table(inv.get("env_var_definitions") or [],
                       ["schemaname", "displayname", "type", "defaultvalue"], ("defaultvalue",))
            + "<h3 class='note'>Values</h3>"
            + html_table(inv.get("env_var_values") or [], ["schemaname", "value"], ("value",)))
    if not inventory_html:
        inventory_html = "<div class='panel-body'><p class='empty'>No inventory data was retrievable.</p></div>"

    # ---- secret detail table ----
    secrets_html = ""
    if asm.secrets:
        secrets_html = sub_section(
            "Credential detector output (all confidence levels)",
            "%d observation(s)" % len(asm.secrets),
            "<p class='note'><strong>pattern</strong> = matched a known credential format "
            "(high confidence). <strong>keyvalue</strong> = a configuration row whose key column "
            "is named like a credential, paired with the value column holding it -- the shape "
            "used by bespoke key/value settings tables. <strong>name</strong> = the column name "
            "matches a credential keyword. <strong>keyword</strong> = a credential keyword appears inside the value's "
            "own content, typically a serialised config blob. <strong>entropy</strong> = a long "
            "high-entropy token with no other explanation (lowest confidence, expect false "
            "positives).</p>"
            + html_table(asm.secrets, ["Confidence", "Source", "Context", "Field", "Rule",
                                       "Evidence"], ("Rule", "Evidence", "Field")),
            True)

    # ---- request log ----
    log_rows = [{"ts": e.get("ts", ""), "status": e.get("status", ""),
                 "elapsed": e.get("elapsed", ""), "bytes": e.get("bytes", ""),
                 "url": e.get("url", ""), "error": e.get("error") or ""}
                for e in asm.http_log]
    appendix = sub_section("Request log (reproducible evidence trail)",
                           "%d request(s)" % len(log_rows),
                           html_table(log_rows, ["ts", "status", "elapsed", "bytes", "url", "error"],
                                      ("url", "error"), max_rows=1500))
    if asm.example_requests:
        appendix += sub_section(
            "Generated request skeletons (paste into Repeater)",
            "GET for tables and Functions; POST skeletons for Actions",
            "<p class='note'>Action requests are POST and can have real side effects. Review "
            "each one and replace placeholder values before sending. This tool never sends "
            "them.</p><div class='ev'><pre>%s</pre></div>" % esc(asm.example_requests[:400000]))

    markdown = build_markdown(asm, base_url, posture, posture_text, counts)

    # ---- assemble ----
    doc = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Assessment - %(title_target)s</title>
<style>%(css)s</style>
</head>
<body>
<header class="masthead">
  <div class="wrap">
    <div class="eyebrow">Security Assessment Report &middot; Confidential</div>
    <h1>Microsoft Dataverse / Dynamics 365</h1>
    <div class="sub">%(target)s &nbsp;&middot;&nbsp; %(date)s &nbsp;&middot;&nbsp; %(tool)s v%(version)s</div>
    <div class="tools">
      <button class="btn" onclick="window.print()">Print / Save as PDF</button>
      <button class="btn" id="copy-md">Copy findings as Markdown</button>
    </div>
  </div>
</header>

<div class="wrap">

<nav class="toc">
  <a href="#summary">Executive summary</a>
  <a href="#findings">Findings (%(nfindings)d)</a>
  <a href="#surface">Custom surface</a>
  <a href="#coverage">Assessment coverage</a>
  <a href="#inventory">Environment inventory</a>
  <a href="#appendix">Appendix</a>
</nav>

<section class="panel" id="summary">
  <h2>Executive summary</h2>
  <dl class="metagrid">%(metagrid)s</dl>
  <div class="posture p-%(posture)s">
    <div class="posture-rating">
      <div class="cap">Overall risk</div>
      <div class="word">%(posture)s</div>
    </div>
    <div class="posture-text"><p>%(posture_text)s</p></div>
  </div>
  <div class="kpis">%(kpis)s</div>
  <div class="panel-body">
    %(sevbar)s
    %(narrative)s
    <div class="scope-box">
      <strong>Scope and method.</strong> All testing was performed over the Dataverse Web API
      (<span class="mono">/api/data/%(apiver)s/</span>) using HTTP GET requests only. No records were
      created, updated or deleted, and no OData Action was invoked. Results reflect the effective
      access of the single identity listed above; a different identity will produce a different
      result. Where service protection limits were reached, the affected checks are reported as
      inconclusive rather than passed.
    </div>
  </div>
</section>

<section class="panel" id="findings">
  <h2>Findings <span class="count">%(nfindings)d raised, ordered by severity</span></h2>
  %(controls)s
  <div class="panel-body">%(findings)s</div>
</section>

<section class="panel" id="surface">
  <h2>Custom implementation surface <span class="count">the client\'s own code and schema</span></h2>
  <div class="panel-body">
    <p class="note">The platform itself is Microsoft\'s to defend and patch. What follows is what
    was built on top of it -- bespoke operations, tables and automation -- which is where the
    authorisation decisions specific to this organisation are made, and therefore the primary
    surface for manual testing. Built-in platform messages are listed separately under
    Environment inventory.</p>
    %(surface)s
  </div>
</section>

<section class="panel" id="coverage">
  <h2>Assessment coverage <span class="count">%(nchecks)d check(s) executed</span></h2>
  <div class="panel-body">
    <p class="note">Every check attempted during this assessment, including those that passed and
    those that did not run. A check marked <em>Not tested</em>, <em>Inconclusive</em> or
    <em>Error</em> has established nothing about the environment and should not be read as a pass.</p>
    %(coverage)s
  </div>
</section>

<section class="panel" id="inventory">
  <h2>Environment inventory</h2>
  <div class="panel-body">
    <p class="note">Reference data retrieved during the assessment. This is context for the
    findings above rather than a set of findings in itself.</p>
    %(secrets)s
    %(inventory)s
  </div>
</section>

<section class="panel" id="appendix">
  <h2>Appendix</h2>
  <div class="panel-body">%(appendix)s</div>
</section>

<footer class="doc">
  <p>Generated by %(tool)s v%(version)s on %(date)s. %(nreq)d HTTP GET requests were issued over
  %(duration)s. This report contains the output of automated checks: pattern-based credential
  detection produces false positives and false negatives, and a clean result for a given check
  evidences only the access of the identity tested.</p>
  <p>This document and the accompanying output files may contain credential material and personal
  data retrieved from the target environment. Handle and store them accordingly.</p>
</footer>

</div>

<script>
var MD = %(markdown_json)s;
(function(){
  var search = document.getElementById('f-search');
  var chips = Array.prototype.slice.call(document.querySelectorAll('.chip[data-filter]'));
  var cards = Array.prototype.slice.call(document.querySelectorAll('.finding'));
  var none = document.getElementById('f-none');

  function apply(){
    var q = (search && search.value || '').toLowerCase().trim();
    var active = chips.filter(function(c){ return c.getAttribute('aria-pressed') === 'true'; })
                      .map(function(c){ return c.getAttribute('data-filter'); });
    var shown = 0;
    cards.forEach(function(card){
      var okSev = !active.length || active.indexOf(card.getAttribute('data-sev')) !== -1;
      var okTxt = !q || (card.getAttribute('data-text') || '').indexOf(q) !== -1;
      var vis = okSev && okTxt;
      card.style.display = vis ? '' : 'none';
      if (vis) shown++;
    });
    if (none) none.style.display = shown ? 'none' : '';
  }

  chips.forEach(function(c){
    c.addEventListener('click', function(){
      c.setAttribute('aria-pressed', c.getAttribute('aria-pressed') === 'true' ? 'false' : 'true');
      apply();
    });
  });
  if (search) search.addEventListener('input', apply);

  var clear = document.getElementById('f-clear');
  if (clear) clear.addEventListener('click', function(){
    if (search) search.value = '';
    chips.forEach(function(c){ c.setAttribute('aria-pressed','false'); });
    apply();
  });
  var exp = document.getElementById('f-expand');
  if (exp) exp.addEventListener('click', function(){
    cards.forEach(function(c){ c.open = true; });
  });
  var col = document.getElementById('f-collapse');
  if (col) col.addEventListener('click', function(){
    cards.forEach(function(c){ c.open = false; });
  });

  var copy = document.getElementById('copy-md');
  if (copy) copy.addEventListener('click', function(){
    var done = function(){
      var t = copy.textContent; copy.textContent = 'Copied to clipboard';
      setTimeout(function(){ copy.textContent = t; }, 1800);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(MD).then(done, function(){ fallback(); });
    } else { fallback(); }
    function fallback(){
      var ta = document.createElement('textarea');
      ta.value = MD; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); done(); } catch(e) { window.prompt('Copy:', MD); }
      document.body.removeChild(ta);
    }
  });
})();
</script>
</body>
</html>
""" % {
        "title_target": esc(base_url),
        "css": REPORT_CSS,
        "target": esc(base_url),
        "date": asm.started.strftime("%d %B %Y, %H:%M UTC"),
        "tool": esc(TOOL_NAME),
        "version": TOOL_VERSION,
        "apiver": API_VERSION,
        "metagrid": metagrid,
        "posture": esc(posture),
        "posture_text": esc(posture_text),
        "kpis": kpis,
        "sevbar": sevbar,
        "narrative": narrative_html,
        "controls": controls,
        "findings": findings_html,
        "nfindings": len(findings),
        "nchecks": len(asm.results),
        "coverage": render_coverage(asm),
        "surface": surface_html,
        "inventory": inventory_html,
        "secrets": secrets_html,
        "appendix": appendix,
        "nreq": asm.request_count,
        "duration": asm.duration_text,
        "markdown_json": json.dumps(markdown),
    }

    out_path = os.path.join(asm.out_dir, "assessment_report.html")
    with open(out_path, "w") as f:
        f.write(doc)

    md_path = os.path.join(asm.out_dir, "findings.md")
    with open(md_path, "w") as f:
        f.write(markdown)

    return out_path

# ---------------------------------------------------------------------------
# Request skeleton generation
# ---------------------------------------------------------------------------
# Built entirely from metadata already retrieved -- no additional API calls.
# GET examples for tables and Functions; POST skeletons with typed placeholder
# bodies for Actions. Action requests are generated as text only and are never
# sent by this tool.
# ---------------------------------------------------------------------------

PLACEHOLDER_BY_TYPE = {
    "Edm.String": "assessment-string", "Edm.Int32": 1, "Edm.Int64": 1,
    "Edm.Boolean": True, "Edm.Decimal": 1.0, "Edm.Double": 1.0,
    "Edm.Guid": "00000000-0000-0000-0000-000000000000",
    "Edm.DateTimeOffset": "2026-01-01T00:00:00Z", "Edm.Date": "2026-01-01",
    "Edm.Binary": "YXNzZXNzbWVudA==",
}

PLACEHOLDER_GUID = "00000000-0000-0000-0000-000000000000"


def clean_type(t):
    m = re.match(r"^Collection\((.+)\)$", t or "")
    return (m.group(1), True) if m else (t, False)


def placeholder_for(type_name):
    base, is_collection = clean_type(type_name)
    if base in PLACEHOLDER_BY_TYPE:
        val = PLACEHOLDER_BY_TYPE[base]
    elif base and base.startswith("mscrm."):
        val = {"@odata.type": "Microsoft.Dynamics.CRM.%s" % base.split(".")[-1]}
    else:
        val = "<%s>" % base
    return [val] if is_collection else val


def entity_set_for_type(edm_type, entity_index):
    """
    Maps a bound operation's binding parameter type to the entity set it binds
    onto. 'mscrm.account' -> ('accounts', False); 'Collection(mscrm.account)'
    -> ('accounts', True), the latter binding to the set rather than a record.
    """
    base, is_collection = clean_type(edm_type)
    if not base:
        return None, False
    logical = base.split(".")[-1].lower()
    return entity_index.get(logical, "%ss" % logical), is_collection


def build_operation_request(op, entity_index, record_ids, org_path):
    """
    Builds the correct OData request for one operation.

    Bound operations must be invoked on the entity set with the
    namespace-qualified operation name:

        GET  /api/data/v9.1/accounts(<id>)/Microsoft.Dynamics.CRM.FnName(P=@p1)?@p1=1
        POST /api/data/v9.1/accounts(<id>)/Microsoft.Dynamics.CRM.ActionName

    The binding parameter is the first parameter and is NOT passed in the
    signature or body -- it is expressed by the URL path. Unbound operations
    are invoked directly off the service root.

    Non-binding parameters use parameter aliases (@p) with JSON-encoded values
    in the query string, which is the only form that carries complex and
    collection types correctly.
    """
    params = op.get("Parameters") or []
    bound = op.get("IsBound") and params
    name = op["Name"]
    notes = []

    if bound:
        binding = params[0]
        non_binding = params[1:]
        eset, is_collection = entity_set_for_type(binding.get("type"), entity_index)
        qualified = "Microsoft.Dynamics.CRM.%s" % name
        if is_collection:
            prefix = "%s/api/data/%s/%s/%s" % (org_path, API_VERSION, eset, qualified)
            notes.append("bound to the %s collection" % eset)
        else:
            rid = record_ids.get(eset) or PLACEHOLDER_GUID
            if rid == PLACEHOLDER_GUID:
                notes.append("replace the placeholder record id")
            else:
                notes.append("record id taken from the access matrix sample")
            prefix = "%s/api/data/%s/%s(%s)/%s" % (org_path, API_VERSION, eset, rid, qualified)
    else:
        non_binding = params
        prefix = "%s/api/data/%s/%s" % (org_path, API_VERSION, name)

    if op["Kind"] == "Function":
        if non_binding:
            sig = ",".join("%s=@%s" % (p["name"], p["name"]) for p in non_binding)
            query = "&".join("@%s=%s" % (p["name"],
                                         quote(json.dumps(placeholder_for(p["type"])), safe=""))
                             for p in non_binding)
            path = "%s(%s)?%s" % (prefix, sig, query)
            notes.append("placeholder parameter values must be replaced")
        else:
            path = "%s()" % prefix
        return "GET", path, None, notes

    body = {p["name"]: placeholder_for(p["type"]) for p in non_binding} or None
    if body:
        notes.append("placeholder body values must be replaced")
    return "POST", prefix, body, notes


def raw_http_request(method, path_and_query, host, body=None):
    lines = ["%s %s HTTP/1.1" % (method, path_and_query), "Host: %s" % host,
             "Accept: application/json"]
    if method in ("POST", "PATCH"):
        lines.append("Content-Type: application/json")
    lines += ["OData-MaxVersion: 4.0", "OData-Version: 4.0", ""]
    return "\n".join(lines) + (json.dumps(body, indent=2) if body is not None else "") + "\n"


def collect_record_ids(asm):
    """
    Harvests one real record id per entity set from the access matrix samples,
    so bound-operation skeletons are runnable rather than carrying a placeholder
    GUID that will always 404.
    """
    ids = {}
    matrix_path = os.path.join(asm.out_dir, "entity_access_matrix.json")
    rows = load_json_if_exists(matrix_path) or []
    for row in rows:
        eset = row.get("EntitySetName")
        if not eset or eset in ids:
            continue
        for rec in row.get("Records") or []:
            rid = record_id_of(rec)
            if rid:
                ids[eset] = rid
                break
    return ids


def generate_example_requests(asm, base_url, custom_entities, operations):
    parsed = urlparse(base_url)
    host, org_path = parsed.netloc, parsed.path.rstrip("/")
    scheme = parsed.scheme or "https"

    entities = asm.inventory.get("entities") or []
    entity_index = {e["LogicalName"].lower(): (e.get("EntitySetName") or "%ss" % e["LogicalName"])
                    for e in entities if e.get("LogicalName")}
    record_ids = collect_record_ids(asm)

    funcs = [r for r in operations if r["IsCustom"] and r["Kind"] == "Function"]
    actions = [r for r in operations if r["IsCustom"] and r["Kind"] == "Action"]

    blocks = []
    http_lines = ["@host = %s://%s%s" % (scheme, host, org_path),
                  "@api = {{host}}/api/data/%s" % API_VERSION, ""]
    get_urls = []

    def emit(label, method, path, body, notes, warn=False):
        note_text = ("\n# note: %s" % "; ".join(notes)) if notes else ""
        blocks.append("# --- %s ---%s\n%s"
                      % (label, note_text, raw_http_request(method, path, host, body)))
        http_lines.append("### %s%s" % (label, (" -- " + "; ".join(notes)) if notes else ""))
        http_lines.append("%s {{host}}%s" % (method, path[len(org_path):]))
        http_lines.append("Accept: application/json")
        http_lines.append("OData-MaxVersion: 4.0")
        http_lines.append("OData-Version: 4.0")
        if body is not None:
            http_lines.append("Content-Type: application/json")
            http_lines.append("")
            http_lines.append(json.dumps(body, indent=2))
        http_lines.append("")
        if method == "GET" and not warn:
            get_urls.append("%s://%s%s" % (scheme, host, path))

    blocks.append("=" * 74)
    blocks.append("# CUSTOM TABLES -- read")
    blocks.append("=" * 74 + "\n")
    for e in custom_entities:
        eset = e.get("EntitySetName") or "%ss" % e["LogicalName"]
        base_path = "%s/api/data/%s/%s" % (org_path, API_VERSION, eset)
        emit("%s: list" % e["LogicalName"], "GET", "%s?$top=5" % base_path, None, [])
        rid = record_ids.get(eset)
        emit("%s: single record" % e["LogicalName"], "GET",
             "%s(%s)" % (base_path, rid or PLACEHOLDER_GUID), None,
             [] if rid else ["replace the placeholder record id"])

    if funcs:
        blocks.append("=" * 74)
        blocks.append("# CUSTOM FUNCTIONS -- read-only by OData convention")
        blocks.append("=" * 74 + "\n")
        for op in funcs:
            method, path, body, notes = build_operation_request(op, entity_index, record_ids,
                                                                org_path)
            emit("%s(): Function%s" % (op["Name"], " [bound]" if op["IsBound"] else ""),
                 method, path, body, notes)

    if actions:
        blocks.append("=" * 74)
        blocks.append("# CUSTOM ACTIONS -- STATE-CHANGING. Review every request before sending.")
        blocks.append("# This tool never sends these. Understand what each Action does, and")
        blocks.append("# replace every placeholder value, before invoking one.")
        blocks.append("=" * 74 + "\n")
        for op in actions:
            method, path, body, notes = build_operation_request(op, entity_index, record_ids,
                                                                org_path)
            emit("%s: Action%s -- REVIEW BEFORE SENDING"
                 % (op["Name"], " [bound]" if op["IsBound"] else ""),
                 method, path, body, notes, warn=True)

    header = ("# Dataverse / Dynamics 365 -- generated request skeletons\n"
              "# Target: %s\n"
              "# Built from $metadata and EntityDefinitions; no additional API calls were made.\n"
              "# Bound operations use the namespace-qualified form required by OData:\n"
              "#   GET <entityset>(<id>)/Microsoft.Dynamics.CRM.<Name>(P=@p1)?@p1=<json>\n"
              "# The binding parameter is expressed by the URL path and is never passed in the\n"
              "# signature or body. Record ids come from the access matrix sample where one was\n"
              "# retrieved; otherwise they are placeholders.\n"
              "# Paste into Burp Repeater (right-click -> Paste from clipboard). GET requests\n"
              "# are safe to send; POST bodies MUST be reviewed first.\n\n" % base_url)
    text = header + "\n".join(blocks)

    path = os.path.join(asm.out_dir, "request_skeletons.txt")
    with open(path, "w") as f:
        f.write(text)

    with open(os.path.join(asm.out_dir, "requests.http"), "w") as f:
        f.write("\n".join(http_lines))

    with open(os.path.join(asm.out_dir, "burp_urls.txt"), "w") as f:
        f.write("\n".join(get_urls) + ("\n" if get_urls else ""))

    asm.generated_gets = get_urls
    asm.example_requests = text
    return path


def step_warm_proxy(http, asm, base_url):
    """
    Replays every generated GET through the configured proxy so each custom
    operation and table lands in Burp's Proxy History and sitemap, ready to send
    to Repeater. There is no external format that produces a Burp project file,
    so populating a live session is the closest equivalent.

    Only GETs are replayed. Action requests are POST and are never sent.
    """
    urls = asm.generated_gets or []
    if not urls:
        print("\n[*] Warm proxy ... nothing to replay (run with --request-skeletons)")
        return []
    print("\n[*] Warm proxy -- replaying %d GET request(s) so they appear in the proxy history"
          % len(urls))
    results = []
    for url in urls:
        res = http.get(url, timeout=30)
        results.append({"url": url, "status": res["status"], "error": res["error"]})
        print("    %-6s %s" % (res["status"] if res["status"] is not None else "ERR", url[:110]))
    ok = sum(1 for r in results if r["status"] == 200)
    print("    --> %d/%d returned 200; all are now in the proxy history" % (ok, len(results)))
    write_json(results, os.path.join(asm.out_dir, "warm_proxy_results.json"))
    return results


# ---------------------------------------------------------------------------
# Check registry and selection wizard
# ---------------------------------------------------------------------------
# One registry drives both the interactive wizard and the --skip / --only
# flags, so an interactive selection can always be reproduced on a command
# line -- which matters when a run has to be repeated for a report or handed
# to someone else.
# ---------------------------------------------------------------------------

# (id, group, label, description, enabled-by-default)
CHECK_GROUPS = [
    ("identity",      "Identity",      "Identity and privileges",
     "WhoAmI, assigned and team-inherited roles, effective privilege set", True),
    ("users",         "Identity",      "User directory",
     "Enumerate systemusers; seeds the impersonation test", True),
    ("impersonation", "Identity",      "Impersonation test",
     "Can this identity execute as other users? One GET per candidate", True),

    ("sensitive",     "Exposure",      "Sensitive platform tables",
     "Secure configuration, plug-in assemblies, audit log, attachments, ...", True),
    ("portal",        "Exposure",      "Power Pages / portal",
     "Portal table permissions and site settings, if a portal is installed", True),
    ("envvars",       "Exposure",      "Environment variables",
     "Definitions and values, cross-checked for plaintext secrets", True),

    ("attributes",    "Deep content",  "Column metadata",
     "Credential-named columns across custom tables (one request per table)", True),
    ("webresources",  "Deep content",  "Web resource source",
     "Retrieve and scan custom JavaScript and HTML", True),
    ("reports",       "Deep content",  "SSRS report definitions",
     "Extract RDL and recover connection strings and embedded queries", True),
    ("tracelogs",     "Deep content",  "Plug-in trace logs",
     "Scan logged output for credentials and tokens", True),

    ("access",        "Access",        "Access matrix",
     "Live GET against every custom table; feeds the credential scan", True),
    ("pivot",         "Access",        "Relationship traversal",
     "Retry denied tables via $expand from readable related tables", True),

    ("operations",    "Custom code",   "Operation authorisation matrix",
     "Can this identity call each custom Action/Function? Actions never invoked", True),
    ("implementation","Custom code",   "Implementation trace",
     "Map each operation to its C# class and assembly, and whether source is readable", True),
    ("probe",         "Custom code",   "Probe custom Functions",
     "GET each unbound custom Function; 403/400/200 settles authorisation", True),

    ("legacy",        "Surface",       "Legacy endpoints",
     "2011 SOAP, OrganizationData.svc, earlier Web API versions", True),
    ("orgs",          "Surface",       "Deployment discovery",
     "Enumerate sibling organisations (reported, never accessed)", True),
    ("anon",          "Surface",       "Anonymous baseline",
     "Repeat core probes with no credentials and diff", True),
]

CHECK_IDS = [c[0] for c in CHECK_GROUPS]
CHECK_BY_ID = {c[0]: c for c in CHECK_GROUPS}

# Legacy flags map onto registry ids, so both routes stay in step.
FLAG_TO_CHECK = {
    "check_access": "access", "probe_functions": "probe",
    "test_impersonation": "impersonation", "expand_pivot": "pivot",
    "legacy_endpoints": "legacy", "discovery": "orgs", "anon_baseline": "anon",
}
DEEP_CHECKS = ("attributes", "webresources", "reports", "tracelogs")


def print_check_list():
    print("\nAvailable checks (use with --skip / --only, comma separated):\n")
    group = None
    for cid, grp, label, desc, _ in CHECK_GROUPS:
        if grp != group:
            group = grp
            print("  %s" % grp.upper())
        print("    %-15s %-32s %s" % (cid, label, desc))
    print()


def _parse_selection(text, count):
    """Accepts '3', '3 7', '3,7', '3-6' and combinations."""
    picked = set()
    for token in re.split(r"[,\s]+", text.strip()):
        if not token:
            continue
        m = re.match(r"^(\d+)-(\d+)$", token)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            for n in range(min(lo, hi), max(lo, hi) + 1):
                if 1 <= n <= count:
                    picked.add(n)
        elif token.isdigit():
            n = int(token)
            if 1 <= n <= count:
                picked.add(n)
        else:
            raise ValueError(token)
    return picked


def run_wizard(enabled):
    """
    Interactive selection. Everything starts enabled; numbers toggle items off
    (and back on). Returns the selected set, or None if the operator quit.
    """
    enabled = set(enabled)
    while True:
        print("\n" + "=" * 70)
        print("  Select checks to run")
        print("=" * 70)
        group = None
        for i, (cid, grp, label, desc, _) in enumerate(CHECK_GROUPS, 1):
            if grp != group:
                group = grp
                print("\n  %s" % grp.upper())
            print("   %2d  [%s]  %-32s %s"
                  % (i, "x" if cid in enabled else " ", label, desc[:46]))
        print("\n  %d of %d selected" % (len(enabled), len(CHECK_GROUPS)))
        print("  Toggle with numbers (e.g. '3 7' or '7-10').  "
              "a = all,  n = none,  l = list ids")
        print("  Enter = run,  q = quit")

        try:
            choice = input("\n  > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Cancelled.")
            return None

        if not choice:
            if not enabled:
                print("\n  Nothing selected -- choose at least one check, or q to quit.")
                continue
            return enabled
        low = choice.lower()
        if low in ("q", "quit", "exit"):
            return None
        if low in ("a", "all"):
            enabled = set(CHECK_IDS)
            continue
        if low in ("n", "none"):
            enabled = set()
            continue
        if low in ("l", "list"):
            print_check_list()
            continue
        try:
            for n in _parse_selection(choice, len(CHECK_GROUPS)):
                cid = CHECK_GROUPS[n - 1][0]
                enabled.discard(cid) if cid in enabled else enabled.add(cid)
        except ValueError as e:
            print("\n  Not a number or range: %s" % e)


def equivalent_command(args, enabled):
    """The command line that reproduces this selection, for the report trail."""
    skipped = [c for c in CHECK_IDS if c not in enabled]
    parts = ["python3 dataverse_recon.py", "--base-url %s" % args.base_url]
    if args.proxy:
        parts.append("--proxy %s" % args.proxy)
    if args.cookie_file:
        parts.append("--cookie-file %s" % args.cookie_file)
    elif args.cookie:
        parts.append("--cookie '...'")
    elif args.token:
        parts.append("--token '...'")
    elif args.username:
        parts.append("--username %s --password '...'" % args.username)
    parts.append("--all")
    if skipped:
        parts.append("--skip %s" % ",".join(skipped))
    if args.html:
        parts.append("--html")
    parts.append("--out-dir %s" % args.out_dir)
    return " \\\n    ".join(parts)


def resolve_checks(args):
    """
    Produces the final enabled set from: the legacy flags, --all, --wizard,
    --only and --skip. Returns None if the operator quit the wizard.
    """
    if args.all or args.wizard:
        enabled = set(CHECK_IDS)
    else:
        enabled = set()
        for flag, cid in FLAG_TO_CHECK.items():
            if getattr(args, flag, False):
                enabled.add(cid)
        if args.deep:
            enabled.update(DEEP_CHECKS)
        # These run by default because they are cheap and foundational.
        enabled.update(("identity", "users", "sensitive", "portal", "envvars",
                        "operations", "implementation"))
        if args.skip_users:
            enabled.discard("users")
        if args.skip_env_vars:
            enabled.discard("envvars")

    if args.only:
        wanted = {t.strip() for t in args.only.split(",") if t.strip()}
        unknown = wanted - set(CHECK_IDS)
        if unknown:
            print("[!] Unknown check id(s) in --only: %s" % ", ".join(sorted(unknown)),
                  file=sys.stderr)
            print_check_list()
            sys.exit(2)
        enabled &= wanted
    if args.skip:
        unwanted = {t.strip() for t in args.skip.split(",") if t.strip()}
        unknown = unwanted - set(CHECK_IDS)
        if unknown:
            print("[!] Unknown check id(s) in --skip: %s" % ", ".join(sorted(unknown)),
                  file=sys.stderr)
            print_check_list()
            sys.exit(2)
        enabled -= unwanted

    if args.wizard:
        if not sys.stdin.isatty():
            print("[!] --wizard needs an interactive terminal; running with the full "
                  "selection instead.", file=sys.stderr)
        else:
            enabled = run_wizard(enabled)
            if enabled is None:
                return None

    # Keep the legacy flags consistent, since the steps still read them.
    for flag, cid in FLAG_TO_CHECK.items():
        setattr(args, flag, cid in enabled)
    args.deep = any(c in enabled for c in DEEP_CHECKS)
    args.skip_users = "users" not in enabled
    args.skip_env_vars = "envvars" not in enabled
    return enabled


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
# Fixtures for the credential detector, runnable offline with --self-test. The
# shapes here are the ones that have actually been missed in the field, most
# notably a configuration row carrying its full complement of Dataverse system
# columns -- which a naive "too many columns to be a config table" guard
# silently rejects.
# ---------------------------------------------------------------------------

SYSTEM_COLUMN_BALLAST = {
    "createdon": "2026-01-02T10:00:00Z", "modifiedon": "2026-02-02T10:00:00Z",
    "statecode": 0, "statuscode": 1, "versionnumber": 123456,
    "importsequencenumber": None, "overriddencreatedon": None,
    "timezoneruleversionnumber": 4, "utcconversiontimezonecode": None,
    "exchangerate": None,
}


def _fixtures():
    narrow = {"x_globalconfigurationid": "gc-1", "x_key": "KafkaService.PasswordConsumer",
              "x_value": "s3cr3t-value", "x_description": "Kafka consumer password"}
    wide = dict(narrow)
    wide.update(SYSTEM_COLUMN_BALLAST)
    wide.update({"x_name": "KafkaService.PasswordConsumer", "x_category": "integration",
                 "x_environment": "prod", "x_group": "kafka", "x_tier": "1",
                 "x_source": "manual", "x_locked": False, "x_version": "2",
                 "x_sortorder": 10, "x_isactive": True, "x_owner": "ops"})
    business = {"contactid": "c-1", "fullname": "Jane Doe",
                "jobtitle": "Password Reset Administrator"}
    business.update({("field%02d" % i): ("value%d" % i) for i in range(1, 40)})

    return [
        ("key/value row, minimal", narrow, "keyvalue", True),
        ("key/value row with system columns", wide, "keyvalue", True),
        ("settingname/settingvalue naming",
         {"id": "s-1", "settingname": "CRM_INTEGRATION_APIKEY",
          "settingvalue": "8f3a9c2e7b1d4056"}, "keyvalue", True),
        ("ordinary setting must not fire",
         {"x_id": "s-2", "x_key": "Portal.SessionTimeout", "x_value": "3600"},
         "keyvalue", False),
        ("prose mentioning the word must not pair",
         {"x_id": "s-3", "x_key": "Help.Text",
          "x_value": "Users must reset their password every 90 days"}, "keyvalue", False),
        ("wide business row must not pair", business, "keyvalue", False),
        ("plug-in class name must not pair",
         {"plugintypeid": "pt-1", "typename": "Contoso.Crm.Plugins.PortalPasswordReset",
          "friendlyname": "Portal Password Reset", "assemblyname": "Contoso.Crm.Plugins"},
         "keyvalue", False),
        ("plug-in step name must not pair",
         {"name": "contoso_ResetCustomerPortalPassword step", "stage": 30, "mode": 0},
         "keyvalue", False),
        ("AWS key pattern", {"notes": "AKIAIOSFODNN7EXAMPLE"}, "pattern", True),
        ("PEM block pattern",
         {"blob": "-----BEGIN RSA PRIVATE KEY-----MIIEpQIBAAKCAQEA"}, "pattern", True),
        ("SQL connection string pattern",
         {"cfg": "Server=db01;Initial Catalog=app;User ID=sa;Password=Pa55w0rd!"},
         "pattern", True),
        ("credential-named column", {"x_apikey": "abc123def456"}, "name", True),
        ("nested JSON blob is walked",
         {"x_config": '{"service":{"credentials":{"password":"nested-secret"}}}'},
         "keyword", True),
        ("plain text must stay quiet", {"x_notes": "Follow up with the customer next week"},
         None, False),
    ]


def run_self_test():
    print("%s v%s -- detector self-test (offline)\n" % (TOOL_NAME, TOOL_VERSION))
    passed = failed = 0
    for label, record, confidence, expected in _fixtures():
        hits = walk_for_secrets(record, "selftest", "fixture", "")
        if confidence is None:
            got = bool(hits)
        else:
            got = any(h["Confidence"] == confidence for h in hits)
        ok = got == expected
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        print("  %-4s %-42s expected %-14s got %s"
              % ("PASS" if ok else "FAIL", label[:42],
                 "%s=%s" % (confidence or "any", expected),
                 "%s=%s" % (confidence or "any", got)))
        if not ok:
            for h in hits:
                print("           [%s] %s -> %s" % (h["Confidence"], h["Field"],
                                                    h["Evidence"][:50]))
    print("\n  %d passed, %d failed" % (passed, failed))
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# Console summary
# ---------------------------------------------------------------------------

def print_summary(asm):
    counts = asm.severity_counts()
    posture, posture_text = asm.risk_posture()
    bar = "=" * 74
    print("\n" + bar)
    print("ASSESSMENT SUMMARY -- overall risk: %s" % posture)
    print(bar)
    for sev in SEVERITY_ORDER:
        if counts[sev]:
            print("  %-9s %d" % (sev, counts[sev]))
    print("  %-9s %d (controls verified as effective)" % ("PASSED", len(asm.by_status(ST_PASS))))
    not_run = (len(asm.by_status(ST_SKIPPED)) + len(asm.by_status(ST_ERROR))
               + len(asm.by_status(ST_THROTTLED)))
    if not_run:
        print("  %-9s %d (not tested / inconclusive -- NOT a pass)" % ("GAPS", not_run))

    findings = asm.findings()
    if findings:
        print("\nFindings, most severe first:")
        for f in findings:
            print("  [%-8s] %-10s %s" % (f["severity"], f["check"],
                                         CHECK_CATALOG.get(f["check"], {}).get("title", f["title"])))
    print(bar)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def build_arg_parser():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)

    t = ap.add_argument_group("target")
    t.add_argument("--base-url",
                   required=not {"--self-test", "--list-checks"} & set(sys.argv), help="e.g. https://host/OrgName")
    t.add_argument("--out-dir", default="assessment_output",
                   help="Output directory (default: assessment_output)")
    t.add_argument("--allowed-hosts", metavar="HOST1,HOST2",
                   help="Hard-pin the engagement scope. Any request to a host outside this list "
                        "is blocked before it is sent. Strongly recommended, since deployment "
                        "discovery can surface out-of-scope organisations.")

    a = ap.add_argument_group("authentication (choose one)")
    a.add_argument("--token", help="OAuth2 Bearer token (Entra ID / online)")
    a.add_argument("--username", help="NTLM username")
    a.add_argument("--password", help="NTLM password")
    a.add_argument("--domain", help="NTLM domain")
    a.add_argument("--cookie", help="Raw Cookie header from an authenticated web session")
    a.add_argument("--cookie-file", help="File containing the raw Cookie header value")

    n = ap.add_argument_group("network")
    n.add_argument("--proxy", help="Proxy, e.g. 127.0.0.1:8080")
    n.add_argument("--verify-ssl", action="store_true",
                   help="Enable TLS verification (disabled by default for intercepting proxies)")
    n.add_argument("--header", action="append", default=[], metavar="'Name: Value'",
                   help="Extra header on every request (repeatable)")
    n.add_argument("--delay", type=float, default=0.0, metavar="SECONDS",
                   help="Delay before each request (default: 0)")
    n.add_argument("--max-retries", type=int, default=3, metavar="N",
                   help="Retries for HTTP 429 service protection limits (default: 3)")
    n.add_argument("--max-pages", type=int, default=10, metavar="N",
                   help="Maximum @odata.nextLink pages to follow per collection (default: 10). "
                        "Without pagination, collections are silently truncated at the server "
                        "page size.")

    c = ap.add_argument_group("check selection")
    c.add_argument("--check-access", action="store_true",
                   help="Build the live access matrix: a GET against every custom table")
    c.add_argument("--access-top", type=int, default=10, metavar="N",
                   help="Sample size per table for the access matrix (default: 10)")
    c.add_argument("--tables", metavar="NAME1,NAME2",
                   help="Always read these tables in full, by logical name or EntitySet name, "
                        "regardless of shape detection. Use when you already know a table holds "
                        "configuration.")
    c.add_argument("--config-top", type=int, default=500, metavar="N",
                   help="When a custom table is detected to be a key/value configuration "
                        "table, read up to this many rows rather than the --access-top sample "
                        "(default: 500). Sampling such a table misses the few rows that hold "
                        "credentials, which are the only rows that matter.")
    c.add_argument("--probe-functions", action="store_true",
                   help="Call every zero-argument unbound custom Function (read-only by OData "
                        "convention). Actions are never invoked.")
    c.add_argument("--test-impersonation", action="store_true",
                   help="Test whether the identity can execute requests as other users via the "
                        "MSCRMCallerID / CallerObjectId headers. One GET per candidate.")
    c.add_argument("--impersonation-attempts", type=int, default=5, metavar="N",
                   help="Users to attempt impersonation against (default: 5)")
    c.add_argument("--deep", action="store_true",
                   help="Retrieve and scan content: web resource source, SSRS report RDL, "
                        "plug-in trace logs, and attribute metadata across custom tables")
    c.add_argument("--deep-limit", type=int, default=100, metavar="N",
                   help="Records per deep content probe (default: 100)")
    c.add_argument("--attr-limit", type=int, default=60, metavar="N",
                   help="Custom tables to enumerate column metadata for (default: 60; 0 = all). "
                        "Tables whose name suggests configuration are analysed first, and any "
                        "shortfall is reported as a coverage gap rather than passing silently.")
    c.add_argument("--expand-pivot", action="store_true",
                   help="For each table that denies a direct read, retry it through a "
                        "relationship from a readable table. Requires --check-access.")
    c.add_argument("--pivot-limit", type=int, default=15, metavar="N",
                   help="Denied tables to attempt traversal against (default: 15)")
    c.add_argument("--legacy-endpoints", action="store_true",
                   help="Probe deprecated endpoints (2011 SOAP, OrganizationData.svc) and "
                        "earlier Web API versions")
    c.add_argument("--discovery", action="store_true",
                   help="Enumerate sibling organisations on the deployment (reported, never "
                        "accessed)")
    c.add_argument("--anon-baseline", action="store_true",
                   help="Repeat the core probes with no credentials and diff against the "
                        "authenticated run")
    c.add_argument("--skip-users", action="store_true", help="Skip user directory enumeration")
    c.add_argument("--skip-env-vars", action="store_true", help="Skip environment variables")
    c.add_argument("--wizard", action="store_true",
                   help="Choose interactively which checks to run. Everything starts enabled; "
                        "toggle items off by number. Prints the equivalent command line so the "
                        "selection can be reproduced non-interactively.")
    c.add_argument("--skip", metavar="ID1,ID2",
                   help="Skip these checks by id (see --list-checks)")
    c.add_argument("--only", metavar="ID1,ID2",
                   help="Run only these checks by id (see --list-checks)")
    c.add_argument("--list-checks", action="store_true",
                   help="List every check id and exit")
    c.add_argument("--all", action="store_true",
                   help="Enable every check: --check-access --probe-functions "
                        "--test-impersonation --deep --expand-pivot --legacy-endpoints "
                        "--discovery")

    o = ap.add_argument_group("output")
    o.add_argument("--html", action="store_true",
                   help="Generate the self-contained HTML assessment report")
    c.add_argument("--warm-proxy", action="store_true",
                   help="After generating skeletons, replay every GET through --proxy so each "
                        "custom operation and table appears in Burp's Proxy History and "
                        "sitemap, ready to send to Repeater. Actions are POST and are never "
                        "sent. Implies --request-skeletons.")

    o.add_argument("--request-skeletons", action="store_true",
                   help="Generate request_skeletons.txt from the retrieved metadata")
    o.add_argument("--custom-prefix", metavar="PREFIX1,PREFIX2",
                   help="Known publisher prefix(es), e.g. 'new_,contoso_'. Prefixes discovered "
                        "from the publishers table are merged with these.")
    o.add_argument("--verbose", action="store_true", help="Verbose request diagnostics")
    o.add_argument("--self-test", action="store_true",
                   help="Run the credential detector against built-in fixtures and exit. "
                        "No network access, no target required.")
    return ap


def main():
    # These need no target, so they are handled before --base-url is enforced.
    if "--self-test" in sys.argv:
        sys.exit(run_self_test())
    if "--list-checks" in sys.argv:
        print_check_list()
        sys.exit(0)

    args = build_arg_parser().parse_args()

    if args.all:
        args.check_access = args.probe_functions = args.test_impersonation = True
        args.deep = args.expand_pivot = args.legacy_endpoints = args.discovery = True
        args.anon_baseline = True
        args.html = args.request_skeletons = True

    if args.warm_proxy:
        args.request_skeletons = True

    enabled_checks = resolve_checks(args)
    if enabled_checks is None:
        print("[*] Cancelled; nothing was sent to the target.")
        sys.exit(0)

    cookie_string = args.cookie
    if args.cookie_file:
        with open(args.cookie_file) as f:
            cookie_string = f.read().strip()

    if sum(bool(x) for x in (args.token, args.username, cookie_string)) > 1:
        print("[!] Use only ONE authentication mode: --token, --username/--password, "
              "or --cookie/--cookie-file.", file=sys.stderr)
        sys.exit(1)

    base_url = args.base_url.rstrip("/")
    out_dir = args.out_dir
    os.makedirs(out_dir, exist_ok=True)

    extra_headers = {}
    for h in args.header:
        if ":" not in h:
            print("[!] Ignoring malformed --header: %s" % h, file=sys.stderr)
            continue
        name, value = h.split(":", 1)
        extra_headers[name.strip()] = value.strip()

    allowed_hosts = None
    if args.allowed_hosts:
        allowed_hosts = [h.strip() for h in args.allowed_hosts.split(",") if h.strip()]
    else:
        # Default the scope fence to the target host so a discovery result or a
        # redirect cannot pull the assessment off-target by accident.
        allowed_hosts = [urlparse(base_url).netloc.split(":")[0]]

    custom_prefixes = None
    if args.custom_prefix:
        custom_prefixes = [p.strip() for p in args.custom_prefix.split(",") if p.strip()]

    session = build_session(args.proxy, args.verify_ssl, args.username, args.password,
                            args.domain, cookie_string)
    http = Http(session, token=args.token, extra_headers=extra_headers,
                allowed_hosts=allowed_hosts, max_retries=args.max_retries,
                delay=args.delay, verbose=args.verbose)
    asm = Assessment(base_url, out_dir)

    print("=" * 74)
    print("%s v%s  --  READ-ONLY (GET requests only)" % (TOOL_NAME, TOOL_VERSION))
    print("=" * 74)
    print("[*] Target        : %s" % base_url)
    print("[*] Output        : %s/" % out_dir)
    print("[*] Scope fence   : %s" % ", ".join(allowed_hosts))
    if args.proxy:
        print("[*] Proxy         : %s" % args.proxy)
    print("[*] TLS verify    : %s" % ("on" if args.verify_ssl else "OFF (default)"))
    if args.token:
        print("[*] Auth          : Bearer token")
    elif args.username:
        print("[*] Auth          : NTLM as %s%s"
              % ((args.domain + "\\") if args.domain else "", args.username))
    elif cookie_string:
        print("[*] Auth          : cookie replay (%d cookie(s))"
              % len(parse_cookie_string(cookie_string)))
    else:
        print("[*] Auth          : none set (proxy auto-auth or anonymous)")

    skipped_checks = [c for c in CHECK_IDS if c not in enabled_checks]
    print("[*] Checks        : %d of %d enabled%s"
          % (len(enabled_checks), len(CHECK_IDS),
             (" -- skipping %s" % ", ".join(skipped_checks)) if skipped_checks else ""))
    if args.wizard:
        print("\n[*] Reproduce this run non-interactively with:\n\n    %s\n"
              % equivalent_command(args, enabled_checks))

    # --- discovery -------------------------------------------------------
    step_service_document(http, asm, base_url)
    operations = step_metadata_operations(http, asm, base_url, custom_prefixes)
    custom_entities = step_entity_definitions(http, asm, base_url)

    if "attributes" in enabled_checks:
        step_attribute_metadata(http, asm, base_url, custom_entities, args.attr_limit)
    else:
        print("\n[4/14] Attribute metadata ... SKIPPED (pass --deep to enable)")
        asm.add("DISC-003", ST_SKIPPED,
                "Column metadata enumeration was not requested (--deep).")

    # --- identity --------------------------------------------------------
    step_whoami(http, asm, base_url)

    users = []
    if args.skip_users:
        print("\n[8/14] User directory ... SKIPPED (--skip-users)")
        asm.add("ENUM-001", ST_SKIPPED, "User enumeration was skipped at the operator's request.")
    else:
        users = step_users(http, asm, base_url, args.max_pages)

    if args.test_impersonation:
        step_impersonation(http, asm, base_url, users, args.impersonation_attempts)
    else:
        print("\n[6/14] Impersonation test ... SKIPPED (pass --test-impersonation to enable)")
        asm.add("IMPR-001", ST_SKIPPED,
                "The impersonation check was not requested (--test-impersonation). This is the "
                "highest-impact check in the tool and is recommended for any engagement where "
                "privilege escalation is in scope.")

    if "identity" in enabled_checks:
        step_roles_and_privileges(http, asm, base_url)

    # --- exposure --------------------------------------------------------
    if "sensitive" in enabled_checks:
        step_sensitive_tables(http, asm, base_url, SENSITIVE_TABLES, 3, 9,
                              "Sensitive platform table exposure")
    if "portal" in enabled_checks:
        step_portal_check(http, asm, base_url, 5)

    if args.skip_env_vars:
        print("\n[11/14] Environment variables ... SKIPPED (--skip-env-vars)")
        asm.add("SECR-002", ST_SKIPPED, "Environment variables were skipped at the operator's "
                                        "request.")
    else:
        step_environment_variables(http, asm, base_url)

    # --- deep content ----------------------------------------------------
    deep_selected = [c for c in ("webresources", "reports", "tracelogs")
                     if c in enabled_checks]
    if deep_selected:
        print("\n[*] Deep content probes ...")
        if "webresources" in enabled_checks:
            step_web_resources(http, asm, base_url, args.deep_limit)
        if "reports" in enabled_checks:
            step_report_definitions(http, asm, base_url, args.deep_limit)
        if "tracelogs" in enabled_checks:
            step_trace_logs(http, asm, base_url, args.deep_limit)
        step_blob_columns(http, asm, base_url, custom_entities, 25)
    else:
        for cid, label in (("EXPO-007", "Web resource source retrieval"),
                           ("EXPO-003", "SSRS report definition extraction")):
            if not any(r["check"] == cid and r["status"] == ST_OPEN for r in asm.results):
                asm.add(cid, ST_SKIPPED, "%s was not requested (--deep)." % label)

    # --- access matrix ---------------------------------------------------
    access_rows = []
    if args.check_access:
        if custom_entities:
            force_tables = set()
            if args.tables:
                force_tables = {t.strip() for t in args.tables.split(",") if t.strip()}
            access_rows = step_entity_access(http, asm, base_url, custom_entities,
                                             args.access_top, args.config_top, force_tables)
        else:
            print("\n[12/14] Access matrix ... SKIPPED (no custom tables discovered)")
            asm.add("AUTHZ-005", ST_SKIPPED, "No custom tables were discovered to test.")
    else:
        print("\n[12/14] Access matrix ... SKIPPED (pass --check-access to enable)")
        asm.add("AUTHZ-005", ST_SKIPPED, "The live access matrix was not requested "
                                         "(--check-access).")

    if args.expand_pivot and access_rows:
        step_expand_pivot(http, asm, base_url, access_rows, custom_entities, args.pivot_limit)
    elif args.expand_pivot:
        asm.add("AUTHZ-004", ST_SKIPPED,
                "Relationship traversal requires the access matrix (--check-access).")
    else:
        asm.add("AUTHZ-004", ST_SKIPPED,
                "Relationship traversal testing was not requested (--expand-pivot).")

    auth_rows = []
    if "operations" in enabled_checks:
        auth_rows = step_operation_authorization(http, asm, base_url, operations)
    else:
        asm.add("SURF-003", ST_SKIPPED, "The operation authorisation matrix was deselected.")
        asm.add("SURF-002", ST_SKIPPED, "Custom API execute privileges were not assessed.")

    # The probe refines Function verdicts from inference to observation, so the
    # implementation trace runs after it -- otherwise its summary would describe
    # operations as callable on the strength of a verdict the probe then revises.
    if args.probe_functions:
        step_probe_functions(http, asm, base_url, operations)
    else:
        print("\n[13/14] Function probe ... SKIPPED (pass --probe-functions to enable)")
        print("        Actions are assessed from the privilege model either way; Functions "
              "stay UNDETERMINED without it.")

    if auth_rows and "implementation" in enabled_checks:
        step_operation_implementation(http, asm, base_url,
                                      asm.inventory.get("operation_authorization") or auth_rows)
    elif "implementation" not in enabled_checks:
        asm.add("SURF-004", ST_SKIPPED, "The implementation trace was deselected.")

    # --- alternate surface -----------------------------------------------
    if args.legacy_endpoints:
        step_legacy_endpoints(http, asm, base_url)
    else:
        print("\n[14/14] Legacy endpoints ... SKIPPED (pass --legacy-endpoints to enable)")
        asm.add("DISC-005", ST_SKIPPED, "Legacy endpoint probing was not requested "
                                        "(--legacy-endpoints).")

    if args.discovery:
        step_discovery(http, asm, base_url)
    else:
        asm.add("DISC-004", ST_SKIPPED, "Deployment discovery was not requested (--discovery).")

    if args.anon_baseline:
        step_anon_baseline(asm, base_url, args.proxy, args.verify_ssl, allowed_hosts)
    else:
        asm.add("CFG-001", ST_SKIPPED,
                "The anonymous baseline was not requested (--anon-baseline). Without it, this "
                "assessment cannot state whether any endpoint is reachable without credentials.")

    # --- consolidate ------------------------------------------------------
    consolidate_secrets(asm, base_url)

    if http.throttled and not any(r["check"] == "CFG-002" for r in asm.results):
        asm.add("CFG-002", ST_THROTTLED,
                "%d request(s) were throttled after the retry budget was exhausted."
                % len(http.throttled), affected=http.throttled[:40])

    # --- outputs ----------------------------------------------------------
    asm.http_log = http.log
    asm.request_count = http.request_count
    asm.example_requests = ""
    elapsed = (datetime.now(timezone.utc) - asm.started).total_seconds()
    asm.duration_text = ("%d min %d sec" % (elapsed // 60, elapsed % 60) if elapsed >= 60
                         else "%d sec" % elapsed)

    if args.request_skeletons:
        print("\n[*] Generating request skeletons ...")
        path = generate_example_requests(asm, base_url, custom_entities, operations)
        print("[*] Written to %s" % path)
        print("[*] Also wrote requests.http (REST Client) and burp_urls.txt (URL list)")
        if args.warm_proxy:
            step_warm_proxy(http, asm, base_url)

    write_json(http.log, os.path.join(out_dir, "request_log.json"))
    write_csv([{"ts": e.get("ts"), "status": e.get("status"), "elapsed": e.get("elapsed"),
                "bytes": e.get("bytes"), "url": e.get("url"), "error": e.get("error")}
               for e in http.log],
              os.path.join(out_dir, "request_log.csv"),
              ["ts", "status", "elapsed", "bytes", "url", "error"])

    summary = {
        "tool": TOOL_NAME, "version": TOOL_VERSION, "base_url": base_url,
        "started": asm.started.isoformat(), "duration_seconds": round(elapsed, 1),
        "requests": http.request_count, "identity": asm.identity,
        "checks_enabled": sorted(enabled_checks),
        "checks_skipped": sorted(c for c in CHECK_IDS if c not in enabled_checks),
        "risk_posture": asm.risk_posture()[0],
        "severity_counts": dict(asm.severity_counts()),
        "results": [{k: v for k, v in r.items() if k != "evidence"} for r in asm.results],
        "secret_observations": len(asm.secrets),
    }
    write_json(summary, os.path.join(out_dir, "assessment_summary.json"))
    write_csv([{"Check": r["check"], "Title": r["title"], "Status": r["status"],
                "Severity": r["severity"], "Category": r["category"], "Detail": r["detail"]}
               for r in asm.results],
              os.path.join(out_dir, "results.csv"),
              ["Check", "Title", "Status", "Severity", "Category", "Detail"])

    print_summary(asm)

    if args.html:
        print("\n[*] Generating HTML assessment report ...")
        path = generate_html_report(asm, base_url, args)
        print("[*] Report: %s" % path)
        print("[*] Markdown findings: %s" % os.path.join(out_dir, "findings.md"))

    print("\n[*] Done. %d request(s) in %s. All output in %s/"
          % (http.request_count, asm.duration_text, out_dir))


if __name__ == "__main__":
    main()
