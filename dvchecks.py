"""
Check catalogue for the Dataverse assessment tooling.

Every check carries the text a reader needs to understand it without already
knowing Dataverse: what was tested, why it matters, what an attacker gains and
how to fix it. Shared by dataverse_recon.py (full report) and the standalone
dv_*.py scripts, so a check id means the same thing in every output.
"""

from collections import OrderedDict

from dvcommon import API_VERSION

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
    # EntitySet name, not logical name: the logical name is plugintracelog but
    # the collection is plugintracelogs, and the singular form always 404s.
    {"set": "plugintracelogs", "label": "Plug-in Trace Logs", "check": "EXPO-004",
     "select": "typename,primaryentity,messageblock,exceptiondetails,createdon"},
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
