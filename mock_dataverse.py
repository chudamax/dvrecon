#!/usr/bin/env python3
"""Minimal mock Dataverse endpoint for exercising the assessment tool locally.

Deliberately misconfigured: several sensitive tables are readable, a web
resource and a report definition carry planted credentials, impersonation
succeeds, and an environment variable holds a plaintext secret. This gives the
report generator a realistic mix of findings, passes and gaps to render.
"""
import base64
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote

ORG = "/MOCKCRM"
API = ORG + "/api/data/v9.1"

PORT = 8099          # overwritten in __main__; nextLink must be absolute


def api_root():
    return "http://127.0.0.1:%d%s" % (PORT, API)


ME = "11111111-1111-1111-1111-111111111111"
VICTIM = "22222222-2222-2222-2222-222222222222"

USERS = [
    {"fullname": "Assessment Account", "domainname": "CONTOSO\\svc_assess",
     "internalemailaddress": "svc_assess@contoso.com", "systemuserid": ME,
     "isdisabled": False, "_businessunitid_value": "bu-1"},
    {"fullname": "Dana Admin", "domainname": "CONTOSO\\dadmin",
     "internalemailaddress": "dadmin@contoso.com", "systemuserid": VICTIM,
     "isdisabled": False, "_businessunitid_value": "bu-1"},
    {"fullname": "Ravi Sales", "domainname": "CONTOSO\\rsales",
     "internalemailaddress": "rsales@contoso.com",
     "systemuserid": "33333333-3333-3333-3333-333333333333",
     "isdisabled": False, "_businessunitid_value": "bu-2"},
]

ENTITIES = [
    {"LogicalName": "account", "DisplayName": {"LocalizedLabels": [{"Label": "Account"}]},
     "IsCustomEntity": False, "EntitySetName": "accounts", "ObjectTypeCode": 1,
     "IsAuditEnabled": {"Value": True}, "IsPrivate": False},
    {"LogicalName": "contact", "DisplayName": {"LocalizedLabels": [{"Label": "Contact"}]},
     "IsCustomEntity": False, "EntitySetName": "contacts", "ObjectTypeCode": 2,
     "IsAuditEnabled": {"Value": True}, "IsPrivate": False},
    {"LogicalName": "contoso_integrationconfig",
     "DisplayName": {"LocalizedLabels": [{"Label": "Integration Config"}]},
     "IsCustomEntity": True, "EntitySetName": "contoso_integrationconfigs",
     "ObjectTypeCode": 10325, "IsAuditEnabled": {"Value": False}, "IsPrivate": False},
    {"LogicalName": "contoso_customerdossier",
     "DisplayName": {"LocalizedLabels": [{"Label": "Customer Dossier"}]},
     "IsCustomEntity": True, "EntitySetName": "contoso_customerdossiers",
     "ObjectTypeCode": 10331, "IsAuditEnabled": {"Value": False}, "IsPrivate": False},
    {"LogicalName": "contoso_paymentmandate",
     "DisplayName": {"LocalizedLabels": [{"Label": "Payment Mandate"}]},
     "IsCustomEntity": True, "EntitySetName": "contoso_paymentmandates",
     "ObjectTypeCode": 10342, "IsAuditEnabled": {"Value": True}, "IsPrivate": False},
    {"LogicalName": "contoso_globalconfiguration",
     "DisplayName": {"LocalizedLabels": [{"Label": "Global Configuration"}]},
     "IsCustomEntity": True, "EntitySetName": "contoso_globalconfigurations",
     "ObjectTypeCode": 10360, "IsAuditEnabled": {"Value": False}, "IsPrivate": False},
    # A table the platform will not serve as a collection. Real environments
    # have several; they must be reported as a definitive answer about the
    # table, not as an error that looks like a coverage gap.
    {"LogicalName": "contoso_auditpartition",
     "DisplayName": {"LocalizedLabels": [{"Label": "Audit Partition"}]},
     "IsCustomEntity": True, "EntitySetName": "contoso_auditpartitions",
     "ObjectTypeCode": 10355, "IsAuditEnabled": {"Value": False}, "IsPrivate": False},
]

# EntitySets that answer 400 with the platform's "no collection read" wording.
NO_LIST_READ = {"contoso_auditpartitions"}

ATTRS = {
    "contoso_globalconfiguration": [
        {"LogicalName": "contoso_key", "AttributeType": "String", "IsCustomAttribute": True},
        {"LogicalName": "contoso_value", "AttributeType": "String", "IsCustomAttribute": True},
        {"LogicalName": "contoso_description", "AttributeType": "Memo",
         "IsCustomAttribute": True},
    ],
    "contoso_integrationconfig": [
        {"LogicalName": "contoso_name", "AttributeType": "String", "IsCustomAttribute": True},
        {"LogicalName": "contoso_configdata", "AttributeType": "Memo", "IsCustomAttribute": True},
        {"LogicalName": "contoso_apikey", "AttributeType": "String", "IsCustomAttribute": True},
    ],
    "contoso_customerdossier": [
        {"LogicalName": "contoso_name", "AttributeType": "String", "IsCustomAttribute": True},
        {"LogicalName": "contoso_attachment", "AttributeType": "File", "IsCustomAttribute": True},
    ],
    "contoso_paymentmandate": [
        {"LogicalName": "contoso_name", "AttributeType": "String", "IsCustomAttribute": True},
        {"LogicalName": "contoso_bankaccount", "AttributeType": "String", "IsCustomAttribute": True},
    ],
}

METADATA_XML = """<?xml version="1.0" encoding="utf-8"?>
<edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx">
 <edmx:DataServices>
  <Schema Namespace="Microsoft.Dynamics.CRM" xmlns="http://docs.oasis-open.org/odata/ns/edm">
   <Function Name="WhoAmI"><ReturnType Type="mscrm.WhoAmIResponse"/></Function>
   <Function Name="RetrieveTotalRecordCount">
     <Parameter Name="EntityNames" Type="Collection(Edm.String)"/>
     <ReturnType Type="mscrm.RetrieveTotalRecordCountResponse"/>
   </Function>
   <Function Name="contoso_GetIntegrationSettings">
     <ReturnType Type="mscrm.contoso_GetIntegrationSettingsResponse"/>
   </Function>
   <Function Name="contoso_LookupDossier">
     <Parameter Name="DossierNumber" Type="Edm.String"/>
     <ReturnType Type="Edm.String"/>
   </Function>
   <Action Name="contoso_ApproveMandate" IsBound="true">
     <Parameter Name="entity" Type="mscrm.contoso_paymentmandate"/>
     <Parameter Name="Comment" Type="Edm.String"/>
   </Action>
   <Action Name="contoso_ResetCustomerPortalPassword">
     <Parameter Name="ContactId" Type="Edm.Guid"/>
     <Parameter Name="NotifyUser" Type="Edm.Boolean"/>
   </Action>
   <Action Name="WinOpportunity">
     <Parameter Name="Status" Type="Edm.Int32"/>
   </Action>
  </Schema>
 </edmx:DataServices>
</edmx:Edmx>
"""

WEBRESOURCE_JS = """
// app_integration.js -- customer portal bridge
var APP = APP || {};
APP.config = {
  apiBase: "https://int-gateway.contoso-internal.local/api/v2",
  subscriptionKey: "a7F2kQ9xLm4ZpR8vTnB3cYd6WgJ5hS1e",
  reportingEndpoint: "https://ssrs01.corp.contoso.local/ReportServer"
};
APP.auth = function () {
  return { Authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmNfaW50ZWdyYXRpb24iLCJyb2xlIjoiYWRtaW4ifQ.9FxQ2mNbVrT7kLpYwZc4HjG8dSaE3RuI1oKvXnB5tQw" };
};
APP.legacyPassword = "Summer2024!Contoso";
"""

REPORT_RDL = """<?xml version="1.0" encoding="utf-8"?>
<Report xmlns="http://schemas.microsoft.com/sqlserver/reporting/2008/01/reportdefinition">
  <DataSources>
    <DataSource Name="CRM">
      <ConnectionProperties>
        <DataProvider>SQL</DataProvider>
        <ConnectString>Data Source=SQLCRM01.corp.contoso.local;Initial Catalog=MOCKCRM_MSCRM;User ID=crm_reporting;Password=R3p0rt!ng#2024</ConnectString>
      </ConnectionProperties>
    </DataSource>
  </DataSources>
  <DataSets>
    <DataSet Name="Mandates">
      <Query><CommandText>SELECT m.contoso_name, m.contoso_bankaccount, c.emailaddress1 FROM contoso_paymentmandate m JOIN ContactBase c ON c.ContactId = m.contoso_contactid</CommandText></Query>
    </DataSet>
  </DataSets>
</Report>
"""


def b64(s):
    return base64.b64encode(s.encode()).decode()


def dossier_page(query):
    """
    A table larger than dv_entities_check.py's default --max-rows cap, served in
    two pages. Exercises @odata.nextLink following and partial-coverage
    reporting with a run rather than by inspection.
    """
    if "skiptoken=page2" in (query or ""):
        return 200, {"@odata.count": 2500,
                     "value": [{"contoso_customerdossierid": "cd-%d" % i,
                                "contoso_name": "Dossier %d" % (11221 + i)}
                               for i in range(1, 1301)]}
    return 200, {
        "@odata.count": 2500,
        "value": [{"contoso_customerdossierid": "cd-%d" % i,
                   "contoso_name": "Dossier %d" % (10021 + i)} for i in range(1, 1201)],
        "@odata.nextLink": "%s/contoso_customerdossiers?$skiptoken=page2" % api_root()}


# A stand-in for a compiled plug-in assembly: a real PE/MZ header followed by
# the kind of strings a .NET assembly carries, including a credential compiled
# into the source. Enough to exercise export and string scanning end to end.
FAKE_ASSEMBLY = (
    b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
    + b"\x00" * 48
    + b"PE\x00\x00\x4c\x01\x03\x00"
    + b"\x00" * 32
    + "\x00".join("Contoso.Crm.Plugins.MandateSync").encode()
    + b"\x00\x00"
    + b"CreateOrganizationService\x00"
    + b"https://int-gateway.contoso-internal.local/api/v2\x00"
    + b"Server=SQLCRM01.corp.contoso.local;Initial Catalog=gw;"
      b"User ID=gw_writer;Password=Gw!2024#Prod;\x00"
    + b"AKIAIOSFODNN7EXAMPLE\x00"
    + b"\x00" * 64
)


# path -> (status, body). Anything not listed returns 403, mimicking a
# correctly-restricted table.
def collection(rows):
    return 200, {"value": rows}


ROUTES = {
    "": lambda q: (200, {"value": [{"name": e["EntitySetName"], "url": e["EntitySetName"]}
                                   for e in ENTITIES] +
                                  [{"name": n, "url": n} for n in
                                   ("systemusers", "roles", "privileges", "annotations",
                                    "webresourceset", "reports", "plugintracelogs")]}),
    "EntityDefinitions": lambda q: collection(ENTITIES),
    "systemusers": lambda q: collection(USERS),
    "roles": lambda q: collection([
        {"name": "System Administrator", "roleid": "r-1", "_businessunitid_value": "bu-1"},
        {"name": "Integration Service", "roleid": "r-2", "_businessunitid_value": "bu-1"},
        {"name": "Salesperson", "roleid": "r-3", "_businessunitid_value": "bu-2"},
        {"name": "Salesperson", "roleid": "r-4", "_businessunitid_value": "bu-3"}]),
    "privileges": lambda q: collection([
        {"name": "prvReadAccount", "privilegeid": "p-1", "accessright": 1},
        {"name": "prvActOnBehalfOfAnotherUser", "privilegeid": "p-2", "accessright": 1},
        # matching name only -- roleprivileges stays in DENIED below (an existing,
        # separate misconfig-exposure test), so dv_access_check.py's handling of that
        # denial is what this row exercises.
        {"name": "prvReadcontoso_paymentmandate", "privilegeid": "p-11"}]),
    "publishers": lambda q: collection([
        {"uniquename": "contosoltd", "customizationprefix": "contoso"}]),
    "workflows": lambda q: collection([
        {"uniquename": "contoso_ApproveMandate", "name": "Approve Mandate", "category": 3,
         "statecode": 1, "type": 1, "workflowid": "wf-1",
         "primaryentity": "contoso_paymentmandate",
         "xaml": "<Workflow><Step Activity=\"Contoso.Crm.Plugins.DossierExpiryCheck\" /></Workflow>"},
        {"uniquename": "contoso_NightlySync", "name": "Nightly Sync to Gateway", "category": 5,
         "statecode": 1, "type": 1, "workflowid": "wf-2",
         "primaryentity": "contoso_paymentmandate"}]),
    # A cloud flow definition with a credential inline in an HTTP action header.
    "workflows(wf-2)": lambda q: (200, {
        "workflowid": "wf-2", "name": "Nightly Sync to Gateway",
        "clientdata": json.dumps({"properties": {"definition": {"actions": {
            "HTTP_Post_Mandates": {"type": "Http", "inputs": {
                "method": "POST",
                "uri": "https://int-gateway.contoso-internal.local/api/v2/mandates",
                "headers": {"Authorization": "Basic c3ZjX2dhdGV3YXk6R3chMjAyNCNQcm9k",
                            "x-api-key": "a7F2kQ9xLm4ZpR8vTnB3cYd6WgJ5hS1e"}}}}}}})}),
    "customapis": lambda q: collection([
        {"uniquename": "contoso_ResetCustomerPortalPassword", "name": "Reset Portal Password",
         "isfunction": False, "executeprivilegename": None, "bindingtype": 0,
         "boundentitylogicalname": None, "isprivate": False,
         "customapiid": "capi-1", "_plugintypeid_value": "pt-1", "ismanaged": False},
        {"uniquename": "contoso_GetIntegrationSettings", "name": "Get Integration Settings",
         "isfunction": True, "executeprivilegename": "prvReadcontoso_integrationconfig",
         "bindingtype": 0, "boundentitylogicalname": None, "isprivate": False,
         "customapiid": "capi-2", "_plugintypeid_value": "pt-1", "ismanaged": False},
        {"uniquename": "contoso_LookupDossier", "name": "Lookup Dossier",
         "isfunction": True, "executeprivilegename": "prvContosoLookupDossier",
         "bindingtype": 0, "boundentitylogicalname": None, "isprivate": False,
         "customapiid": "capi-3", "ismanaged": False}]),  # no _plugintypeid_value: tests the
                                      # "Custom API declares no implementing type" path

    # --- plug-in registration chain: operation -> C# -> assembly ---
    "sdkmessages": lambda q: collection([
        {"name": "contoso_GetIntegrationSettings", "sdkmessageid": "msg-1"},
        {"name": "contoso_ResetCustomerPortalPassword", "sdkmessageid": "msg-2"},
        {"name": "Update", "sdkmessageid": "msg-3"}]),
    # sdkmessagefilters is in DENIED below (an existing misconfig-exposure test), so it is
    # never actually served; dv_assemblies_map.py's "entity name unresolved" fallback is
    # exercised by that denial rather than by rows here.
    "sdkmessageprocessingsteps": lambda q: collection([
        {"sdkmessageprocessingstepid": "step-1",
         "name": "contoso_GetIntegrationSettings step", "stage": 30, "mode": 0, "rank": 1,
         "statecode": 0, "configuration": "{\"gatewayKey\":\"a7F2kQ9xLm4ZpR8vTnB3cYd6WgJ5hS1e\"}",
         "_sdkmessageid_value": "msg-1", "_sdkmessagefilterid_value": "filt-1",
         "_plugintypeid_value": "pt-1", "impersonatinguserid": None},
        {"sdkmessageprocessingstepid": "step-2",
         "name": "contoso_ResetCustomerPortalPassword step", "stage": 30, "mode": 0, "rank": 1,
         "statecode": 0, "configuration": "", "_sdkmessageid_value": "msg-2",
         "_sdkmessagefilterid_value": "filt-2", "_plugintypeid_value": "pt-1",
         "impersonatinguserid": VICTIM},
        # a plain CRUD trigger on the mandate table, unrelated to either Custom API
        {"sdkmessageprocessingstepid": "step-3", "name": "Mandate validation on Update",
         "stage": 20, "mode": 0, "rank": 1, "statecode": 0, "configuration": "",
         "_sdkmessageid_value": "msg-3", "_sdkmessagefilterid_value": "filt-3",
         "_plugintypeid_value": "pt-1", "impersonatinguserid": None}]),
    "sdkmessageprocessingstepimages": lambda q: collection([
        {"sdkmessageprocessingstepimageid": "img-1", "imagetype": 0,
         "entityalias": "PreMandate", "_sdkmessageprocessingstepid_value": "step-3"},
        {"sdkmessageprocessingstepimageid": "img-2", "imagetype": 1,
         "entityalias": "PostMandate", "_sdkmessageprocessingstepid_value": "step-3"}]),
    "plugintypes": lambda q: collection([
        {"plugintypeid": "pt-1", "typename": "Contoso.Crm.Plugins.MandateSync",
         "friendlyname": "Mandate Sync", "assemblyname": "Contoso.Crm.Plugins",
         "version": "1.4.0.0", "_pluginassemblyid_value": "pa-1", "isworkflowactivity": False,
         "ismanaged": False},
        # a classic-workflow activity, same assembly, referenced from wf-1's xaml below
        {"plugintypeid": "pt-2", "typename": "Contoso.Crm.Plugins.DossierExpiryCheck",
         "friendlyname": "Dossier Expiry Check", "assemblyname": "Contoso.Crm.Plugins",
         "version": "1.4.0.0", "_pluginassemblyid_value": "pa-1", "isworkflowactivity": True,
         "ismanaged": False},
        # registered against nothing this script enumerates: dead code or missed step type
        {"plugintypeid": "pt-3", "typename": "Contoso.Crm.Legacy.UnusedHandler",
         "friendlyname": "Unused Handler", "assemblyname": "Contoso.Crm.Legacy",
         "version": "0.9.0", "_pluginassemblyid_value": "pa-2", "isworkflowactivity": False,
         "ismanaged": True}]),

    # --- deliberately exposed sensitive tables ---
    "secureconfigurations": lambda q: collection([
        {"secureconfigid": "sc-1",
         "secureconfig": "<Settings><Endpoint>https://int-gateway.contoso-internal.local</Endpoint>"
                         "<User>svc_gateway</User><Password>Gw!2024#Prod</Password></Settings>"}]),
    "plugintracelogs": lambda q: collection([
        {"plugintracelogid": "tl-1", "typename": "Contoso.Crm.Plugins.MandateSync",
         "primaryentity": "contoso_paymentmandate", "createdon": "2026-12-01T02:14:00Z",
         "messageblock": "POST https://int-gateway.contoso-internal.local/api/v2/mandates\n"
                         "Authorization: Basic c3ZjX2dhdGV3YXk6R3chMjAyNCNQcm9k\n"
                         "payload={\"iban\":\"GB29NWBK60161331926819\"}",
         "exceptiondetails": ""}]),
    "webresourceset": lambda q: collection([
        {"webresourceid": "wr-1", "name": "contoso_/js/integration.js",
         "displayname": "Integration bridge", "webresourcetype": 3,
         "content": b64(WEBRESOURCE_JS)}]),
    "reports": lambda q: collection([
        # custom, organisation-wide, owned by someone else, but writable by the account
        {"reportid": "rp-1", "name": "Mandate Reconciliation", "filename": "mandates.rdl",
         "bodybinary": b64(REPORT_RDL), "bodytext": None, "reporttypecode": 1,
         "ismanaged": False, "iscustomreport": True, "ispersonal": False,
         "isscheduledreport": False, "_ownerid_value": VICTIM,
         "createdon": "2025-03-02T09:00:00Z", "modifiedon": "2026-01-14T11:30:00Z"},
        # stock, managed, read-only
        {"reportid": "rp-2", "name": "Account Summary", "filename": "AccountSummary.rdl",
         "bodybinary": b64(REPORT_RDL), "bodytext": None, "reporttypecode": 1,
         "ismanaged": True, "iscustomreport": False, "ispersonal": False,
         "isscheduledreport": False, "_ownerid_value": "org-1",
         "createdon": "2020-01-01T00:00:00Z", "modifiedon": "2020-01-01T00:00:00Z"},
        # custom, personal, owned by the account itself
        {"reportid": "rp-3", "name": "My pipeline scratch", "filename": "scratch.rdl",
         "bodybinary": b64(REPORT_RDL), "bodytext": None, "reporttypecode": 1,
         "ismanaged": False, "iscustomreport": True, "ispersonal": True,
         "isscheduledreport": True, "_ownerid_value": ME,
         "createdon": "2026-02-01T08:00:00Z", "modifiedon": "2026-02-01T08:00:00Z"},
        # a link: no RDL body at all, must still be inventoried
        {"reportid": "rp-4", "name": "Partner dashboard (link)", "filename": None,
         "bodybinary": None, "bodytext": None, "reporttypecode": 4,
         "ismanaged": False, "iscustomreport": True, "ispersonal": False,
         "isscheduledreport": False, "_ownerid_value": VICTIM,
         "createdon": "2025-06-01T00:00:00Z", "modifiedon": "2025-06-01T00:00:00Z"}]),
    "reportvisibilities": lambda q: collection([
        {"_reportid_value": "rp-1", "visibilitycode": 1},
        {"_reportid_value": "rp-1", "visibilitycode": 2},
        {"_reportid_value": "rp-2", "visibilitycode": 1}]),
    "reportcategories": lambda q: collection([
        {"_reportid_value": "rp-1", "categorycode": 4},
        {"_reportid_value": "rp-2", "categorycode": 1}]),
    "reportentities": lambda q: collection([
        {"_reportid_value": "rp-1", "objecttypecode": "contoso_paymentmandate"}]),
    "annotations": lambda q: collection([
        {"annotationid": "an-1", "filename": "payroll_export_2026.xlsx",
         "mimetype": "application/vnd.ms-excel", "subject": "Q3 payroll",
         "filesize": 48213, "isdocument": True}]),
    "environmentvariabledefinitions": lambda q: collection([
        {"schemaname": "contoso_GatewayApiKey", "displayname": "Gateway API key", "type": 100000000,
         "defaultvalue": "a7F2kQ9xLm4ZpR8vTnB3cYd6WgJ5hS1e"},
        {"schemaname": "contoso_GatewayBaseUrl", "displayname": "Gateway base URL",
         "type": 100000000, "defaultvalue": "https://int-gateway.contoso-internal.local"}]),
    "environmentvariablevalues": lambda q: collection([
        {"schemaname": "contoso_GatewayApiKey",
         "value": "AKIAIOSFODNN7EXAMPLE"}]),

    # Readable compiled code: the single highest-value source-recovery finding.
    "pluginassemblies(pa-1)": lambda q: (200, (
        {"pluginassemblyid": "pa-1", "content": base64.b64encode(FAKE_ASSEMBLY).decode()}
        if "content" in (q or "") else
        {"pluginassemblyid": "pa-1", "name": "Contoso.Crm.Plugins", "version": "1.4.0.0",
         "isolationmode": 2, "publickeytoken": "a1b2c3d4e5f60718", "sourcetype": 0,
         "description": "Integration plug-ins"})),
    "pluginassemblies": lambda q: collection([
        {"pluginassemblyid": "pa-1", "name": "Contoso.Crm.Plugins", "version": "1.4.0.0",
         "isolationmode": 2, "publickeytoken": "a1b2c3d4e5f60718", "sourcetype": 0,
         "ismanaged": False},
        # arrived in a managed (third-party/ISV) solution -- excluded by --custom-only
        {"pluginassemblyid": "pa-2", "name": "Contoso.Crm.Legacy", "version": "0.9.0",
         "isolationmode": 1, "publickeytoken": "", "sourcetype": 0, "ismanaged": True}]),
    "pluginassemblies(pa-2)": lambda q: (200, {"pluginassemblyid": "pa-2",
        "name": "Contoso.Crm.Legacy", "version": "0.9.0", "isolationmode": 1,
        "publickeytoken": "", "sourcetype": 0}),

    # --- custom table data ---
    "contoso_globalconfigurations": lambda q: collection([
        {"contoso_globalconfigurationid": "gc-1",
         "contoso_key": "Portal.SessionTimeoutSeconds",
         "contoso_value": "3600",
         "contoso_description": "How long a portal session lasts"},
        {"contoso_globalconfigurationid": "gc-2",
         "contoso_key": "KafkaService.PasswordConsumer",
         "contoso_value": "Kf!consumer#2024",
         "contoso_description": "Kafka consumer password"},
        {"contoso_globalconfigurationid": "gc-3",
         "contoso_key": "Gateway.ApiKey",
         "contoso_value": "9f2b7c41e8d04a6fb35c9e1d7a2048bc",
         "contoso_description": "Integration gateway key"},
        {"contoso_globalconfigurationid": "gc-4",
         "contoso_key": "Help.PasswordPolicyText",
         "contoso_value": "Users must reset their password every 90 days",
         "contoso_description": "Shown on the portal login page"}]),
    "contoso_integrationconfigs": lambda q: collection([
        {"contoso_integrationconfigid": "ic-1", "contoso_name": "Gateway",
         "contoso_apikey": "a7F2kQ9xLm4ZpR8vTnB3cYd6WgJ5hS1e",
         "contoso_configdata": "<cfg><host>int-gateway.contoso-internal.local</host>"
                           "<connectionString>Server=SQLCRM01;Database=gw;User Id=gw;"
                           "Password=Gw!2024#Prod;</connectionString></cfg>"}]),
    # A table bigger than the default --max-rows cap, so partial-coverage
    # reporting is exercised by a run rather than only by inspection. One row in
    # the first page carries a credential, the rest are filler.
    "contoso_customerdossiers": lambda q: dossier_page(q),

    # --- Functions ---
    "contoso_GetIntegrationSettings()": lambda q: (200, {
        "@odata.context": "#mock", "settings": {
            "endpoint": "https://int-gateway.contoso-internal.local/api/v2",
            "credentials": {"user": "svc_gateway", "password": "Gw!2024#Prod"}}}),
}

DENIED = {"audits", "roleprivileges", "customapiprivileges", "sdkmessagefilters",
          "fieldsecurityprofiles", "fieldpermissions", "mailboxes", "savedqueries",
          "userqueries", "connectionreferences", "organizations",
          "activitymimeattachments", "contoso_paymentmandates"}
NOT_FOUND = {"adx_websites", "adx_entitypermissions", "adx_webroles", "adx_sitesettings"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, payload, ctype="application/json"):
        body = (payload if isinstance(payload, (bytes, str))
                else json.dumps(payload)).encode() if not isinstance(payload, bytes) else payload
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path.rstrip("/") == ORG + "/XRMServices/2011/Organization.svc".rstrip("/"):
            return self._send(400, "<s:Fault/>", "application/xml")
        if "/XRMServices/2011/Discovery.svc" in path:
            return self._send(401, {"error": {"message": "Unauthorized"}})
        if "/api/discovery/" in path:
            return self._send(200, {"value": [
                {"UniqueName": "MOCKCRM", "FriendlyName": "Mock Production",
                 "Url": "https://localhost/MOCKCRM"},
                {"UniqueName": "MOCKCRM_UAT", "FriendlyName": "Mock UAT (prod copy)",
                 "Url": "https://localhost/MOCKCRM_UAT"}]})

        if not path.startswith(API):
            return self._send(404, {"error": {"message": "Not found"}})

        rest = path[len(API):].lstrip("/")

        if rest == "$metadata":
            return self._send(200, METADATA_XML, "application/xml")

        if rest.startswith("WhoAmI"):
            caller = (self.headers.get("MSCRMCallerID")
                      or self.headers.get("CallerObjectId"))
            uid = caller if caller else ME
            return self._send(200, {"@odata.context": "#mock", "UserId": uid,
                                    "BusinessUnitId": "bu-1",
                                    "OrganizationId": "99999999-9999-9999-9999-999999999999"})

        m = re.match(r"EntityDefinitions\(LogicalName='([^']+)'\)/Attributes", rest)
        if m:
            return self._send(200, {"value": ATTRS.get(m.group(1), [])})

        m = re.match(r"EntityDefinitions\(LogicalName='([^']+)'\)/ManyToOneRelationships", rest)
        if m:
            if m.group(1) == "contoso_paymentmandate":
                return self._send(200, {"value": [
                    {"ReferencingEntity": "contoso_customerdossier",
                     "ReferencingEntityNavigationPropertyName": "contoso_mandate_dossier",
                     "ReferencedEntity": "contoso_paymentmandate"}]})
            return self._send(200, {"value": []})

        m = re.match(r"systemusers\([^)]+\)/Microsoft\.Dynamics\.CRM\.RetrievePrincipalAccess", rest)
        if m:
            q = unquote(parsed.query)
            rights = {"rp-1": "ReadAccess, WriteAccess, ShareAccess",
                      "rp-2": "ReadAccess",
                      "rp-3": "ReadAccess, WriteAccess, DeleteAccess, ShareAccess, AssignAccess"}
            for rid, r in rights.items():
                if "reports(%s)" % rid in q:
                    return self._send(200, {"AccessRights": r})
            return self._send(403, {"error": {"message": "Principal user is missing prvRead privilege"}})

        m = re.match(r"systemusers\(([^)]+)\)$", rest)
        if m:
            for u in USERS:
                if u["systemuserid"] == m.group(1):
                    return self._send(200, u)
            return self._send(404, {"error": {"message": "Not found"}})

        if re.match(r"systemusers\([^)]+\)/systemuserroles_association", rest):
            return self._send(200, {"value": [{"name": "Integration Service", "roleid": "r-2"}]})

        # Reverse direction (dv_access_check.py): given a ROLE, who holds it.
        m = re.match(r"roles\(([^)]+)\)/Microsoft\.Dynamics\.CRM\.RetrieveRolePrivilegesRole\(\)",
                    rest)
        if m:
            grants = {
                "r-1": [{"PrivilegeId": "p-11", "PrivilegeName": "prvReadcontoso_paymentmandate",
                        "Depth": 8}],
                "r-2": [{"PrivilegeId": "p-11", "PrivilegeName": "prvReadcontoso_paymentmandate",
                        "Depth": 2}],
                "r-3": [{"PrivilegeId": "p-11", "PrivilegeName": "prvReadcontoso_paymentmandate",
                        "Depth": 1}],
            }
            return self._send(200, {"RolePrivileges": grants.get(m.group(1), [])})

        m = re.match(r"roles\(([^)]+)\)/systemuserroles_association", rest)
        if m:
            direct = {"r-1": [{"fullname": "Dana Admin", "domainname": "CONTOSO\\dadmin",
                               "systemuserid": VICTIM}], "r-2": [], "r-3": [],
                      "r-4": [{"fullname": "Sam Sales", "domainname": "CONTOSO\\ssales",
                               "systemuserid": "u-sales-bu3"}]}
            return self._send(200, {"value": direct.get(m.group(1), [])})
        m = re.match(r"roles\(([^)]+)\)/teamroles_association", rest)
        if m:
            teams = {"r-1": [], "r-2": [{"teamid": "team-1", "name": "Integration Services Team"}],
                     "r-3": [{"teamid": "team-1", "name": "Integration Services Team"}], "r-4": []}
            return self._send(200, {"value": teams.get(m.group(1), [])})
        m = re.match(r"teams\(([^)]+)\)/teammembership_association", rest)
        if m:
            members = {"team-1": [
                {"fullname": "Assessment Account", "domainname": "CONTOSO\\svc_assess",
                 "systemuserid": ME},
                {"fullname": "Dana Admin", "domainname": "CONTOSO\\dadmin",
                 "systemuserid": VICTIM}]}
            return self._send(200, {"value": members.get(m.group(1), [])})

        base = rest.split("?")[0].split("(")[0]

        # $expand traversal leak: expanding the dossier yields mandate data that
        # a direct read of contoso_paymentmandates denies.
        if base == "contoso_customerdossiers" and "expand=contoso_mandate_dossier" in (parsed.query or ""):
            return self._send(200, {"value": [
                {"contoso_customerdossierid": "cd-1", "contoso_name": "Dossier 10021",
                 "contoso_mandate_dossier": {"contoso_name": "Mandate 7781",
                                         "contoso_bankaccount": "GB29NWBK60161331926819"}}]})

        if base in NO_LIST_READ:
            return self._send(400, {"error": {"message":
                "The 'RetrieveMultiple' method does not support entities of type "
                "'contoso_auditpartition'."}})
        if base in NOT_FOUND:
            return self._send(404, {"error": {"message": "Resource not found for the segment"}})
        if base in DENIED:
            return self._send(403, {"error": {
                "message": "Principal user is missing prvRead privilege"}})

        key = rest.split("?")[0]
        handler = ROUTES.get(key) or ROUTES.get(base) or ROUTES.get(rest)
        if handler:
            status, payload = handler(parsed.query)
            return self._send(status, payload)

        if rest in ("", "/"):
            status, payload = ROUTES[""](parsed.query)
            return self._send(status, payload)

        return self._send(403, {"error": {"message": "Principal user is missing prvRead privilege"}})


if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    PORT = port
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
