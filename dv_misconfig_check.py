#!/usr/bin/env python3
"""
dv_misconfig_check.py -- platform misconfiguration sweep (low-hanging fruit) READ-ONLY

Phase 3 of the methodology. A curated set of built-in tables and settings that
a normal business user should never be able to read. Each is one small $top GET,
so the whole sweep is cheap, and anything that comes back is a finding whose
cause is almost always a single over-broad security role granting
organisation-scoped read on something it never needed.

WHAT IT CHECKS, and why each matters

  CRITICAL
    secureconfigurations   the ONE mechanism the platform provides for storing
                           plug-in secrets. If it is readable, that mechanism
                           has failed.
    pluginassemblies       the content column is the compiled .NET assembly,
                           which decompiles to near-original source
    reports                bodybinary is RDL XML: data source connection
                           strings and the literal SQL the report runs

  HIGH
    plugintracelog         developer diagnostic output, routinely left on in
                           production, frequently containing request payloads
                           and authentication headers
    audits                 historical before/after values -- including of
                           columns now protected by field-level security
    annotation,            arbitrary user-uploaded files, whose contents are
    activitymimeattachment usually more sensitive than the record they hang off
    webresourceset         the organisation's custom JavaScript
    adx_entitypermission   Power Pages' second authorisation layer, and the
                           source of the most serious publicly reported Power
                           Pages incidents. A Global-scope permission on an
                           anonymous web role exposes an entire table to the
                           unauthenticated internet.

  MEDIUM / LOW
    roleprivileges, customapiprivileges, sdkmessageprocessingsteps, plugintypes,
    workflows, connectionreferences, canvasapps, connectors, mailboxes,
    fieldsecurityprofiles, savedqueries, userqueries, organizations

  PLUS two that a table sweep alone misses:
    Unsecure plug-in configuration -- the `configuration` column on the STEP
      record, readable by anyone who can read plug-in registration data. A lower
      bar than secure configuration and a well-known dumping ground for endpoint
      URLs, tenant ids and, through ordinary developer error, keys. An assessment
      that checks secureconfigurations and skips this is checking the hard
      target and ignoring the easy one.
    Environment variables -- correct when the variable is of type Secret and
      references Key Vault; a plaintext literal means that pattern was not
      followed. The telltale NAME is on the definition and the secret is on the
      value row, so the two have to be correlated.

  A 429 is reported as INCONCLUSIVE, never as a denial, and a table that is not
  present (404) is reported as absent rather than as a pass.

OUTPUT (in --out-dir)
  misconfig_findings.csv      one row per table: severity, access, rows, why
  misconfig_records.csv       the retrieved sample records, as evidence
  misconfig_secrets.csv       credential material found anywhere in the sweep
  portal_permissions.csv      every portal table permission, with its scope
  unsecure_plugin_config.csv  step configuration values and what was found
  environment_variables.csv   definitions and values, with detections

EXAMPLES
  python3 dv_misconfig_check.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_misconfig_check.py --base-url https://host/Org --cookie-file s.cookie --top 10
  python3 dv_misconfig_check.py --base-url https://host/Org --token "$TOKEN" --skip-portal
"""

import argparse

import dvchecks
from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word, api,
                      walk_for_secrets, record_id_of, scan_value, is_secret_field_name,
                      access_state, error_message, missing_privilege, cell, get_with_select,
                      CONFIDENCE_ORDER, emit_report, report_page, not_queryable,
                      unsupported_reason)

SCRIPT = "misconfig"

FINDING_COLUMNS = ["Severity", "Check", "Label", "EntitySet", "Access", "HTTPStatus",
                   "RowsReturned", "Observations", "MissingPrivilege", "Note"]
RECORD_COLUMNS = ["Severity", "EntitySet", "RecordId", "Record"]
SECRET_COLUMNS = ["Source", "Context", "RecordId", "Field", "Confidence", "Rule", "Evidence"]

# Global-scope portal permission option values. A Global scope bound to an
# anonymous web role is the specific failure worth escalating.
PORTAL_GLOBAL_SCOPES = {"756150000", "1", "global"}

# Tables not in the methodology's base list but worth the extra GET each.
EXTRA_TABLES = [
    {"set": "canvasapps", "label": "Canvas Apps", "check": "EXPO-018",
     "select": "name,displayname,connectionreferences"},
    {"set": "connectors", "label": "Custom Connectors", "check": "EXPO-019",
     "select": "name,displayname,connectorinternalid"},
    {"set": "teams", "label": "Teams", "check": "EXPO-011", "select": "name,teamid,teamtype"},
    {"set": "businessunits", "label": "Business Units", "check": "EXPO-011",
     "select": "name,businessunitid"},
    {"set": "solutions", "label": "Solutions", "check": "EXPO-011",
     "select": "uniquename,friendlyname,version,ismanaged"},
]


def probe(ctx, table, top):
    """One small GET. Returns (row, records, hits)."""
    path = "%s?$top=%d" % (table["set"], top)
    if table.get("select"):
        path += "&$select=%s" % table["select"]
    res = ctx.http.get(api(ctx.base_url, path), timeout=60)
    if res["status"] == 400 and not not_queryable(res):
        # A $select naming a column this version does not have fails the whole
        # request; retry bare so the table is not misreported as broken. A table
        # with no collection-level read is skipped here: retrying loses the
        # platform's explanation and the answer would not change.
        res = ctx.http.get(api(ctx.base_url, "%s?$top=%d" % (table["set"], top)), timeout=60)

    records = []
    if res["status"] == 200 and isinstance(res["body"], dict):
        records = res["body"].get("value", []) or []

    state = access_state(res)
    meta = dvchecks.CHECK_CATALOG.get(table["check"], {})
    hits = []
    for rec in records:
        hits.extend(walk_for_secrets(rec, table["set"], table["label"], record_id_of(rec)))

    row = {
        "Severity": meta.get("severity", "INFO"), "Check": table["check"],
        "Label": table["label"], "EntitySet": table["set"], "Access": state,
        "HTTPStatus": res["status"] if res["status"] is not None else "",
        "RowsReturned": len(records), "Observations": len(hits),
        "MissingPrivilege": missing_privilege(res) if state == "DENIED" else "",
        "Note": "" if state in ("ACCESSIBLE", "DENIED")
                else unsupported_reason(res) if state == "UNSUPPORTED"
                else (error_message(res) or status_word(res))[:200],
    }
    return row, records, hits


def sweep(ctx, tables, top, label):
    print("\n[*] %s -- %d table(s), $top=%d" % (label, len(tables), top))
    rows, records, hits = [], [], []
    for t in tables:
        row, recs, h = probe(ctx, t, top)
        rows.append(row)
        hits.extend(h)
        for rec in recs:
            records.append({"Severity": row["Severity"], "EntitySet": t["set"],
                            "RecordId": record_id_of(rec), "Record": cell(rec)})
        if row["Access"] == "ACCESSIBLE":
            word = "ACCESSIBLE (%d row(s))" % row["RowsReturned"]
        elif row["Access"] == "DENIED":
            word = "denied (expected)%s" % ((" -- %s" % row["MissingPrivilege"])
                                            if row["MissingPrivilege"] else "")
        elif row["Access"] == "NOT_FOUND":
            word = "not present in this environment"
        elif row["Access"] == "UNSUPPORTED":
            word = "no collection-level read for this table type"
        elif row["Access"] == "THROTTLED":
            word = "429 THROTTLED -- INCONCLUSIVE, not a denial"
        else:
            word = row["Note"][:50] or "error"
        marker = ("[!]" if row["Access"] == "ACCESSIBLE"
                  and row["Severity"] in ("CRITICAL", "HIGH") else "   ")
        print("    %s %-8s %-36s %s" % (marker, row["Severity"], t["label"][:36], word))
        if h:
            print("            %d credential observation(s) in the sample" % len(h))
    return rows, records, hits


def check_portal(ctx, top):
    """
    Portal permissions, and the specific failure worth escalating: a Global
    scope associated with a web role flagged as the anonymous role.
    """
    detect = ctx.http.get(api(ctx.base_url, "adx_websites?$top=1"), timeout=30)
    if detect["status"] == 404:
        print("\n[*] Power Pages -- no portal installed (adx_websites not present); skipped")
        return [], [], [], []

    rows, records, hits = sweep(ctx, dvchecks.PORTAL_TABLES, top, "Power Pages portal tables")

    perms, _ = get_with_select(
        ctx.http, ctx.base_url, "adx_entitypermissions",
        ["adx_entityname", "adx_scope", "adx_read", "adx_write", "adx_create", "adx_delete",
         "adx_name", "adx_entitypermissionid"], max_pages=5)
    roles, _ = get_with_select(
        ctx.http, ctx.base_url, "adx_webroles",
        ["adx_name", "adx_authenticatedusersrole", "adx_anonymoususersrole", "adx_webroleid"],
        max_pages=5)

    anon_roles = {r.get("adx_webroleid"): r.get("adx_name") for r in roles.get("rows", [])
                  if r.get("adx_anonymoususersrole")}
    perm_rows = []
    for p in perms.get("rows", []):
        scope = str(p.get("adx_scope", "")).lower()
        is_global = scope in PORTAL_GLOBAL_SCOPES or "global" in scope
        perm_rows.append({
            "Table": p.get("adx_entityname") or "", "Name": p.get("adx_name") or "",
            "Scope": p.get("adx_scope"), "GlobalScope": is_global,
            "Read": p.get("adx_read"), "Write": p.get("adx_write"),
            "Create": p.get("adx_create"), "Delete": p.get("adx_delete"),
            "PermissionId": p.get("adx_entitypermissionid") or "",
        })

    risky = [p for p in perm_rows if p["GlobalScope"] and p["Read"]]
    if risky:
        print("\n    [!] %d portal permission(s) grant Global-scope READ:" % len(risky))
        for p in risky[:15]:
            print("        %-40s scope=%s" % ((p["Table"] or p["Name"])[:40], p["Scope"]))
        if anon_roles:
            print("        %d anonymous web role(s) exist in this portal: %s"
                  % (len(anon_roles), ", ".join(n for n in anon_roles.values() if n)))
            print("        CONFIRM the web role association for each permission above. A")
            print("        Global-scope read bound to an anonymous role exposes the ENTIRE")
            print("        table to the unauthenticated internet.")
        else:
            print("        No anonymous web role was readable, so the association could not")
            print("        be confirmed from here -- check it in the portal configuration.")
    return rows, records, hits, perm_rows


def check_unsecure_config(ctx):
    """
    The `configuration` column on the plug-in STEP record: unsecure by design,
    readable by anyone who can read registration data, and a routine home for
    endpoint URLs and keys.
    """
    print("\n[*] Unsecure plug-in configuration (sdkmessageprocessingsteps.configuration)")
    res, _ = get_with_select(
        ctx.http, ctx.base_url, "sdkmessageprocessingsteps",
        ["name", "configuration", "stage", "mode", "statecode", "sdkmessageprocessingstepid"],
        max_pages=5)
    if res["status"] != 200:
        print("    %s" % status_word(res))
        return [], []

    rows, hits = [], []
    populated = 0
    for step in res.get("rows", []):
        cfg = step.get("configuration")
        if not cfg:
            continue
        populated += 1
        found = walk_for_secrets(cfg, "sdkmessageprocessingsteps",
                                 step.get("name") or "",
                                 step.get("sdkmessageprocessingstepid") or "")
        hits.extend(found)
        rows.append({"Step": step.get("name") or "", "Stage": step.get("stage"),
                     "Mode": step.get("mode"), "Observations": len(found),
                     "TopConfidence": (min((f["Confidence"] for f in found),
                                           key=lambda c: CONFIDENCE_ORDER.index(c)
                                           if c in CONFIDENCE_ORDER else 99) if found else ""),
                     "Configuration": cell(cfg, 4000)})
        if found:
            print("    [!] %-48s %d observation(s)" % ((step.get("name") or "")[:48], len(found)))

    print("    %d step(s) read, %d carry a configuration value, %d observation(s)"
          % (len(res.get("rows", [])), populated, len(hits)))
    return rows, hits


def check_environment_variables(ctx):
    """
    A plaintext literal in an environment variable means the Key Vault pattern
    was not followed. The telltale name is on the definition; the secret is on
    the value row, so the two must be correlated.
    """
    print("\n[*] Environment variables")
    defs, _ = get_with_select(ctx.http, ctx.base_url, "environmentvariabledefinitions",
                              ["schemaname", "displayname", "type", "defaultvalue",
                               "environmentvariabledefinitionid"], max_pages=5)
    vals, _ = get_with_select(ctx.http, ctx.base_url, "environmentvariablevalues",
                              ["schemaname", "value", "_environmentvariabledefinitionid_value"],
                              max_pages=5)
    if defs["status"] != 200 and vals["status"] != 200:
        print("    definitions: %s, values: %s" % (status_word(defs), status_word(vals)))
        return [], []

    def_rows = defs.get("rows", []) if defs["status"] == 200 else []
    val_rows = vals.get("rows", []) if vals["status"] == 200 else []
    print("    %d definition(s), %d value(s)" % (len(def_rows), len(val_rows)))

    # Type 100000001 is Secret: correct when it references Key Vault.
    by_schema = {d.get("schemaname"): d for d in def_rows if d.get("schemaname")}
    rows, hits = [], []
    for source, items, field in (("value", val_rows, "value"),
                                 ("defaultvalue", def_rows, "defaultvalue")):
        for item in items:
            name = item.get("schemaname") or ""
            value = item.get(field)
            if value in (None, "", []):
                continue
            found = scan_value(str(value))
            named = is_secret_field_name(name)
            definition = by_schema.get(name) or {}
            row = {"Variable": name, "Where": source,
                   "Type": definition.get("type", ""),
                   "Value": cell(value, 1000),
                   "Why": (found[0][1] if found else
                           "variable name matches a credential keyword" if named else ""),
                   "Detected": bool(found or named)}
            rows.append(row)
            if row["Detected"]:
                hits.append({"Source": "environmentvariable%ss" % source, "Context": name,
                             "RecordId": "", "Field": field,
                             "Confidence": found[0][0] if found else "name",
                             "Rule": row["Why"], "Evidence": cell(value, 400)})
                print("    [!] %-44s (%s): %s" % (name[:44], source, row["Why"][:40]))

    flagged = [r for r in rows if r["Detected"]]
    if not flagged:
        print("    No environment variable holds an apparent plaintext credential.")
    return rows, hits


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    c = ap.add_argument_group("checks")
    c.add_argument("--top", type=int, default=3, metavar="N",
                   help="Sample rows per table (default: 3). Evidence, not a full read.")
    c.add_argument("--extra-tables", action="store_true",
                   help="Also probe canvasapps, connectors, teams, businessunits, solutions")
    c.add_argument("--skip-portal", action="store_true", help="Skip Power Pages tables")
    c.add_argument("--skip-plugin-config", action="store_true",
                   help="Skip unsecure plug-in configuration")
    c.add_argument("--skip-env-vars", action="store_true", help="Skip environment variables")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse platform misconfiguration sweep")

    tables = list(dvchecks.SENSITIVE_TABLES)
    if args.extra_tables:
        tables += EXTRA_TABLES
    rows, records, hits = sweep(ctx, tables, args.top, "Sensitive platform tables")

    perm_rows = []
    if not args.skip_portal:
        p_rows, p_recs, p_hits, perm_rows = check_portal(ctx, max(args.top, 5))
        rows += p_rows
        records += p_recs
        hits += p_hits

    cfg_rows = []
    if not args.skip_plugin_config:
        cfg_rows, cfg_hits = check_unsecure_config(ctx)
        hits += cfg_hits

    env_rows = []
    if not args.skip_env_vars:
        env_rows, env_hits = check_environment_variables(ctx)
        hits += env_hits

    # ---- outputs ----------------------------------------------------------
    write_csv(rows, ctx.path("misconfig_findings.csv"), FINDING_COLUMNS)
    write_json(rows, ctx.path("misconfig_findings.json"))
    if records:
        write_csv(records, ctx.path("misconfig_records.csv"), RECORD_COLUMNS)
    if hits:
        write_csv([{k: cell(h.get(k)) for k in SECRET_COLUMNS} for h in hits],
                  ctx.path("misconfig_secrets.csv"), SECRET_COLUMNS)
    if perm_rows:
        write_csv(perm_rows, ctx.path("portal_permissions.csv"),
                  ["Table", "Name", "Scope", "GlobalScope", "Read", "Write", "Create",
                   "Delete", "PermissionId"])
    if cfg_rows:
        write_csv(cfg_rows, ctx.path("unsecure_plugin_config.csv"),
                  ["Step", "Stage", "Mode", "Observations", "TopConfidence", "Configuration"])
    if env_rows:
        write_csv(env_rows, ctx.path("environment_variables.csv"),
                  ["Variable", "Where", "Type", "Value", "Why", "Detected"])

    # ---- summary -----------------------------------------------------------
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    accessible = [r for r in rows if r["Access"] == "ACCESSIBLE"]
    throttled = [r for r in rows if r["Access"] == "THROTTLED"]
    absent = [r for r in rows if r["Access"] == "NOT_FOUND"]
    print("  Probed        %d" % len(rows))
    print("  ACCESSIBLE    %d" % len(accessible))
    print("  denied        %d" % sum(1 for r in rows if r["Access"] == "DENIED"))
    print("  not present   %d" % len(absent))
    unsupported = [r for r in rows if r["Access"] == "UNSUPPORTED"]
    if unsupported:
        print("  no list read  %d  (platform does not support RetrieveMultiple for these)"
              % len(unsupported))
    if throttled:
        print("  THROTTLED     %d  <- INCONCLUSIVE, re-run with --delay" % len(throttled))

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        group = [r for r in accessible if r["Severity"] == sev]
        if not group:
            continue
        print("\n  %s -- readable by the tested identity:" % sev)
        for r in group:
            print("      %-38s %-26s %d row(s)"
                  % (r["Label"][:38], "(%s)" % r["EntitySet"], r["RowsReturned"]))

    if hits:
        by_conf = {}
        for h in hits:
            by_conf[h["Confidence"]] = by_conf.get(h["Confidence"], 0) + 1
        print("\n  Credential observations: %d" % len(hits))
        for c in CONFIDENCE_ORDER:
            if by_conf.get(c):
                print("      %-9s %d" % (c, by_conf[c]))

    crit = [r for r in accessible if r["Severity"] == "CRITICAL"]
    if crit:
        print("\n  [!] %d CRITICAL table(s) are readable. The usual cause is a single"
              % len(crit))
        print("      over-broad security role granting organisation-scoped read. Identify the")
        print("      role rather than the table: one role explains several of these at once.")
    if not accessible:
        print("\n  Nothing in the sweep was readable -- these controls held for this identity.")

    print("\n  Remember the scoping rule: this result describes ONE identity. The same")
    print("  environment assessed as a low-privilege user, a portal-anonymous visitor and an")
    print("  administrator produces three unrelated reports.")

    @report_page("Platform misconfiguration", SCRIPT,
                 "Built-in tables and settings a normal business user should never be "
                 "able to read")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Tables probed", len(rows))
        rep.meta("Sample size", "$top=%d per table" % args.top)

        rep.kpi("Probed", len(rows))
        rep.kpi("Readable", len(accessible), tone="CRITICAL" if accessible else "PASS")
        rep.kpi("Denied", sum(1 for r in rows if r["Access"] == "DENIED"), tone="PASS")
        rep.kpi("Credentials", len(hits), tone="CRITICAL" if hits else None)
        if throttled:
            rep.kpi("Throttled", len(throttled), tone="MEDIUM")

        for sev in ("CRITICAL", "HIGH"):
            group = [r for r in accessible if r["Severity"] == sev]
            if not group:
                continue
            rep.callout(sev, "%d %s table(s) are readable by this identity"
                        % (len(group), sev.lower()),
                        "The usual cause is a single over-broad security role granting "
                        "organisation-scoped read. Identify the role rather than the table: "
                        "one role typically explains several of these at once.",
                        ["%s (%s) -- %d row(s) retrieved"
                         % (r["Label"], r["EntitySet"], r["RowsReturned"]) for r in group])

        risky = [p for p in perm_rows if p["GlobalScope"] and p["Read"]]
        if risky:
            rep.callout("HIGH", "%d portal permission(s) grant Global-scope read" % len(risky),
                        "A Global-scope read bound to an anonymous web role exposes the "
                        "entire table to the unauthenticated internet. This is the source of "
                        "the most serious publicly reported Power Pages incidents. Confirm "
                        "the web role association for each.",
                        ["%s (scope %s)" % (p["Table"] or p["Name"], p["Scope"])
                         for p in risky])

        env_flagged = [r for r in env_rows if r["Detected"]]
        if env_flagged:
            rep.callout("HIGH", "%d environment variable(s) hold apparent plaintext secrets"
                        % len(env_flagged),
                        "The correct pattern for a secret is a variable of type Secret "
                        "referencing Azure Key Vault, where the value never enters Dataverse. "
                        "A plaintext literal means that pattern was not followed.",
                        ["%s (%s): %s" % (r["Variable"], r["Where"], r["Why"])
                         for r in env_flagged])

        cfg_hot = [r for r in cfg_rows if r["Observations"]]
        if cfg_hot:
            rep.callout("HIGH", "Unsecure plug-in configuration carries credential material",
                        "The configuration column lives on the step record itself, so anyone "
                        "who can read plug-in registration data can read it. It is intended "
                        "for non-sensitive settings and is a well-known dumping ground for "
                        "endpoint URLs, tenant identifiers and keys.",
                        ["%s -- %d observation(s)" % (r["Step"], r["Observations"])
                         for r in cfg_hot])

        if not accessible:
            rep.callout("PASS", "Nothing in the sweep was readable",
                        "Every sensitive platform table probed denied a direct read, so these "
                        "controls held for this identity.")

        rep.section("Table sweep", rep.table(rows, FINDING_COLUMNS,
                                             pill_columns=("Access", "Severity"),
                                             wrap_columns=("Note",)),
                    count="%d table(s)" % len(rows))

        if hits:
            rep.section("Credential observations",
                        rep.table([{k: cell(h.get(k), 400) for k in SECRET_COLUMNS}
                                   for h in hits], SECRET_COLUMNS,
                                  pill_columns=("Confidence",),
                                  wrap_columns=("Evidence", "Rule"))
                        + rep.note("Confidence runs strongest to weakest: pattern, keyvalue, "
                                   "name, keyword, entropy. Expect false positives at "
                                   "entropy."),
                        count="%d observation(s)" % len(hits))

        if records:
            rep.section("Sample records retrieved",
                        rep.table(records, RECORD_COLUMNS, pill_columns=("Severity",),
                                  wrap_columns=("Record",)),
                        count="%d record(s)" % len(records), open_by_default=False)

        if perm_rows:
            rep.section("Power Pages table permissions",
                        rep.table(perm_rows, ["Table", "Name", "Scope", "GlobalScope",
                                              "Read", "Write", "Create", "Delete"],
                                  pill_columns=("GlobalScope",)),
                        count="%d permission(s)" % len(perm_rows), open_by_default=False)

        if cfg_rows:
            rep.section("Unsecure plug-in configuration",
                        rep.table(cfg_rows, ["Step", "Stage", "Mode", "Observations",
                                             "TopConfidence", "Configuration"],
                                  pill_columns=("TopConfidence",),
                                  wrap_columns=("Configuration",)),
                        count="%d step(s)" % len(cfg_rows), open_by_default=False)

        if env_rows:
            rep.section("Environment variables",
                        rep.table(env_rows, ["Variable", "Where", "Type", "Value", "Why",
                                             "Detected"],
                                  pill_columns=("Detected",),
                                  wrap_columns=("Value", "Why")),
                        count="%d entry(ies)" % len(env_rows), open_by_default=False)

        if throttled:
            rep.limits("%d table(s) returned HTTP 429 after the retry budget was exhausted. "
                       "Those are INCONCLUSIVE, not denials." % len(throttled))
        if absent:
            rep.limits("%d table(s) are not present in this environment, so they were "
                       "reported as absent rather than as a pass." % len(absent))
        if args.skip_portal:
            rep.limits("Power Pages tables were not probed (--skip-portal).")
        if args.skip_plugin_config:
            rep.limits("Unsecure plug-in configuration was not checked "
                       "(--skip-plugin-config) -- the easier target of the two.")
        if args.skip_env_vars:
            rep.limits("Environment variables were not checked (--skip-env-vars).")
        rep.limits("Each table was sampled at $top=%d, which is evidence rather than a full "
                   "read. dv_entities_check.py --read-data reads accessible tables in "
                   "full." % args.top)

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
