#!/usr/bin/env python3
"""
dv_columns.py -- column metadata and credential-bearing columns      READ-ONLY

Phase 1 of the methodology, the part that works against a locked-down identity.

WHY THIS RUNS EVEN WHEN EVERY ROW IS DENIED
  Column names are METADATA, and metadata is frequently readable when the rows
  behind it are not. So this locates credential storage regardless of row-level
  access: you learn that new_apikey exists on a table you cannot read, which
  tells you exactly what to pursue through sharing, impersonation or
  relationship traversal. A tool that only scans data it can read never finds it.

WHAT IT REPORTS
  Credential-named columns   matched against the same keyword set the data
                             scanner uses: password, apikey, token, secret,
                             clientsecret, connectionstring, bankaccount, ssn...
  File and Image columns     downloadable blobs at a dedicated endpoint:
                               GET /<entityset>(<id>)/<column>/$value
                             Easy to overlook because they never appear in
                             ordinary row data, and their contents are usually
                             more sensitive than the record they hang off.
  Calculated / formula       logic the client expressed in the schema itself.
  Lookup targets             the relationship graph, which is what
                             dv_bypass.py needs for traversal testing.
  Field-level security       columns flagged IsSecured: the platform's own list
                             of what someone decided was sensitive, which is a
                             ready-made shortlist for dv_bypass.py.

  Tables whose names suggest configuration are analysed FIRST, so that when a
  limit applies it falls on the least interesting tables -- not on whichever
  ones the metadata endpoint happened to return last. Any shortfall is reported
  as a coverage gap rather than passing silently.

OUTPUT (in --out-dir)
  columns_all.csv / .json          every column retrieved
  columns_credential_named.csv     the credential-keyword matches
  columns_file_image.csv           downloadable blob columns, with the GET URL
  columns_secured.csv              field-level-security columns
  columns_lookups.csv              lookups and their targets

EXAMPLES
  python3 dv_columns.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_columns.py --base-url https://host/Org --cookie-file s.cookie --limit 0
  python3 dv_columns.py --base-url https://host/Org --token "$TOKEN" --all-tables
"""

import argparse
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word, api,
                      is_secret_field_name, load_json_if_exists, fetch_entity_definitions,
                      get_with_select, quote, emit_report, report_page)
import dv_entities

SCRIPT = "columns"

ATTR_FIELDS = ["LogicalName", "SchemaName", "AttributeType", "IsCustomAttribute",
               "IsValidForRead", "IsSecured", "IsPrimaryId", "RequiredLevel"]

# Table names that suggest configuration, so they go first under any limit.
CONFIG_HINTS = ("config", "setting", "parameter", "param", "credential", "secret",
                "integration", "connection", "endpoint", "apikey", "token", "auth",
                "property", "environment", "global", "option", "preference", "constant",
                "registry", "vault", "key")

_lock = threading.Lock()


def priority(entity):
    name = ("%s %s" % (entity.get("LogicalName", ""), entity.get("DisplayName", ""))).lower()
    return 0 if any(h in name for h in CONFIG_HINTS) else 1


def fetch_columns(ctx, entity):
    """Attributes of one table. Denied tables are reported, not skipped."""
    ln = entity["LogicalName"]
    res, _ = get_with_select(
        ctx.http, ctx.base_url,
        "EntityDefinitions(LogicalName='%s')/Attributes" % quote(ln, safe=""),
        ATTR_FIELDS, collection=False, timeout=90)
    if res["status"] != 200 or not isinstance(res["body"], dict):
        return ln, [], status_word(res)

    out = []
    for a in res["body"].get("value", []) or []:
        name = a.get("LogicalName", "")
        out.append({
            "Entity": ln, "EntitySet": entity.get("EntitySetName", ""),
            "IsCustomEntity": entity.get("IsCustomEntity"),
            "Column": name, "SchemaName": a.get("SchemaName", ""),
            "AttributeType": a.get("AttributeType", ""),
            "IsCustomAttribute": a.get("IsCustomAttribute"),
            "IsSecured": a.get("IsSecured"),
            "IsValidForRead": a.get("IsValidForRead"),
            "CredentialNamed": is_secret_field_name(name),
        })
    return ln, out, ""


def fetch_lookups(ctx, entity):
    """ManyToOne relationships: what this table points at, for traversal tests."""
    ln = entity["LogicalName"]
    res = ctx.http.get(api(ctx.base_url,
                           "EntityDefinitions(LogicalName='%s')/ManyToOneRelationships"
                           "?$select=SchemaName,ReferencingAttribute,ReferencedEntity,"
                           "ReferencingEntityNavigationPropertyName" % quote(ln, safe="")),
                       timeout=60)
    rows = []
    if res["status"] == 200 and isinstance(res["body"], dict):
        for r in res["body"].get("value", []) or []:
            rows.append({"Entity": ln, "Relationship": r.get("SchemaName", ""),
                         "Column": r.get("ReferencingAttribute", ""),
                         "TargetEntity": r.get("ReferencedEntity", ""),
                         "NavigationProperty":
                             r.get("ReferencingEntityNavigationPropertyName", "")})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    s = ap.add_argument_group("selection")
    s.add_argument("--all-tables", action="store_true",
                   help="Every table, not only custom ones. Slow on a real environment.")
    s.add_argument("--limit", type=int, default=60, metavar="N",
                   help="Tables to enumerate (default: 60; 0 = all). Config-sounding names "
                        "are analysed first and any shortfall is reported as a gap.")
    s.add_argument("--include", metavar="REGEX", help="Only tables whose name matches")
    s.add_argument("--lookups", action="store_true",
                   help="Also map ManyToOne relationships (one extra GET per table)")
    s.add_argument("--threads", type=int, default=4, metavar="N",
                   help="Parallel metadata requests (default: 4)")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse column metadata and credential-bearing columns")

    # Reuse the inventory where dv_entities.py already wrote one.
    inv = load_json_if_exists(ctx.path("entities.json"))
    if inv is None:
        print("\n[*] No entities.json -- reading EntityDefinitions now")
        res, inv = fetch_entity_definitions(ctx.http, ctx.base_url)
        if not inv:
            print("    EntityDefinitions: %s -- cannot enumerate columns without it"
                  % status_word(res))
            finish(ctx, SCRIPT)
            sys.exit(1)
    else:
        print("\n[*] Using the inventory from entities.json (%d table(s))" % len(inv))

    targets = inv if args.all_tables else [e for e in inv if e.get("IsCustomEntity") is True]
    if args.include:
        import re
        rx = re.compile(args.include, re.I)
        targets = [e for e in targets if rx.search(e.get("LogicalName", ""))]
    targets = [e for e in targets if e.get("LogicalName")]
    targets.sort(key=priority)

    skipped = 0
    if args.limit and len(targets) > args.limit:
        skipped = len(targets) - args.limit
        targets = targets[:args.limit]

    print("    %d table(s) selected%s" % (len(targets),
                                          ", %d beyond --limit" % skipped if skipped else ""))
    if not targets:
        print("    Nothing to enumerate. Try --all-tables.")
        finish(ctx, SCRIPT)
        sys.exit(0)

    print("\n[*] Reading column metadata, %d thread(s)" % args.threads)
    columns, errors = [], {}

    def work(entity):
        ln, rows, err = fetch_columns(ctx, entity)
        with _lock:
            if err:
                errors[ln] = err
            else:
                columns.extend(rows)
                flagged = [r for r in rows if r["CredentialNamed"]]
                for r in flagged:
                    print("    [!] %s.%s (%s)" % (r["Entity"], r["Column"], r["AttributeType"]))
        return rows

    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        list(pool.map(work, targets))

    lookups = []
    if args.lookups:
        print("\n[*] Mapping ManyToOne relationships")
        with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
            for rows in pool.map(lambda e: fetch_lookups(ctx, e), targets):
                lookups.extend(rows)
        print("    %d relationship(s) mapped" % len(lookups))

    # ---- outputs ----------------------------------------------------------
    col_cols = ["Entity", "EntitySet", "IsCustomEntity", "Column", "SchemaName",
                "AttributeType", "IsCustomAttribute", "IsSecured", "IsValidForRead",
                "CredentialNamed"]
    write_json(columns, ctx.path("columns_all.json"))
    write_csv(columns, ctx.path("columns_all.csv"), col_cols)

    flagged = [c for c in columns if c["CredentialNamed"]]
    if flagged:
        write_csv(flagged, ctx.path("columns_credential_named.csv"), col_cols)

    blobs = [c for c in columns if c["AttributeType"] in ("File", "Image")]
    if blobs:
        for b in blobs:
            b["DownloadUrl"] = api(ctx.base_url, "%s(<id>)/%s/$value"
                                   % (b["EntitySet"] or b["Entity"], b["Column"]))
        write_csv(blobs, ctx.path("columns_file_image.csv"),
                  ["Entity", "EntitySet", "Column", "AttributeType", "DownloadUrl"])

    secured = [c for c in columns if c["IsSecured"]]
    if secured:
        write_csv(secured, ctx.path("columns_secured.csv"), col_cols)

    if lookups:
        write_csv(lookups, ctx.path("columns_lookups.csv"),
                  ["Entity", "Relationship", "Column", "TargetEntity", "NavigationProperty"])

    # ---- summary -----------------------------------------------------------
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print("  Tables read    : %d of %d selected%s"
          % (len(targets) - len(errors), len(targets),
             " (%d denied/failed)" % len(errors) if errors else ""))
    print("  Columns        : %d" % len(columns))
    print("  Credential-named: %d across %d table(s)"
          % (len(flagged), len({c["Entity"] for c in flagged})))

    if flagged:
        print("\n  [!] Columns named like credential storage:")
        by_entity = {}
        for c in flagged:
            by_entity.setdefault(c["Entity"], []).append(c)
        for ent, cols in sorted(by_entity.items())[:25]:
            print("      %-42s %s" % (ent[:42],
                                      ", ".join("%s (%s)" % (c["Column"], c["AttributeType"])
                                                for c in cols[:4])))
        print("\n      Column metadata is readable even where the ROWS are not, so this is a")
        print("      map of credential storage independent of row-level access. For any of")
        print("      these on a table you cannot read, the route in is sharing, impersonation")
        print("      or relationship traversal -- see dv_bypass.py.")

    if blobs:
        print("\n  %d File/Image column(s) -- downloadable blobs that never appear in row data:"
              % len(blobs))
        for b in blobs[:10]:
            print("      %s.%s (%s)" % (b["Entity"], b["Column"], b["AttributeType"]))
        print("      GET /<entityset>(<id>)/<column>/$value")

    if secured:
        print("\n  %d column(s) carry field-level security. That is the platform's own list of"
              % len(secured))
        print("  what someone judged sensitive -- and the shortlist for dv_bypass.py, because")
        print("  field security is enforced on $select but NOT always on $filter.")
        for c in secured[:10]:
            print("      %s.%s" % (c["Entity"], c["Column"]))

    if errors:
        print("\n  %d table(s) returned an error for their column metadata:" % len(errors))
        for ln, err in list(errors.items())[:10]:
            print("      %-42s %s" % (ln[:42], err))
    if skipped:
        print("\n  [!] COVERAGE GAP: %d table(s) were not analysed (--limit %d). Config-sounding"
              % (skipped, args.limit))
        print("      names were prioritised, but this is not a complete result -- pass --limit 0.")

    @report_page("Column metadata", SCRIPT,
                 "Credential-bearing columns, downloadable blobs and field-secured "
                 "columns -- readable even where the rows are not")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Tables analysed", "%d of %d selected" % (len(targets) - len(errors),
                                                           len(targets)))
        rep.meta("Columns retrieved", len(columns))
        rep.meta("Scope", "all tables" if args.all_tables else "custom tables only")

        rep.kpi("Columns", len(columns))
        rep.kpi("Credential-named", len(flagged), tone="HIGH" if flagged else "PASS")
        rep.kpi("File / Image", len(blobs), tone="MEDIUM" if blobs else None)
        rep.kpi("Field-secured", len(secured))
        if lookups:
            rep.kpi("Relationships", len(lookups))

        rep.callout("LOW", "Why this works against a locked-down identity",
                    "Column names are metadata, and metadata is frequently readable when the "
                    "rows behind it are not. So this page maps credential storage regardless "
                    "of row-level access: a credential-named column on a table you cannot "
                    "read tells you exactly what to pursue through sharing, impersonation or "
                    "relationship traversal.")

        if flagged:
            by_entity = {}
            for c in flagged:
                by_entity.setdefault(c["Entity"], []).append(c)
            rep.callout("HIGH", "%d column(s) across %d table(s) are named like credential "
                        "storage" % (len(flagged), len(by_entity)),
                        "A name match is a pointer, not proof -- dv_dump.py reads the tables "
                        "that are accessible and reports the values.",
                        ["%s: %s" % (ent, ", ".join("%s (%s)" % (c["Column"],
                                                                 c["AttributeType"])
                                                    for c in cols))
                         for ent, cols in sorted(by_entity.items())])

        if blobs:
            rep.callout("MEDIUM", "%d downloadable File/Image column(s)" % len(blobs),
                        "These are blobs at a dedicated endpoint and never appear in "
                        "ordinary row data, so they are easy to overlook -- and their "
                        "contents are usually more sensitive than the record they hang off.")

        if secured:
            rep.callout("LOW", "%d column(s) carry field-level security" % len(secured),
                        "That is the platform's own list of what someone judged sensitive, "
                        "which makes it the shortlist for dv_bypass.py: field security is "
                        "enforced on $select but not always on $filter.")

        if flagged:
            rep.section("Credential-named columns",
                        rep.table(flagged, ["Entity", "EntitySet", "Column", "AttributeType",
                                            "IsCustomAttribute", "IsSecured"]),
                        count="%d column(s)" % len(flagged))
        if blobs:
            rep.section("File and Image columns",
                        rep.table(blobs, ["Entity", "EntitySet", "Column", "AttributeType",
                                          "DownloadUrl"], wrap_columns=("DownloadUrl",)),
                        count="%d column(s)" % len(blobs))
        if secured:
            rep.section("Field-secured columns",
                        rep.table(secured, ["Entity", "Column", "AttributeType",
                                            "IsCustomAttribute"]),
                        count="%d column(s)" % len(secured), open_by_default=False)
        if lookups:
            rep.section("Relationships (lookup targets)",
                        rep.table(lookups, ["Entity", "Relationship", "Column",
                                            "TargetEntity", "NavigationProperty"])
                        + rep.note("dv_bypass.py uses these to attempt traversal into tables "
                                   "that denied a direct read."),
                        count="%d relationship(s)" % len(lookups), open_by_default=False)

        rep.section("All columns",
                    rep.table(columns, ["Entity", "Column", "AttributeType",
                                        "IsCustomAttribute", "IsSecured", "CredentialNamed"],
                              pill_columns=("CredentialNamed",), max_rows=2000),
                    count="%d column(s)" % len(columns), open_by_default=False)

        if skipped:
            rep.limits("%d table(s) were not analysed because of --limit %d. Tables whose "
                       "names suggest configuration were analysed first, so the shortfall "
                       "fell on the least interesting ones -- but this is not a complete "
                       "result. Pass --limit 0." % (skipped, args.limit))
        if errors:
            rep.limits("%d table(s) returned an error or denial for their column metadata, so "
                       "their columns are unknown rather than absent: %s"
                       % (len(errors), ", ".join(sorted(errors)[:12])))
        if not args.all_tables:
            rep.limits("Only custom tables were analysed; pass --all-tables to include "
                       "built-in ones.")
        if not args.lookups:
            rep.limits("Relationships were not mapped (--lookups), so dv_bypass.py will have "
                       "to discover traversal routes itself.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
