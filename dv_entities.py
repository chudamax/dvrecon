#!/usr/bin/env python3
"""
dv_entities.py -- entity inventory and per-entity read access      READ-ONLY

Step 1 of the split toolkit. Builds the complete table inventory and answers,
for every table, "can the tested identity read it?".

  1. GET EntityDefinitions?$select=LogicalName,DisplayName,IsCustomEntity,
         EntitySetName,ObjectTypeCode,IsAuditEnabled,PrimaryIdAttribute,...
     (falls back to the service document if metadata is denied)
  2. For every table: GET <entityset>?$top=1&$count=true
       ACCESSIBLE   200 -- readable; RecordCount says how much is there
       DENIED       401/403 -- MissingPrivilege names the privilege that would
                    open it, taken from the platform's own error message
       NOT_FOUND    404
       ERROR        anything else (e.g. tables that do not support
                    RetrieveMultiple) -- see Note
       THROTTLED    429 after retries -- INCONCLUSIVE, not a denial

OUTPUT (in --out-dir)
  entities.json / entities.csv   every table with its access columns
  entities_accessible.txt        readable EntitySet names (input for dv_dump.py)

EXAMPLES
  python3 dv_entities.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_entities.py --base-url https://host/Org --token "$TOKEN" --custom-only
  python3 dv_entities.py --base-url https://host/Org --cookie-file s.cookie \\
      --proxy 127.0.0.1:8080 --threads 2 --delay 0.2
"""

import argparse
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word, api,
                      fetch_entity_definitions, fetch_service_document_sets, access_state,
                      error_message, missing_privilege, emit_report, report_page)

SCRIPT = "entities"

COLUMNS = ["LogicalName", "DisplayName", "IsCustomEntity", "EntitySetName", "ObjectTypeCode",
           "IsAuditEnabled", "PrimaryIdAttribute", "Access", "HTTPStatus", "RecordCount",
           "MissingPrivilege", "Note"]

_print_lock = threading.Lock()


def check_access(http, base_url, row):
    """One GET per table. $count gives the size of what is readable for free."""
    eset = row["EntitySetName"]
    res = http.get(api(base_url, "%s?$top=1&$count=true" % eset), timeout=60)
    if res["status"] == 400 and "count" in error_message(res).lower():
        # A handful of tables reject $count; a plain read still answers the question.
        res = http.get(api(base_url, "%s?$top=1" % eset), timeout=60)

    state = access_state(res)
    row["Access"] = state
    row["HTTPStatus"] = res["status"] if res["status"] is not None else ""
    row["RecordCount"] = ""
    row["MissingPrivilege"] = ""
    row["Note"] = ""
    if state == "ACCESSIBLE" and isinstance(res["body"], dict):
        count = res["body"].get("@odata.count")
        if count is None:
            count = len(res["body"].get("value") or [])
            row["RecordCount"] = ("%d+" % count) if count else 0
        elif res["body"].get("@Microsoft.Dynamics.CRM.totalrecordcountlimitexceeded"):
            row["RecordCount"] = "%d+" % count
        else:
            row["RecordCount"] = count
    elif state == "DENIED":
        row["MissingPrivilege"] = missing_privilege(res)
    elif state in ("ERROR", "THROTTLED", "NOT_FOUND"):
        row["Note"] = (error_message(res) or status_word(res))[:200]
    return row


def report_line(row):
    state = row["Access"]
    extra = ""
    if state == "ACCESSIBLE":
        extra = "%s row(s)" % row["RecordCount"]
    elif state == "DENIED":
        extra = row["MissingPrivilege"]
    elif row.get("Note"):
        extra = row["Note"][:60]
    marker = "[+]" if state == "ACCESSIBLE" else "   "
    with _print_lock:
        print("    %s %-10s %-48s %s" % (marker, state, row["EntitySetName"][:48], extra))


def count_value(v):
    """RecordCount may be an int, '5000+' or ''. Sort key."""
    if isinstance(v, int):
        return v
    m = re.match(r"(\d+)", str(v or ""))
    return int(m.group(1)) + (1 if "+" in str(v) else 0) if m else -1


def build_inventory(ctx, custom_only=False, include=None, exclude=None, access=True,
                    threads=4, verbose=True):
    """
    Returns the inventory rows. Importable, so dv_dump.py can build the list
    itself when entities.json does not exist yet.
    """
    http, base_url = ctx.http, ctx.base_url
    print("\n[1/2] EntityDefinitions -- table inventory")
    res, rows = fetch_entity_definitions(http, base_url)
    if rows:
        print("    OK -- %d table(s): %d custom, %d built-in"
              % (len(rows), sum(1 for r in rows if r["IsCustomEntity"]),
                 sum(1 for r in rows if not r["IsCustomEntity"])))
    else:
        print("    EntityDefinitions: %s -- falling back to the service document"
              % status_word(res))
        sets = fetch_service_document_sets(http, base_url)
        rows = [{"LogicalName": "", "DisplayName": "", "IsCustomEntity": "",
                 "EntitySetName": s, "ObjectTypeCode": "", "IsAuditEnabled": "",
                 "PrimaryIdAttribute": "", "PrimaryNameAttribute": ""} for s in sets]
        print("    service document: %d EntitySet(s)" % len(rows))
        if not rows:
            return []

    if custom_only:
        rows = [r for r in rows if r["IsCustomEntity"] is True]
    if include:
        rx = re.compile(include, re.I)
        rows = [r for r in rows if rx.search(r["LogicalName"]) or rx.search(r["EntitySetName"])]
    if exclude:
        rx = re.compile(exclude, re.I)
        rows = [r for r in rows
                if not (rx.search(r["LogicalName"]) or rx.search(r["EntitySetName"]))]

    # Tables with no EntitySet (intersect-only, some virtual tables) cannot be
    # read over the Web API at all; they stay in the list but are not probed.
    for r in rows:
        if not r["EntitySetName"]:
            r.update({"Access": "NO_ENTITYSET", "HTTPStatus": "", "RecordCount": "",
                      "MissingPrivilege": "", "Note": "no EntitySet -- not addressable"})

    if not access:
        for r in rows:
            r.setdefault("Access", "NOT_CHECKED")
        return rows

    probe = [r for r in rows if r["EntitySetName"]]
    print("\n[2/2] Read access -- GET <set>?$top=1&$count=true against %d table(s), "
          "%d thread(s)" % (len(probe), threads))

    def work(r):
        check_access(http, base_url, r)
        if verbose:
            report_line(r)
        return r

    if threads > 1:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            list(pool.map(work, probe))
    else:
        for r in probe:
            work(r)
    return rows


def write_outputs(ctx, rows):
    write_json(rows, ctx.path("entities.json"))
    write_csv(rows, ctx.path("entities.csv"), COLUMNS)
    readable = [r["EntitySetName"] for r in rows if r.get("Access") == "ACCESSIBLE"]
    with open(ctx.path("entities_accessible.txt"), "w") as f:
        f.write("\n".join(readable) + ("\n" if readable else ""))


def print_summary(rows):
    by_state = {}
    for r in rows:
        by_state.setdefault(r.get("Access", "?"), []).append(r)
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    for state in ("ACCESSIBLE", "DENIED", "NOT_FOUND", "ERROR", "THROTTLED", "NO_ENTITYSET",
                  "NOT_CHECKED"):
        if by_state.get(state):
            print("  %-13s %d" % (state, len(by_state[state])))

    acc = by_state.get("ACCESSIBLE", [])
    custom_acc = [r for r in acc if r["IsCustomEntity"] is True]
    with_data = [r for r in acc if count_value(r["RecordCount"]) > 0]
    print("\n  Readable tables holding data: %d (custom: %d)"
          % (len(with_data), sum(1 for r in with_data if r["IsCustomEntity"] is True)))
    if custom_acc:
        print("\n  Readable CUSTOM tables (the client's own data model), largest first:")
        for r in sorted(custom_acc, key=lambda x: -count_value(x["RecordCount"]))[:25]:
            print("    %-46s %8s row(s)  audit=%s"
                  % (r["LogicalName"][:46], r["RecordCount"], r["IsAuditEnabled"]))
    unaudited = [r for r in custom_acc if r["IsAuditEnabled"] is False]
    if unaudited:
        print("\n  [!] %d readable custom table(s) have auditing OFF -- reads and writes leave "
              "no platform audit trail" % len(unaudited))
    if by_state.get("THROTTLED"):
        print("\n  [!] %d table(s) THROTTLED -- inconclusive; re-run with --delay / fewer "
              "--threads" % len(by_state["THROTTLED"]))
    print("\n  Next: python3 dv_dump.py ... reads every ACCESSIBLE table in full.")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    s = ap.add_argument_group("selection")
    s.add_argument("--custom-only", action="store_true", help="Only custom tables")
    s.add_argument("--include", metavar="REGEX", help="Only tables whose name matches")
    s.add_argument("--exclude", metavar="REGEX", help="Skip tables whose name matches")
    s.add_argument("--no-access-check", action="store_true",
                   help="List the inventory only; do not GET each table")
    s.add_argument("--threads", type=int, default=4, metavar="N",
                   help="Parallel requests for the access check (default: 4)")
    s.add_argument("--quiet", action="store_true", help="Do not print one line per table")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse entity inventory + read access")
    rows = build_inventory(ctx, args.custom_only, args.include, args.exclude,
                           not args.no_access_check, max(1, args.threads), not args.quiet)
    if not rows:
        print("[!] No tables could be enumerated.")
        finish(ctx, SCRIPT)
        sys.exit(1)
    write_outputs(ctx, rows)
    print_summary(rows)
    print("\n[*] entities.csv / entities.json / entities_accessible.txt written")

    @report_page("Entity inventory and read access", SCRIPT,
                 "Every table published in the environment, and whether the tested "
                 "identity can read it")
    def page(ctx, rep):
        by_state = {}
        for r in rows:
            by_state.setdefault(r.get("Access", "?"), []).append(r)
        acc = by_state.get("ACCESSIBLE", [])
        custom_acc = [r for r in acc if r["IsCustomEntity"] is True]
        unaudited = [r for r in custom_acc if r["IsAuditEnabled"] is False]

        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Tables enumerated", len(rows))
        rep.meta("Inventory source",
                 "EntityDefinitions" if any(r["LogicalName"] for r in rows)
                 else "service document (metadata denied)")
        rep.kpi("Tables", len(rows))
        rep.kpi("Readable", len(acc), tone="CRITICAL" if acc else "PASS")
        rep.kpi("Denied", len(by_state.get("DENIED", [])), tone="PASS")
        rep.kpi("Custom readable", len(custom_acc), tone="HIGH" if custom_acc else None)
        if by_state.get("THROTTLED"):
            rep.kpi("Throttled", len(by_state["THROTTLED"]), tone="MEDIUM")

        if custom_acc:
            rep.callout("HIGH", "%d custom table(s) are readable by this identity"
                        % len(custom_acc),
                        "Custom tables are the business's own data model. Each one readable "
                        "here should be checked against whether this identity has a business "
                        "need for it.",
                        ["%s -- %s row(s)" % (r["LogicalName"], r["RecordCount"])
                         for r in sorted(custom_acc,
                                         key=lambda x: -count_value(x["RecordCount"]))])
        if unaudited:
            rep.callout("MEDIUM", "%d readable custom table(s) have auditing disabled"
                        % len(unaudited),
                        "Reads and writes against these leave no platform audit record -- "
                        "relevant both to the client's detection capability and to the "
                        "footprint of this assessment.",
                        [r["LogicalName"] for r in unaudited])
        if not acc:
            rep.callout("PASS", "No table was readable by this identity",
                        "Every probed table denied a direct read. Note that dv_bypass.py "
                        "tests whether those denials actually protect the data.")

        rep.section("All tables", rep.table(rows, COLUMNS,
                                            pill_columns=("Access",),
                                            wrap_columns=("Note", "DisplayName")),
                    count="%d table(s)" % len(rows))

        denied = by_state.get("DENIED", [])
        gates = sorted({r["MissingPrivilege"] for r in denied if r["MissingPrivilege"]})
        if gates:
            rep.section("Privileges that would open the denied tables",
                        rep.note("Taken from the platform's own 403 message, so no extra "
                                 "request was needed. One role granting any of these would "
                                 "change the result of this whole assessment.")
                        + rep.bullets(gates),
                        count="%d privilege(s)" % len(gates), open_by_default=False)

        if by_state.get("THROTTLED"):
            rep.limits("%d table(s) returned HTTP 429 after the retry budget was exhausted. "
                       "Those are untested, not inaccessible -- re-run with a larger --delay."
                       % len(by_state["THROTTLED"]))
        if by_state.get("ERROR"):
            rep.limits("%d table(s) could not be probed because of an error; see the Note "
                       "column." % len(by_state["ERROR"]))
        if by_state.get("NO_ENTITYSET"):
            rep.limits("%d table(s) have no EntitySet and are not addressable over the Web "
                       "API at all." % len(by_state["NO_ENTITYSET"]))
        if args.no_access_check:
            rep.limits("The read-access check was skipped (--no-access-check), so this page "
                       "is an inventory only.")
        if args.custom_only:
            rep.limits("Only custom tables were enumerated (--custom-only); built-in tables "
                       "were not probed. dv_misconfig.py covers the sensitive built-in ones.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
