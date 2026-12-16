#!/usr/bin/env python3
"""
dv_entities_check.py -- the complete table assessment                READ-ONLY

Everything about the environment's tables, in one run and four stages:

  1. EXPORT        Every table from EntityDefinitions, as JSON and CSV:
                   LogicalName, DisplayName, IsCustomEntity, EntitySetName,
                   ObjectTypeCode, IsAuditEnabled, plus the primary id/name
                   attributes. Falls back to the service document if metadata
                   is denied -- that needs no metadata privilege, so it works
                   against a tightly restricted identity.

  2. READ CHECK    One GET per table, so the inventory says who can reach what:
                     ACCESSIBLE  200 -- RecordCount says how much is there
                     DENIED      401/403 -- MissingPrivilege names the privilege
                                 that would open it, taken from the platform's
                                 own error message, at no extra request
                     NOT_FOUND   404
                     THROTTLED   429 after retries -- INCONCLUSIVE, not a denial
                     ERROR       anything else; see Note

  3. COLUMNS       Column metadata for each table, matched against the same
                   credential keyword set the data scanner uses.

                   THIS IS THE STAGE THAT WORKS WHEN EVERYTHING ELSE IS DENIED.
                   Column names are metadata, and metadata is frequently
                   readable when the rows behind it are not -- so this locates
                   credential storage regardless of row-level access. Learning
                   that new_apikey exists on a table you cannot read tells you
                   exactly what to pursue through sharing, impersonation or
                   relationship traversal.

                   Also reports File and Image columns -- downloadable blobs at
                   a dedicated endpoint, easy to overlook because they never
                   appear in ordinary row data -- and columns flagged IsSecured,
                   which is the platform's own list of what someone judged
                   sensitive and the shortlist for dv_bypass_check.py.

  4. DATA          --read-data: reads every ACCESSIBLE table and reports the
                   complete record wherever credential material is found.
                   Opt-in, because it is the slow, data-heavy stage and it
                   writes the client's data to disk.

                   No $select is sent, so the server returns the full physical
                   row -- every column, including the ones a tester would not
                   have thought to ask for. @odata.nextLink is followed, because
                   a ten-row sample of a two-hundred-row settings table usually
                   misses the handful of rows that hold credentials, and those
                   rows are the entire reason to look.

                   --max-rows caps each table at 1000 rows by default. A real
                   environment can have several hundred readable tables, and
                   reading all of them to the end is slow and copies a great
                   deal of the client's data onto your disk. The cap is a
                   deliberate trade: any table holding more rows is reported as
                   PARTIAL COVERAGE, with the shortfall listed, so an incomplete
                   read is never mistaken for a clean one. --max-rows 0 removes
                   the cap; --include narrows to the tables worth reading whole.

DETECTION, strongest evidence first
  pattern   the value has the shape of a real credential: AWS key, Azure
            connection string, JWT, PEM block, SQL connection string with a
            password, URL with inline credentials, Google/Slack/GitHub tokens
  keyvalue  a key/value settings row: the column names (..._key, ..._value) are
            innocuous, the credential's NAME is in one column's DATA and the
            secret sits in the sibling column. Column-name scanning cannot see
            this shape; content scanning alone reports the label, not the secret
  name      a JSON key named like a credential, holding a value
  keyword   a credential word inside a serialised blob in a generic column
  entropy   a long high-entropy token with no other explanation (expect noise)

OUTPUT (in --out-dir)
  entities.json / entities.csv       every table with its access columns
  entities_accessible.txt            readable EntitySet names
  columns_all.csv / .json            every column retrieved
  columns_credential_named.csv       the credential-keyword matches
  columns_file_image.csv             downloadable blob columns, with the URL
  columns_secured.csv                field-level-security columns
  columns_lookups.csv                lookups and their targets (--lookups)
  secret_findings.csv                one row per observation (--read-data)
  secret_records.csv                 THE FULL RECORD for every flagged row
  table_read_summary.csv             per table: rows read, coverage, hits
  records/<table>.json               every row retrieved (--save-records)
  report_entities.html               with --html

EXAMPLES
  python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie
  python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --read-data --html
  python3 dv_entities_check.py --base-url https://host/Org --token "$TOKEN" \\
      --custom-only --column-limit 0 --lookups
"""

import argparse
import json
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word, api,
                      fetch_entity_definitions, fetch_service_document_sets, access_state,
                      error_message, missing_privilege, emit_report, report_page,
                      is_secret_field_name, walk_for_secrets, record_id_of, safe_filename,
                      cell, get_with_select, quote, CONFIDENCE_ORDER, unsupported_reason)

SCRIPT = "entities"

COLUMNS = ["LogicalName", "DisplayName", "IsCustomEntity", "EntitySetName", "ObjectTypeCode",
           "IsAuditEnabled", "PrimaryIdAttribute", "Access", "HTTPStatus", "RecordCount",
           "MissingPrivilege", "Note"]

COLUMN_COLUMNS = ["Entity", "EntitySet", "IsCustomEntity", "Column", "SchemaName",
                  "AttributeType", "IsCustomAttribute", "IsSecured", "IsValidForRead",
                  "CredentialNamed"]

FINDING_COLUMNS = ["Table", "EntitySet", "RecordId", "Field", "Confidence", "Rule", "Evidence"]
RECORD_COLUMNS = ["Table", "EntitySet", "RecordId", "Confidence", "MatchedFields",
                  "ObservationCount", "Record"]
SUMMARY_COLUMNS = ["Table", "EntitySet", "Access", "HTTPStatus", "RowsRead", "TotalRows",
                   "Coverage", "Pages", "Observations", "RecordsFlagged", "TopConfidence",
                   "MissingPrivilege", "Note"]

ATTR_FIELDS = ["LogicalName", "SchemaName", "AttributeType", "IsCustomAttribute",
               "IsValidForRead", "IsSecured", "IsPrimaryId", "RequiredLevel"]

# Table names that suggest configuration, so they are analysed first under any
# limit: a shortfall should fall on the least interesting tables, not on
# whichever ones the metadata endpoint happened to return last.
CONFIG_HINTS = ("config", "setting", "parameter", "param", "credential", "secret",
                "integration", "connection", "endpoint", "apikey", "token", "auth",
                "property", "environment", "global", "option", "preference", "constant",
                "registry", "vault", "key")

_lock = threading.Lock()


def config_priority(entity):
    name = ("%s %s" % (entity.get("LogicalName", ""), entity.get("DisplayName", ""))).lower()
    return 0 if any(h in name for h in CONFIG_HINTS) else 1


def count_value(v):
    """RecordCount may be an int, '5000+' or ''. Sort key."""
    if isinstance(v, int):
        return v
    m = re.match(r"(\d+)", str(v or ""))
    return int(m.group(1)) + (1 if "+" in str(v) else 0) if m else -1


# ---------------------------------------------------------------------------
# Stage 1 + 2: export and read check
# ---------------------------------------------------------------------------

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
    elif state == "UNSUPPORTED":
        # A short, stable reason beats a truncated copy of the platform's
        # sentence in the CSV and on screen. ErrorDetail is not in COLUMNS, so
        # the verbatim text survives in entities.json only.
        row["Note"] = unsupported_reason(res)
        row["ErrorDetail"] = error_message(res)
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
    with _lock:
        print("    %s %-11s %-46s %s" % (marker, state, row["EntitySetName"][:46], extra))


def build_inventory(ctx, custom_only=False, include=None, exclude=None, access=True,
                    threads=4, verbose=True):
    """
    Stages 1 and 2. Importable, so dv_bypass_check.py can build the inventory
    itself when entities.json does not exist yet.
    """
    http, base_url = ctx.http, ctx.base_url
    print("\n[1/4] EntityDefinitions -- table export")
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
        print("    service document: %d EntitySet(s) (needs no metadata privilege)"
              % len(rows))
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
    # read over the Web API at all; they stay listed but are not probed.
    for r in rows:
        if not r["EntitySetName"]:
            r.update({"Access": "NO_ENTITYSET", "HTTPStatus": "", "RecordCount": "",
                      "MissingPrivilege": "", "Note": "no EntitySet -- not addressable"})

    if not access:
        for r in rows:
            r.setdefault("Access", "NOT_CHECKED")
        return rows

    probe = [r for r in rows if r["EntitySetName"]]
    print("\n[2/4] Read access -- GET <set>?$top=1&$count=true against %d table(s), "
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


def write_inventory(ctx, rows):
    write_json(rows, ctx.path("entities.json"))
    write_csv(rows, ctx.path("entities.csv"), COLUMNS)
    readable = [r["EntitySetName"] for r in rows if r.get("Access") == "ACCESSIBLE"]
    with open(ctx.path("entities_accessible.txt"), "w") as f:
        f.write("\n".join(readable) + ("\n" if readable else ""))


# ---------------------------------------------------------------------------
# Stage 3: column metadata
# ---------------------------------------------------------------------------

def fetch_columns(ctx, entity):
    """Attributes of one table. A denied table is reported, not skipped."""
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


def analyse_columns(ctx, inventory, args):
    """Stage 3. Returns (columns, errors, lookups, skipped)."""
    targets = [e for e in inventory if e.get("LogicalName")]
    if not args.all_tables:
        targets = [e for e in targets if e.get("IsCustomEntity") is True]
    targets.sort(key=config_priority)

    skipped = 0
    if args.column_limit and len(targets) > args.column_limit:
        skipped = len(targets) - args.column_limit
        targets = targets[:args.column_limit]

    print("\n[3/4] Column metadata -- %d table(s)%s, %d thread(s)"
          % (len(targets), ", %d beyond --column-limit" % skipped if skipped else "",
             args.threads))
    print("    Column names are metadata, so this works even for tables whose ROWS are "
          "denied.")
    if not targets:
        return [], {}, [], skipped

    columns, errors = [], {}

    def work(entity):
        ln, rows, err = fetch_columns(ctx, entity)
        with _lock:
            if err:
                errors[ln] = err
            else:
                columns.extend(rows)
                for r in rows:
                    if r["CredentialNamed"]:
                        print("    [!] %s.%s (%s)"
                              % (r["Entity"], r["Column"], r["AttributeType"]))
        return rows

    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        list(pool.map(work, targets))

    lookups = []
    if args.lookups:
        print("    Mapping ManyToOne relationships ...")
        with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
            for rows in pool.map(lambda e: fetch_lookups(ctx, e), targets):
                lookups.extend(rows)
        print("    %d relationship(s) mapped" % len(lookups))

    print("    %d column(s) read across %d table(s)%s"
          % (len(columns), len(targets) - len(errors),
             ", %d table(s) denied" % len(errors) if errors else ""))
    return columns, errors, lookups, skipped


def write_column_outputs(ctx, columns, lookups):
    write_json(columns, ctx.path("columns_all.json"))
    write_csv(columns, ctx.path("columns_all.csv"), COLUMN_COLUMNS)

    flagged = [c for c in columns if c["CredentialNamed"]]
    if flagged:
        write_csv(flagged, ctx.path("columns_credential_named.csv"), COLUMN_COLUMNS)

    blobs = [c for c in columns if c["AttributeType"] in ("File", "Image")]
    for b in blobs:
        b["DownloadUrl"] = api(ctx.base_url, "%s(<id>)/%s/$value"
                               % (b["EntitySet"] or b["Entity"], b["Column"]))
    if blobs:
        write_csv(blobs, ctx.path("columns_file_image.csv"),
                  ["Entity", "EntitySet", "Column", "AttributeType", "DownloadUrl"])

    secured = [c for c in columns if c["IsSecured"]]
    if secured:
        write_csv(secured, ctx.path("columns_secured.csv"), COLUMN_COLUMNS)

    if lookups:
        write_csv(lookups, ctx.path("columns_lookups.csv"),
                  ["Entity", "Relationship", "Column", "TargetEntity", "NavigationProperty"])
    return flagged, blobs, secured


# ---------------------------------------------------------------------------
# Stage 4: read the data and hunt credentials
# ---------------------------------------------------------------------------

def read_table_in_full(ctx, eset, max_rows):
    """
    Streams one table page by page. Returns (rows, response, pages, truncated).
    No $select: the server returns the full physical row.
    """
    rows, pages, truncated, last = [], 0, False, None
    url = api(ctx.base_url, "%s?$count=true" % eset)
    for res, page in ctx.http.iter_pages(url, timeout=120):
        last = res
        if res["status"] != 200:
            break
        pages += 1
        rows.extend(page)
        if max_rows and len(rows) >= max_rows:
            truncated = bool(res.get("has_more")) or len(rows) > max_rows
            rows = rows[:max_rows]
            break
    return rows, (last or {"status": None, "body": None, "error": "no response"}), \
        pages, truncated


def scan_records(table, eset, rows):
    """
    Returns (observations, flagged_records). A flagged record carries the WHOLE
    row: the point is that a reader sees the credential in context -- which
    table, which record, and what else is on it.
    """
    observations, flagged = [], []
    for rec in rows:
        rid = record_id_of(rec)
        hits = walk_for_secrets(rec, "entity:%s" % table, table, rid)
        if not hits:
            continue
        for h in hits:
            observations.append({
                "Table": table, "EntitySet": eset, "RecordId": rid,
                "Field": h["Field"], "Confidence": h["Confidence"],
                "Rule": h["Rule"], "Evidence": h["Evidence"],
            })
        best = min(hits, key=lambda h: CONFIDENCE_ORDER.index(h["Confidence"])
                   if h["Confidence"] in CONFIDENCE_ORDER else 99)["Confidence"]
        fields = sorted({h["Field"].split("(json)")[0] for h in hits})
        flagged.append({
            "Table": table, "EntitySet": eset, "RecordId": rid,
            "Confidence": best, "MatchedFields": ", ".join(fields[:12]),
            "ObservationCount": len(hits),
            "Record": json.dumps(rec, default=str, ensure_ascii=False, sort_keys=True),
            "_record": rec,
        })
    return observations, flagged


def read_data(ctx, inventory, args):
    """Stage 4. Returns (observations, flagged, summary)."""
    targets = [r for r in inventory if r.get("Access") == "ACCESSIBLE"
               and r.get("EntitySetName")]
    if args.custom_only:
        targets = [r for r in targets if r.get("IsCustomEntity") is True]

    if args.max_rows:
        print("\n[4/4] Reading %d accessible table(s), up to %d row(s) each"
              % (len(targets), args.max_rows))
        print("    No $select is sent, so every column of every row read is scanned. A table")
        print("    holding more than %d row(s) is reported as PARTIAL coverage -- pass"
              % args.max_rows)
        print("    --max-rows 0 to read every table in full.")
    else:
        print("\n[4/4] Reading %d accessible table(s) IN FULL (--max-rows 0)" % len(targets))
        print("    No $select is sent, so every column of every row is returned and scanned.")

    keep = CONFIDENCE_ORDER[:CONFIDENCE_ORDER.index(args.min_confidence) + 1]
    all_obs, all_flagged, summary = [], [], []

    for i, t in enumerate(targets, 1):
        eset = t["EntitySetName"]
        table = t.get("LogicalName") or eset
        rows, res, pages, truncated = read_table_in_full(ctx, eset, args.max_rows)
        total = res["body"].get("@odata.count") if isinstance(res.get("body"), dict) else None

        obs, flagged = ([], [])
        if rows:
            obs, flagged = scan_records(table, eset, rows)
            obs = [o for o in obs if o["Confidence"] in keep]
            flagged = [f for f in flagged if f["Confidence"] in keep]
        all_obs.extend(obs)
        all_flagged.extend(flagged)

        if truncated or (total is not None and len(rows) < total):
            coverage = "%d of %s" % (len(rows), total if total is not None else "?")
        else:
            coverage = "all (%d)" % len(rows)

        top = ""
        if obs:
            top = min((o["Confidence"] for o in obs),
                      key=lambda c: CONFIDENCE_ORDER.index(c)
                      if c in CONFIDENCE_ORDER else 99)

        summary.append({
            "Table": table, "EntitySet": eset, "Access": access_state(res),
            "HTTPStatus": res.get("status") if res.get("status") is not None else "",
            "RowsRead": len(rows), "TotalRows": total if total is not None else "",
            "Coverage": coverage, "Pages": pages, "Observations": len(obs),
            "RecordsFlagged": len(flagged), "TopConfidence": top,
            "MissingPrivilege": missing_privilege(res),
            "Note": "" if res.get("status") == 200
                    else (error_message(res) or status_word(res))[:200],
        })

        if not args.quiet:
            marker = "[!]" if flagged else "   "
            detail = ("%d record(s) flagged, %d observation(s), strongest=%s"
                      % (len(flagged), len(obs), top)) if obs else "clean"
            if res.get("status") != 200:
                detail = status_word(res)
            print("    %s [%d/%d] %-42s %-14s %s"
                  % (marker, i, len(targets), table[:42], coverage, detail))

        if args.save_records and rows:
            write_json(rows, ctx.path("records", "%s.json" % safe_filename(table)))

    write_csv(all_obs, ctx.path("secret_findings.csv"), FINDING_COLUMNS)
    write_json(all_obs, ctx.path("secret_findings.json"))
    all_flagged.sort(key=lambda f: (CONFIDENCE_ORDER.index(f["Confidence"])
                                    if f["Confidence"] in CONFIDENCE_ORDER else 99, f["Table"]))
    write_csv([{k: cell(v) for k, v in f.items() if k != "_record"} for f in all_flagged],
              ctx.path("secret_records.csv"), RECORD_COLUMNS)
    write_json([{k: v for k, v in f.items() if k != "Record"} for f in all_flagged],
               ctx.path("secret_records.json"))
    write_csv(summary, ctx.path("table_read_summary.csv"), SUMMARY_COLUMNS)
    return all_obs, all_flagged, summary


# ---------------------------------------------------------------------------

def print_summary(rows, columns, flagged_cols, blobs, secured, all_flagged, all_obs,
                  summary, args, skipped, errors):
    by_state = {}
    for r in rows:
        by_state.setdefault(r.get("Access", "?"), []).append(r)
    acc = by_state.get("ACCESSIBLE", [])
    custom_acc = [r for r in acc if r["IsCustomEntity"] is True]

    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print("  Tables")
    for state in ("ACCESSIBLE", "DENIED", "UNSUPPORTED", "NOT_FOUND", "ERROR", "THROTTLED",
                  "NO_ENTITYSET", "NOT_CHECKED"):
        if by_state.get(state):
            print("      %-13s %d" % (state, len(by_state[state])))
    if by_state.get("UNSUPPORTED"):
        print("      (UNSUPPORTED: the platform has no collection-level read for these tables.")
        print("       A definitive answer about the table, not a failed check -- nothing to retry.)")

    if custom_acc:
        print("\n  Readable CUSTOM tables (the client's own data model), largest first:")
        for r in sorted(custom_acc, key=lambda x: -count_value(x["RecordCount"]))[:20]:
            print("      %-44s %8s row(s)  audit=%s"
                  % (r["LogicalName"][:44], r["RecordCount"], r["IsAuditEnabled"]))
    unaudited = [r for r in custom_acc if r["IsAuditEnabled"] is False]
    if unaudited:
        print("\n  [!] %d readable custom table(s) have auditing OFF -- reads and writes leave"
              % len(unaudited))
        print("      no platform audit trail.")

    print("\n  Columns: %d read, %d credential-named across %d table(s)"
          % (len(columns), len(flagged_cols), len({c["Entity"] for c in flagged_cols})))
    if flagged_cols:
        by_entity = {}
        for c in flagged_cols:
            by_entity.setdefault(c["Entity"], []).append(c)
        for ent, cols in sorted(by_entity.items())[:20]:
            denied = any(r["LogicalName"] == ent and r.get("Access") == "DENIED"
                         for r in rows)
            print("      [!] %-40s %s%s"
                  % (ent[:40], ", ".join(c["Column"] for c in cols[:4]),
                     "   <-- rows DENIED, metadata readable" if denied else ""))
    if blobs:
        print("\n  %d File/Image column(s) -- downloadable blobs that never appear in row data"
              % len(blobs))
    if secured:
        print("  %d field-secured column(s) -- the shortlist for dv_bypass_check.py" % len(secured))

    if args.read_data:
        read_ok = [s for s in summary if s["Access"] == "ACCESSIBLE"]
        print("\n  Data: %d table(s) read, %d row(s), %d record(s) flagged, %d observation(s)"
              % (len(read_ok), sum(s["RowsRead"] for s in summary), len(all_flagged),
                 len(all_obs)))
        hot = [s for s in summary if s["RecordsFlagged"]]
        if hot:
            print("\n  [!] Tables holding credential material, strongest first:")
            for s in sorted(hot, key=lambda x: (
                    CONFIDENCE_ORDER.index(x["TopConfidence"])
                    if x["TopConfidence"] in CONFIDENCE_ORDER else 99,
                    -x["RecordsFlagged"]))[:20]:
                print("      %-44s %3d record(s)  %s"
                      % (s["Table"][:44], s["RecordsFlagged"], s["TopConfidence"]))
            print("\n  Full records are in secret_records.csv -- each row holds the complete")
            print("  JSON of a record where something was detected, so the credential can be")
            print("  read in the context of the record that carries it.")
        else:
            print("  No credential material was detected in what was read.")
        partial = [s for s in read_ok if not s["Coverage"].startswith("all")]
        if partial:
            print("\n  [!] PARTIAL COVERAGE: %d of %d table(s) hold more rows than were read,"
                  % (len(partial), len(read_ok)))
            print("      so credential detection over them is incomplete. A sample of a")
            print("      settings table usually misses the few rows that hold credentials,")
            print("      and those are the only rows that matter. Largest shortfalls:")

            def shortfall(s):
                return s["TotalRows"] - s["RowsRead"] if isinstance(s["TotalRows"], int) else -1

            for s in sorted(partial, key=shortfall, reverse=True)[:12]:
                print("        %-44s %s" % (s["Table"][:44], s["Coverage"]))
            if args.max_rows:
                print("      Raise --max-rows, or name the tables that matter with --include.")
    else:
        print("\n  Data was NOT read (pass --read-data). Credential-named columns above are")
        print("  pointers; their VALUES have not been retrieved.")

    if by_state.get("THROTTLED"):
        print("\n  [!] %d table(s) THROTTLED -- inconclusive; re-run with --delay"
              % len(by_state["THROTTLED"]))
    if skipped:
        print("  [!] COVERAGE GAP: %d table(s) beyond --column-limit were not analysed."
              % skipped)
    if errors:
        print("  [!] %d table(s) denied their column metadata." % len(errors))
    if by_state.get("ERROR"):
        print("  [!] %d table(s) returned an unexpected error; see the Note column."
              % len(by_state["ERROR"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    s = ap.add_argument_group("selection")
    s.add_argument("--custom-only", action="store_true",
                   help="Only custom tables, everywhere")
    s.add_argument("--include", metavar="REGEX", help="Only tables whose name matches")
    s.add_argument("--exclude", metavar="REGEX", help="Skip tables whose name matches")
    s.add_argument("--threads", type=int, default=4, metavar="N",
                   help="Parallel requests for the access and column stages (default: 4)")

    c = ap.add_argument_group("stages")
    c.add_argument("--no-access-check", action="store_true",
                   help="Stage 2 off: export the inventory only")
    c.add_argument("--no-columns", action="store_true", help="Stage 3 off")
    c.add_argument("--all-tables", action="store_true",
                   help="Stage 3 over every table, not only custom ones")
    c.add_argument("--column-limit", type=int, default=60, metavar="N",
                   help="Tables to read column metadata for (default: 60; 0 = all). "
                        "Config-sounding names first; any shortfall is a reported gap.")
    c.add_argument("--lookups", action="store_true",
                   help="Also map ManyToOne relationships (one extra GET per table)")
    c.add_argument("--read-data", action="store_true",
                   help="Stage 4: read every accessible table IN FULL and report the "
                        "complete record wherever credential material is found. Slow, and "
                        "it writes the client's data to disk.")
    c.add_argument("--max-rows", type=int, default=1000, metavar="N",
                   help="With --read-data, stop each table after N rows (default: 1000; "
                        "0 = no cap). A real environment can have hundreds of readable "
                        "tables, so an uncapped run is slow and writes a great deal of the "
                        "client's data to disk. Any table that holds more rows than were "
                        "read is reported as PARTIAL COVERAGE, never as a clean result.")
    c.add_argument("--min-confidence", choices=CONFIDENCE_ORDER, default="entropy",
                   help="Drop observations weaker than this (default: entropy = keep all)")

    o = ap.add_argument_group("output")
    o.add_argument("--save-records", action="store_true",
                   help="With --read-data, write every retrieved row to records/<table>.json")
    o.add_argument("--quiet", action="store_true", help="Do not print one line per table")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse table assessment (export, access, columns, data)")

    rows = build_inventory(ctx, args.custom_only, args.include, args.exclude,
                           not args.no_access_check, max(1, args.threads), not args.quiet)
    if not rows:
        print("[!] No tables could be enumerated.")
        finish(ctx, SCRIPT)
        sys.exit(1)
    write_inventory(ctx, rows)

    columns, errors, lookups, skipped = ([], {}, [], 0)
    if not args.no_columns:
        columns, errors, lookups, skipped = analyse_columns(ctx, rows, args)
    else:
        print("\n[3/4] Column metadata ... SKIPPED (--no-columns)")
    flagged_cols, blobs, secured = write_column_outputs(ctx, columns, lookups)

    all_obs, all_flagged, summary = ([], [], [])
    if args.read_data:
        all_obs, all_flagged, summary = read_data(ctx, rows, args)
    else:
        print("\n[4/4] Table contents ... SKIPPED (pass --read-data to read them in full)")

    print_summary(rows, columns, flagged_cols, blobs, secured, all_flagged, all_obs,
                  summary, args, skipped, errors)

    @report_page("Tables: export, access, columns and data", SCRIPT,
                 "What exists, who can read it, which columns look like credential "
                 "storage, and what the rows actually hold")
    def page(ctx, rep):
        by_state = {}
        for r in rows:
            by_state.setdefault(r.get("Access", "?"), []).append(r)
        acc = by_state.get("ACCESSIBLE", [])
        custom_acc = [r for r in acc if r["IsCustomEntity"] is True]
        unaudited = [r for r in custom_acc if r["IsAuditEnabled"] is False]
        denied = by_state.get("DENIED", [])

        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Tables enumerated", len(rows))
        rep.meta("Columns read", len(columns))
        rep.meta("Stages run", ", ".join(
            [s for s, on in (("export", True),
                             ("access", not args.no_access_check),
                             ("columns", not args.no_columns),
                             ("data", args.read_data)) if on]))

        rep.kpi("Tables", len(rows))
        rep.kpi("Readable", len(acc), tone="CRITICAL" if acc else "PASS")
        rep.kpi("Denied", len(denied), tone="PASS")
        rep.kpi("Credential cols", len(flagged_cols), tone="HIGH" if flagged_cols else None)
        if args.read_data:
            rep.kpi("Records flagged", len(all_flagged),
                    tone="CRITICAL" if all_flagged else "PASS")
        if by_state.get("THROTTLED"):
            rep.kpi("Throttled", len(by_state["THROTTLED"]), tone="MEDIUM")

        # --- callouts ---
        if all_flagged:
            hot = [s for s in summary if s["RecordsFlagged"]]
            rep.callout("CRITICAL" if any(s["TopConfidence"] == "pattern" for s in hot)
                        else "HIGH",
                        "Credential material found in %d record(s) across %d table(s)"
                        % (len(all_flagged), len(hot)),
                        "The complete record is included below for each, so the credential "
                        "can be read in the context of what carries it. The finding is not "
                        "the string -- it is what the string opens, and establishing that is "
                        "manual work.",
                        ["%s -- %d record(s), strongest: %s"
                         % (s["Table"], s["RecordsFlagged"], s["TopConfidence"])
                         for s in sorted(hot, key=lambda x: CONFIDENCE_ORDER.index(
                             x["TopConfidence"]) if x["TopConfidence"] in CONFIDENCE_ORDER
                             else 99)])

        if flagged_cols:
            denied_names = {r["LogicalName"] for r in denied}
            on_denied = sorted({c["Entity"] for c in flagged_cols
                                if c["Entity"] in denied_names})
            body = ("A name match is a pointer, not proof. Column names are metadata and are "
                    "readable even where the rows are not, which is what makes this stage "
                    "work against a locked-down identity.")
            if on_denied:
                body += (" %d of these sit on tables whose ROWS were denied -- the route to "
                         "their values is sharing, impersonation or relationship traversal, "
                         "not a direct read." % len(on_denied))
            rep.callout("HIGH", "%d column(s) across %d table(s) are named like credential "
                        "storage" % (len(flagged_cols),
                                     len({c["Entity"] for c in flagged_cols})),
                        body,
                        ["%s.%s (%s)%s" % (c["Entity"], c["Column"], c["AttributeType"],
                                           "  [rows denied]"
                                           if c["Entity"] in denied_names else "")
                         for c in flagged_cols])

        if custom_acc:
            rep.callout("HIGH", "%d custom table(s) are readable by this identity"
                        % len(custom_acc),
                        "Custom tables are the business's own data model. Each should be "
                        "checked against whether this identity has a business need for it.",
                        ["%s -- %s row(s)" % (r["LogicalName"], r["RecordCount"])
                         for r in sorted(custom_acc,
                                         key=lambda x: -count_value(x["RecordCount"]))])
        if unaudited:
            rep.callout("MEDIUM", "%d readable custom table(s) have auditing disabled"
                        % len(unaudited),
                        "Reads and writes leave no platform audit record -- relevant both to "
                        "the client's detection capability and to this assessment's footprint.",
                        [r["LogicalName"] for r in unaudited])
        if blobs:
            rep.callout("MEDIUM", "%d downloadable File/Image column(s)" % len(blobs),
                        "Blobs at a dedicated endpoint which never appear in ordinary row "
                        "data, so they are easy to overlook -- and their contents are usually "
                        "more sensitive than the record they hang off.")
        if secured:
            rep.callout("LOW", "%d column(s) carry field-level security" % len(secured),
                        "That is the platform's own list of what someone judged sensitive, "
                        "which makes it the shortlist for dv_bypass_check.py: field security "
                        "is enforced on $select but not always on $filter.")
        if not acc:
            rep.callout("PASS", "No table was readable by this identity",
                        "Every probed table denied a direct read. dv_bypass_check.py tests "
                        "whether those denials actually protect the data.")

        # --- sections ---
        rep.section("Table inventory and access",
                    rep.table(rows, COLUMNS, pill_columns=("Access",),
                              wrap_columns=("Note", "DisplayName")),
                    count="%d table(s)" % len(rows))

        if all_flagged:
            rep.section("Flagged records, with the full record as evidence",
                        rep.table([{k: cell(v, 4000) for k, v in f.items() if k != "_record"}
                                   for f in all_flagged], RECORD_COLUMNS,
                                  pill_columns=("Confidence",),
                                  wrap_columns=("Record", "MatchedFields"))
                        + rep.note("The Record column holds the complete JSON of the row as "
                                   "the server returned it -- every column, including the "
                                   "ones nobody would have thought to ask for."),
                        count="%d record(s)" % len(all_flagged))

        if flagged_cols:
            rep.section("Credential-named columns",
                        rep.table(flagged_cols, ["Entity", "EntitySet", "Column",
                                                 "AttributeType", "IsCustomAttribute",
                                                 "IsSecured"]),
                        count="%d column(s)" % len(flagged_cols))
        if blobs:
            rep.section("File and Image columns",
                        rep.table(blobs, ["Entity", "EntitySet", "Column", "AttributeType",
                                          "DownloadUrl"], wrap_columns=("DownloadUrl",)),
                        count="%d column(s)" % len(blobs), open_by_default=False)
        if secured:
            rep.section("Field-secured columns",
                        rep.table(secured, ["Entity", "Column", "AttributeType",
                                            "IsCustomAttribute"]),
                        count="%d column(s)" % len(secured), open_by_default=False)
        if all_obs:
            rep.section("Every credential observation",
                        rep.table([{k: cell(o.get(k), 400) for k in FINDING_COLUMNS}
                                   for o in all_obs], FINDING_COLUMNS,
                                  pill_columns=("Confidence",),
                                  wrap_columns=("Evidence", "Rule")),
                        count="%d observation(s)" % len(all_obs), open_by_default=False)
        if summary:
            rep.section("Per-table read summary",
                        rep.table(summary, SUMMARY_COLUMNS,
                                  pill_columns=("Access", "TopConfidence"),
                                  wrap_columns=("Note",)),
                        count="%d table(s)" % len(summary), open_by_default=False)
        gates = sorted({r["MissingPrivilege"] for r in denied if r["MissingPrivilege"]})
        if gates:
            rep.section("Privileges that would open the denied tables",
                        rep.note("Taken from the platform's own 403 message, so no extra "
                                 "request was needed. One role granting any of these would "
                                 "change the result of this whole assessment.")
                        + rep.bullets(gates),
                        count="%d privilege(s)" % len(gates), open_by_default=False)
        if lookups:
            rep.section("Relationships (lookup targets)",
                        rep.table(lookups, ["Entity", "Relationship", "Column",
                                            "TargetEntity", "NavigationProperty"])
                        + rep.note("dv_bypass_check.py uses these to attempt traversal into "
                                   "tables that denied a direct read."),
                        count="%d relationship(s)" % len(lookups), open_by_default=False)
        if columns:
            rep.section("All columns",
                        rep.table(columns, ["Entity", "Column", "AttributeType",
                                            "IsCustomAttribute", "IsSecured",
                                            "CredentialNamed"],
                                  pill_columns=("CredentialNamed",), max_rows=2000),
                        count="%d column(s)" % len(columns), open_by_default=False)

        # --- coverage gaps ---
        if not args.read_data:
            rep.limits("Table contents were not read (--read-data). Any credential-named "
                       "column above is a pointer only -- its value has not been retrieved, "
                       "so this page cannot say whether it holds a real secret.")
        if args.no_columns:
            rep.limits("Column metadata was not read (--no-columns), so credential-bearing "
                       "columns were not looked for at all.")
        if args.no_access_check:
            rep.limits("The read-access check was skipped (--no-access-check), so this is an "
                       "inventory only.")
        if skipped:
            rep.limits("%d table(s) were beyond --column-limit %d and had no column metadata "
                       "read. Config-sounding names were analysed first, so the shortfall "
                       "fell on the least interesting tables -- but this is not a complete "
                       "result. Pass --column-limit 0." % (skipped, args.column_limit))
        if errors:
            rep.limits("%d table(s) denied their column metadata, so their columns are "
                       "unknown rather than absent: %s"
                       % (len(errors), ", ".join(sorted(errors)[:12])))
        if not args.all_tables and not args.no_columns:
            rep.limits("Column metadata covered custom tables only; pass --all-tables to "
                       "include built-in ones.")
        partial = [s for s in summary if s["Access"] == "ACCESSIBLE"
                   and not s["Coverage"].startswith("all")]
        if partial:
            rep.limits("%d table(s) hold more rows than were retrieved, so credential "
                       "detection over their contents is incomplete; the Coverage column "
                       "records how much of each was read." % len(partial))
        if args.max_rows:
            rep.limits("Each table was read to a cap of %d row(s) (--max-rows, which defaults "
                       "to 1000). Tables holding more than that were sampled, not read -- see "
                       "the Coverage column. Pass --max-rows 0 to read every table in full."
                       % args.max_rows)
        if by_state.get("THROTTLED"):
            rep.limits("%d table(s) returned HTTP 429 after the retry budget was exhausted. "
                       "Those are untested, not inaccessible." % len(by_state["THROTTLED"]))
        if by_state.get("ERROR"):
            rep.limits("%d table(s) could not be probed because of an unexpected error; see "
                       "the Note column. These are undetermined, not denied."
                       % len(by_state["ERROR"]))
        if by_state.get("UNSUPPORTED"):
            # Deliberately NOT a coverage gap: the platform gave a definitive
            # answer, so there is nothing left to test on these tables.
            rep.section("Tables with no collection-level read",
                        rep.table(by_state["UNSUPPORTED"],
                                  ["LogicalName", "EntitySetName", "IsCustomEntity",
                                   "HTTPStatus", "Note"],
                                  wrap_columns=("Note",))
                        + rep.note("The platform answered that it does not support "
                                   "RetrieveMultiple for these table types, so they cannot be "
                                   "queried as a collection at all. That is a definitive "
                                   "answer about the table rather than a failed check: there "
                                   "is nothing to retry and no privilege that would change "
                                   "it. Individual records may still be retrievable by id, "
                                   "and where one hangs off a readable table, "
                                   "dv_bypass_check.py may reach it by traversal."),
                        count="%d table(s)" % len(by_state["UNSUPPORTED"]),
                        open_by_default=False)
        if args.custom_only:
            rep.limits("Only custom tables were assessed (--custom-only). The sensitive "
                       "BUILT-IN tables are covered by dv_misconfig_check.py.")
        if not args.lookups:
            rep.limits("Relationships were not mapped (--lookups), so dv_bypass_check.py will "
                       "have to discover traversal routes itself.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
