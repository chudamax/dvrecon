#!/usr/bin/env python3
"""
dv_dump.py -- read accessible tables in full and flag credential data  READ-ONLY

Step 2 of the split toolkit. Takes the ACCESSIBLE tables from dv_entities.py,
reads each one in full, and reports every record whose JSON contains credential
material -- with the complete record as evidence.

WHY READ IN FULL
  No $select is sent, so Dataverse returns the full physical row: every column,
  including the ones a tester would not have thought to ask for. @odata.nextLink
  is followed to the end, because a ten-row sample of a two-hundred-row settings
  table usually misses the handful of rows that hold credentials -- and those
  rows are the entire reason to look.

DETECTION, strongest evidence first
  pattern   the value has the shape of a real credential: AWS key, Azure
            connection string, JWT, PEM block, SQL connection string with a
            password, URL with inline credentials, Google/Slack/GitHub tokens
  keyvalue  a key/value settings row: the column names (..._key, ..._value) are
            innocuous, the credential's NAME is in one column's DATA and the
            secret sits in the sibling column. Column-name scanning cannot see
            this shape; content scanning alone reports the label, not the secret
  name      a JSON key named like a credential (password, apikey, token,
            secret, clientsecret, connectionstring, ...) holding a value
  keyword   a credential word inside a serialised blob in a generically named
            column -- what a key-name-only scan misses entirely
  entropy   a long high-entropy token with no other explanation (expect noise)

  Nested JSON and XML inside a column are parsed and walked recursively.

OUTPUT (in --out-dir)
  secret_findings.csv            one row per observation: table, record id,
                                 field path, confidence, rule, evidence
  secret_records.csv             THE FULL RECORD, as JSON, for every record
                                 where something was detected  <- the headline
  secret_records.json            the same records, structured
  table_read_summary.csv         per table: rows read, coverage, observations
  records/<table>.json           every row retrieved, per table (--save-records)

EXAMPLES
  # after dv_entities.py, same --out-dir: reads what was found accessible
  python3 dv_dump.py --base-url https://host/Org --cookie-file session.cookie

  # bounded first pass on a large environment
  python3 dv_dump.py --base-url https://host/Org --cookie-file s.cookie \\
      --max-rows 500 --custom-only

  # one suspected configuration table, everything kept
  python3 dv_dump.py --base-url https://host/Org --cookie-file s.cookie \\
      --tables contoso_integrationconfigs --save-records
"""

import argparse
import json
import os
import sys

from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word, api,
                      walk_for_secrets, record_id_of, is_secret_field_name, access_state,
                      error_message, missing_privilege, safe_filename, cell, load_json_if_exists,
                      CONFIDENCE_ORDER, emit_report, report_page)
import dv_entities

SCRIPT = "dump"

FINDING_COLUMNS = ["Table", "EntitySet", "RecordId", "Field", "Confidence", "Rule", "Evidence"]
RECORD_COLUMNS = ["Table", "EntitySet", "RecordId", "Confidence", "MatchedFields",
                  "ObservationCount", "Record"]
SUMMARY_COLUMNS = ["Table", "EntitySet", "Access", "HTTPStatus", "RowsRead", "TotalRows",
                   "Coverage", "Pages", "Observations", "RecordsFlagged", "TopConfidence",
                   "MissingPrivilege", "Note"]


def read_table_in_full(ctx, eset, max_rows, page_pause=None):
    """
    Streams one table page by page. Returns (rows, response, pages, truncated).
    No $select: the server returns the full physical row.
    """
    http = ctx.http
    rows = []
    pages = 0
    truncated = False
    last = None
    url = api(ctx.base_url, "%s?$count=true" % eset)
    for res, page in http.iter_pages(url, timeout=120):
        last = res
        if res["status"] != 200:
            break
        pages += 1
        rows.extend(page)
        if max_rows and len(rows) >= max_rows:
            truncated = bool(res.get("has_more")) or len(rows) > max_rows
            rows = rows[:max_rows]
            break
    return rows, (last or {"status": None, "body": None, "error": "no response"}), pages, truncated


def scan_records(table, eset, rows):
    """
    Returns (observations, flagged_records). A flagged record carries the whole
    row: the point of the CSV is that a reader sees the credential in context --
    which table, which record, and what else is on it.
    """
    observations = []
    flagged = []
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
            # The full record, verbatim. This is the evidence the report needs.
            "Record": json.dumps(rec, default=str, ensure_ascii=False, sort_keys=True),
            "_record": rec,
        })
    return observations, flagged


def credential_named_columns(rows):
    """JSON keys that are themselves credential-named, across the sample."""
    names = set()
    for rec in rows[:200]:
        if isinstance(rec, dict):
            for k in rec:
                if not k.startswith("@") and is_secret_field_name(k):
                    names.add(k)
    return sorted(names)


def select_targets(ctx, args):
    """
    Tables to read: --tables wins; otherwise entities.json from dv_entities.py
    in the same --out-dir; otherwise the inventory is built now.
    """
    if args.tables:
        wanted = [t.strip() for t in args.tables.split(",") if t.strip()]
        return [{"LogicalName": w, "EntitySetName": w, "IsCustomEntity": "",
                 "Access": "ACCESSIBLE"} for w in wanted], "--tables"

    inv = load_json_if_exists(ctx.path("entities.json"))
    source = "entities.json"
    if inv is None:
        print("[*] No entities.json in %s -- building the inventory now "
              "(run dv_entities.py first to avoid this)." % ctx.out_dir)
        inv = dv_entities.build_inventory(ctx, custom_only=args.custom_only,
                                          threads=max(1, args.threads), verbose=False)
        dv_entities.write_outputs(ctx, inv)
        source = "inventory built in this run"

    rows = [r for r in inv if r.get("Access") == "ACCESSIBLE" and r.get("EntitySetName")]
    if args.custom_only:
        rows = [r for r in rows if r.get("IsCustomEntity") is True]
    return rows, source


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    s = ap.add_argument_group("selection")
    s.add_argument("--tables", metavar="SET1,SET2",
                   help="Read these EntitySets instead of entities.json")
    s.add_argument("--custom-only", action="store_true", help="Only custom tables")
    s.add_argument("--max-rows", type=int, default=0, metavar="N",
                   help="Stop each table after N rows (default: 0 = read in full). A capped "
                        "read is recorded as partial coverage, not as a clean result.")
    s.add_argument("--threads", type=int, default=4, metavar="N",
                   help="Threads for the inventory, if one has to be built (default: 4)")
    o = ap.add_argument_group("output")
    o.add_argument("--save-records", action="store_true",
                   help="Write every retrieved row to records/<table>.json. The output "
                        "directory then holds the client's data -- encrypt it at rest.")
    o.add_argument("--min-confidence", choices=["pattern", "keyvalue", "name", "keyword",
                                               "entropy"], default="entropy",
                   help="Drop observations weaker than this (default: entropy = keep all)")
    o.add_argument("--quiet", action="store_true", help="Do not print one line per table")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse full-table read + credential detection")
    targets, source = select_targets(ctx, args)
    if not targets:
        print("[!] No accessible tables to read. Run dv_entities.py first, or name tables "
              "with --tables.")
        finish(ctx, SCRIPT)
        sys.exit(1)

    keep = CONFIDENCE_ORDER[:CONFIDENCE_ORDER.index(args.min_confidence) + 1]
    print("\n[*] Reading %d accessible table(s) in full (source: %s)" % (len(targets), source))
    print("    No $select is sent, so every column of every row is returned and scanned.")
    if args.max_rows:
        print("    --max-rows %d: a table with more rows is recorded as partial coverage."
              % args.max_rows)

    all_obs = []
    all_flagged = []
    summary = []

    for i, t in enumerate(targets, 1):
        eset = t["EntitySetName"]
        table = t.get("LogicalName") or eset
        rows, res, pages, truncated = read_table_in_full(ctx, eset, args.max_rows)
        state = access_state(res)
        total = None
        if isinstance(res.get("body"), dict):
            total = res["body"].get("@odata.count")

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
                      key=lambda c: CONFIDENCE_ORDER.index(c) if c in CONFIDENCE_ORDER else 99)

        summary.append({
            "Table": table, "EntitySet": eset, "Access": state,
            "HTTPStatus": res.get("status") if res.get("status") is not None else "",
            "RowsRead": len(rows), "TotalRows": total if total is not None else "",
            "Coverage": coverage, "Pages": pages, "Observations": len(obs),
            "RecordsFlagged": len(flagged), "TopConfidence": top,
            "MissingPrivilege": missing_privilege(res) if state == "DENIED" else "",
            "Note": "" if state == "ACCESSIBLE" else (error_message(res) or status_word(res))[:200],
        })

        if not args.quiet:
            marker = "[!]" if flagged else "   "
            detail = ("%d record(s) flagged, %d observation(s), strongest=%s"
                      % (len(flagged), len(obs), top)) if obs else "clean"
            if state != "ACCESSIBLE":
                detail = status_word(res)
            print("    %s [%d/%d] %-42s %-14s %s"
                  % (marker, i, len(targets), table[:42], coverage, detail))
            cols = credential_named_columns(rows)
            if cols:
                print("              credential-named column(s): %s" % ", ".join(cols[:8]))

        if args.save_records and rows:
            write_json(rows, ctx.path("records", "%s.json" % safe_filename(table)))

    # ---- outputs ---------------------------------------------------------
    write_csv(all_obs, ctx.path("secret_findings.csv"), FINDING_COLUMNS)
    write_json(all_obs, ctx.path("secret_findings.json"))

    # The full record of everything flagged -- the artefact the user asked for.
    all_flagged.sort(key=lambda f: (CONFIDENCE_ORDER.index(f["Confidence"])
                                    if f["Confidence"] in CONFIDENCE_ORDER else 99, f["Table"]))
    write_csv([{k: cell(v) for k, v in f.items() if k != "_record"} for f in all_flagged],
              ctx.path("secret_records.csv"), RECORD_COLUMNS)
    write_json([{k: v for k, v in f.items() if k != "Record"} for f in all_flagged],
               ctx.path("secret_records.json"))
    write_csv(summary, ctx.path("table_read_summary.csv"), SUMMARY_COLUMNS)

    # ---- summary ---------------------------------------------------------
    read_ok = [s for s in summary if s["Access"] == "ACCESSIBLE"]
    partial = [s for s in read_ok if not s["Coverage"].startswith("all")]
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print("  Tables read            : %d of %d (%d row(s) in total)"
          % (len(read_ok), len(summary), sum(s["RowsRead"] for s in summary)))
    print("  Records flagged        : %d" % len(all_flagged))
    print("  Observations           : %d" % len(all_obs))
    by_conf = {}
    for o in all_obs:
        by_conf[o["Confidence"]] = by_conf.get(o["Confidence"], 0) + 1
    for c in CONFIDENCE_ORDER:
        if by_conf.get(c):
            print("      %-9s %d" % (c, by_conf[c]))

    hot = [s for s in summary if s["RecordsFlagged"]]
    if hot:
        print("\n  Tables with credential material, strongest first:")
        for s in sorted(hot, key=lambda x: (CONFIDENCE_ORDER.index(x["TopConfidence"])
                                            if x["TopConfidence"] in CONFIDENCE_ORDER else 99,
                                            -x["RecordsFlagged"]))[:20]:
            print("    [!] %-44s %3d record(s)  %s"
                  % (s["Table"][:44], s["RecordsFlagged"], s["TopConfidence"]))
        print("\n  Full records are in %s" % ctx.path("secret_records.csv"))
        print("  Each row holds the complete JSON of a record where something was detected,")
        print("  so the credential can be read in the context of the record that carries it.")
    else:
        print("\n  No credential material was detected in what was read.")
    if partial:
        print("\n  [!] %d table(s) were only partially read -- detection over those is "
              "incomplete:" % len(partial))
        for s in partial[:10]:
            print("      %-44s %s" % (s["Table"][:44], s["Coverage"]))
    if any(s["Access"] == "THROTTLED" for s in summary):
        print("  [!] Some tables were throttled: INCONCLUSIVE, not clean.")

    print("\n  Manual follow-up, which no scanner can do: trace each credential to what it")
    print("  opens. The finding is not the string -- it is the access the string grants.")

    @report_page("Table contents and credential discovery", SCRIPT,
                 "Every accessible table read in full, and the complete record wherever "
                 "credential material was detected")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Tables read", "%d of %d" % (len(read_ok), len(summary)))
        rep.meta("Rows retrieved", sum(s["RowsRead"] for s in summary))
        rep.meta("Table source", source)
        rep.meta("Row cap", ("--max-rows %d" % args.max_rows) if args.max_rows
                 else "none (read in full)")

        rep.kpi("Tables read", len(read_ok))
        rep.kpi("Rows", sum(s["RowsRead"] for s in summary))
        rep.kpi("Records flagged", len(all_flagged),
                tone="CRITICAL" if all_flagged else "PASS")
        rep.kpi("Observations", len(all_obs), tone="HIGH" if all_obs else None)

        if hot:
            strongest = sorted(hot, key=lambda x: (
                CONFIDENCE_ORDER.index(x["TopConfidence"])
                if x["TopConfidence"] in CONFIDENCE_ORDER else 99, -x["RecordsFlagged"]))
            rep.callout("CRITICAL" if any(s["TopConfidence"] == "pattern" for s in hot)
                        else "HIGH",
                        "Credential material found in %d table(s)" % len(hot),
                        "The full record is included below for every flagged row, so each "
                        "credential can be read in the context of the record that carries "
                        "it. The finding is not the string -- it is what the string opens, "
                        "and establishing that is manual work.",
                        ["%s -- %d record(s), strongest match: %s"
                         % (s["Table"], s["RecordsFlagged"], s["TopConfidence"])
                         for s in strongest])
        else:
            rep.callout("PASS", "No credential material was detected",
                        "Nothing in what was read matched a credential pattern, a key/value "
                        "configuration shape, a credential-named key, or an embedded "
                        "credential keyword.")

        if partial:
            rep.callout("MEDIUM", "%d table(s) were only partially read" % len(partial),
                        "Credential detection over those tables is incomplete. A sample of a "
                        "settings table usually misses the handful of rows that hold "
                        "credentials, and those are the only rows that matter.",
                        ["%s -- %s" % (s["Table"], s["Coverage"]) for s in partial])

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

        if all_obs:
            rep.section("Every observation",
                        rep.table([{k: cell(o.get(k), 400) for k in FINDING_COLUMNS}
                                   for o in all_obs], FINDING_COLUMNS,
                                  pill_columns=("Confidence",),
                                  wrap_columns=("Evidence", "Rule")),
                        count="%d observation(s)" % len(all_obs), open_by_default=False)

        rep.section("Per-table read summary",
                    rep.table(summary, SUMMARY_COLUMNS,
                              pill_columns=("Access", "TopConfidence"),
                              wrap_columns=("Note",)),
                    count="%d table(s)" % len(summary), open_by_default=False)

        if partial:
            rep.limits("%d table(s) hold more rows than were retrieved, so detection over "
                       "their contents is incomplete; the Coverage column records how much "
                       "of each was read." % len(partial))
        if args.max_rows:
            rep.limits("Each table was capped at %d row(s) (--max-rows). Pass --max-rows 0 "
                       "to read in full." % args.max_rows)
        if args.min_confidence != "entropy":
            rep.limits("Observations weaker than '%s' were discarded (--min-confidence)."
                       % args.min_confidence)
        if any(s["Access"] == "THROTTLED" for s in summary):
            rep.limits("Some tables were throttled: those results are inconclusive, not clean.")
        if not args.save_records:
            rep.limits("Only flagged records are retained (no --save-records), so this page "
                       "is not a complete copy of what was read.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
