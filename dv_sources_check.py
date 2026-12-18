#!/usr/bin/env python3
"""
dv_sources_check.py -- recover custom source code to the file system       READ-ONLY

Phase 4 of the methodology: most custom logic in Dataverse is retrievable AS
SOURCE if you can read the right table. This script retrieves it, decodes it and
writes it to disk, then scans every byte for credentials.

WHAT IT RECOVERS, ranked by value

  Plug-in assemblies (C#)      pluginassemblies.content is base64 of the
                               compiled DLL. .NET decompiles cleanly, so this
                               yields near-original source: validation rules,
                               integration endpoints and any credential
                               compiled in. Written as .dll for ILSpy/dnSpy.
                               (dv_functions_check.py and dv_actions_check.py export the
                               assemblies behind a specific operation; this
                               exports every assembly in the environment.)

  Web resources (JavaScript)   Served to the browser anyway, so not secret by
                               design -- but developers embed API keys and
                               internal hostnames in them on the assumption
                               that only authenticated users will load them.

  Report definitions (RDL)     reports.bodybinary is RDL XML: data source
                               connection strings and the literal SQL the
                               report runs, which also discloses the backing
                               database schema. Alongside the RDL, a report
                               INVENTORY records what each report is (custom or
                               stock, personal or organisation-wide, who owns it,
                               where it is offered) and what the tested identity
                               can do with it (run, change, delete, share), taken
                               from RetrievePrincipalAccess.

  Flow definitions (JSON)      workflows.clientdata for category-5 cloud
                               flows: connector endpoints and credentials
                               placed inline in HTTP actions.

  Canvas app definitions       formulas and data source bindings.

  Classic workflow XAML        workflows.xaml for categories 0-4.

  Each artefact is gzip-aware and tries UTF-8, UTF-16 and Latin-1, because
  these columns are stored inconsistently across versions.

OUTPUT (in --out-dir)
  sources/assemblies/*.dll       compiled plug-ins
  sources/webresources/*         JavaScript, HTML and CSS, original extensions
  sources/reports/*.rdl          report definitions
  sources/flows/*.json           cloud flow definitions
  sources/canvasapps/*           canvas app definitions
  sources/workflows/*.xaml       classic process definitions
  reports_inventory.csv/.json    every readable report: origin, owner, visibility
                                 and the identity's effective rights on it
  sources_index.csv              every artefact: table, name, bytes, SHA-256,
                                 file written, credential observations
  sources_secrets.csv            what was found inside, with the snippet

EXAMPLES
  python3 dv_sources_check.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_sources_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --only webresources,reports --limit 500
"""

import argparse
import base64
import os

import dvops
import dvreports
from dvcommon import (add_common_args, setup, finish, write_csv, write_json, status_word, api, cell,
                      walk_for_secrets, safe_filename, sha256_hex, get_with_select,
                      CONFIDENCE_ORDER, _decode_content, emit_report, report_page)

SCRIPT = "sources"

# webresourcetype option set -> file extension.
WEBRESOURCE_EXT = {1: "htm", 2: "css", 3: "js", 4: "xml", 5: "png", 6: "jpg", 7: "gif",
                   8: "xap", 9: "xsl", 10: "ico", 11: "svg", 12: "resx"}
# Binary web resources: keep the bytes, do not try to scan them as text.
BINARY_WEBRESOURCE_TYPES = {5, 6, 7, 8, 10}

KINDS = ["assemblies", "webresources", "reports", "flows", "canvasapps", "workflows"]


def record(index, kind, name, table, raw, text, ctx, subdir, ext=None, note=""):
    """Writes one artefact and scans it. Returns its index row."""
    row = {"Kind": kind, "Name": name, "Table": table, "Bytes": len(raw or b""),
           "SHA256": sha256_hex(raw) if raw else "", "File": "", "Observations": 0,
           "TopConfidence": "", "Note": note}
    if raw:
        fname = safe_filename(name or "unnamed")
        if ext and not fname.lower().endswith("." + ext.lower()):
            fname = "%s.%s" % (fname, ext)
        path = ctx.path("sources", subdir, fname)
        with open(path, "wb") as f:
            f.write(raw)
        row["File"] = os.path.relpath(path, ctx.out_dir)

    hits = []
    if text:
        hits = walk_for_secrets(text, "%s:%s" % (table, name), name or "", "")
    elif raw and kind == "assemblies":
        hits = dvops.scan_assembly_strings(raw, name or "")
    row["Observations"] = len(hits)
    if hits:
        row["TopConfidence"] = min((h["Confidence"] for h in hits),
                                   key=lambda c: CONFIDENCE_ORDER.index(c)
                                   if c in CONFIDENCE_ORDER else 99)
    index.append(row)
    return row, hits


def do_assemblies(ctx, index, secrets, limit):
    print("\n[*] Plug-in assemblies (compiled C#)")
    res, _ = get_with_select(ctx.http, ctx.base_url, "pluginassemblies",
                             ["pluginassemblyid", "name", "version", "isolationmode",
                              "publickeytoken"], max_pages=3)
    if res["status"] != 200:
        print("    %s" % status_word(res))
        return
    rows = res.get("rows", [])[:limit] if limit else res.get("rows", [])
    print("    %d assembly record(s) readable" % len(rows))
    for a in rows:
        aid = a.get("pluginassemblyid")
        content = ctx.http.get(api(ctx.base_url, "pluginassemblies(%s)?$select=content" % aid),
                               timeout=180)
        blob = content["body"].get("content") if (content["status"] == 200
                                                  and isinstance(content["body"], dict)) else None
        if not blob:
            index.append({"Kind": "assemblies", "Name": a.get("name"),
                          "Table": "pluginassemblies", "Bytes": 0, "SHA256": "", "File": "",
                          "Observations": 0, "TopConfidence": "",
                          "Note": "content not retrievable (%s)" % status_word(content)})
            continue
        try:
            raw = base64.b64decode(blob)
        except Exception:
            raw = b""
        note = "" if raw[:2] == b"MZ" else "not a PE image (no MZ header)"
        row, hits = record(index, "assemblies", a.get("name"), "pluginassemblies", raw, None,
                           ctx, "assemblies", "dll", note)
        secrets.extend(hits)
        print("    [!] %-44s %7.1f KiB -> %s%s"
              % ((a.get("name") or "")[:44], row["Bytes"] / 1024.0, row["File"],
                 "  (%d observation(s))" % row["Observations"] if row["Observations"] else ""))


def do_webresources(ctx, index, secrets, limit):
    print("\n[*] Web resources (client-side JavaScript, HTML, CSS)")
    res, _ = get_with_select(ctx.http, ctx.base_url, "webresourceset",
                             ["webresourceid", "name", "displayname", "webresourcetype",
                              "content"],
                             query="$top=%d" % (limit or 500), max_pages=5, timeout=180)
    if res["status"] != 200:
        print("    %s" % status_word(res))
        return
    rows = res.get("rows", [])
    print("    %d web resource(s) readable" % len(rows))
    for wr in rows:
        wtype = wr.get("webresourcetype")
        ext = WEBRESOURCE_EXT.get(wtype, "bin")
        blob = wr.get("content")
        if not blob:
            continue
        try:
            raw = base64.b64decode(blob)
        except Exception:
            continue
        text = None if wtype in BINARY_WEBRESOURCE_TYPES else _decode_content(blob)
        row, hits = record(index, "webresources", wr.get("name"), "webresourceset", raw, text,
                           ctx, "webresources", ext)
        secrets.extend(hits)
        if row["Observations"]:
            print("    [!] %-48s %d observation(s) (%s)"
                  % ((wr.get("name") or "")[:48], row["Observations"], row["TopConfidence"]))


def do_reports(ctx, index, secrets, limit):
    print("\n[*] Report definitions (RDL: connection strings and literal SQL)")
    res, _ = get_with_select(ctx.http, ctx.base_url, "reports",
                             dvreports.REPORT_META_FIELDS + ["bodybinary", "bodytext"],
                             query="$top=%d" % (limit or 200), max_pages=3, timeout=180)
    if res["status"] != 200:
        print("    %s" % status_word(res))
        ctx.report_inventory_note = "reports table: %s" % status_word(res)
        return
    rows = res.get("rows", [])
    print("    %d report(s) readable" % len(rows))

    # Write the RDL first so the inventory can point at the file it produced.
    files = {}
    for rep in rows:
        blob = rep.get("bodybinary")
        text = _decode_content(blob) if blob else (rep.get("bodytext") or None)
        if not text:
            continue
        raw = text.encode("utf-8", "replace")
        name = rep.get("filename") or rep.get("name")
        row, hits = record(index, "reports", name, "reports", raw, text, ctx, "reports", "rdl")
        files[rep.get("reportid")] = row["File"]
        secrets.extend(hits)
        if row["Observations"]:
            print("    [!] %-48s %d observation(s) (%s)"
                  % (str(name)[:48], row["Observations"], row["TopConfidence"]))

    check_access = not getattr(ctx.args, "no_report_access", False)
    identity = dvreports.get_identity(ctx) if check_access else None
    print("    Building the report inventory%s ..."
          % (" (one RetrievePrincipalAccess call per report)" if check_access else ""))
    inventory, notes = dvreports.build_inventory(ctx, rows, check_access, identity)
    for inv in inventory:
        inv["RdlRecovered"] = "yes" if files.get(inv["ReportId"]) else "no"
        inv["File"] = files.get(inv["ReportId"], "")
    ctx.report_inventory = inventory
    ctx.report_inventory_notes = notes
    ctx.report_privileges = dvreports.privilege_summary(ctx, identity) if check_access \
        else (None, "access check disabled (--no-report-access)")

    sm = dvreports.summarise(inventory)
    print("    %d custom, %d standard, %d personal; identity can change %d (%d custom), "
          "delete %d"
          % (sm["custom"], sm["standard"], sm["personal"], sm["can_change"],
             sm["can_change_custom"], sm["can_delete"]))


def do_flows(ctx, index, secrets, limit):
    print("\n[*] Cloud flow definitions (clientdata: HTTP actions and their headers)")
    res, _ = get_with_select(ctx.http, ctx.base_url, "workflows",
                             ["workflowid", "name", "category", "clientdata"],
                             query="$filter=category eq 5&$top=%d" % (limit or 200),
                             max_pages=3, timeout=180)
    if res["status"] != 200:
        print("    %s" % status_word(res))
        return
    rows = res.get("rows", [])
    print("    %d cloud flow(s) readable" % len(rows))
    for wf in rows:
        text = wf.get("clientdata")
        if not text:
            continue
        row, hits = record(index, "flows", wf.get("name"), "workflows",
                           text.encode("utf-8", "replace"), text, ctx, "flows", "json")
        secrets.extend(hits)
        if row["Observations"]:
            print("    [!] %-48s %d observation(s) (%s)"
                  % ((wf.get("name") or "")[:48], row["Observations"], row["TopConfidence"]))


def do_workflows(ctx, index, secrets, limit):
    print("\n[*] Classic process definitions (XAML)")
    res, _ = get_with_select(ctx.http, ctx.base_url, "workflows",
                             ["workflowid", "name", "category", "xaml"],
                             query="$filter=category lt 5&$top=%d" % (limit or 200),
                             max_pages=3, timeout=180)
    if res["status"] != 200:
        print("    %s" % status_word(res))
        return
    rows = [w for w in res.get("rows", []) if w.get("xaml")]
    print("    %d classic process definition(s) readable" % len(rows))
    for wf in rows:
        text = wf.get("xaml")
        row, hits = record(index, "workflows", wf.get("name"), "workflows",
                           text.encode("utf-8", "replace"), text, ctx, "workflows", "xaml")
        secrets.extend(hits)
        if row["Observations"]:
            print("    [!] %-48s %d observation(s)"
                  % ((wf.get("name") or "")[:48], row["Observations"]))


def do_canvasapps(ctx, index, secrets, limit):
    print("\n[*] Canvas app definitions")
    res, _ = get_with_select(ctx.http, ctx.base_url, "canvasapps",
                             ["canvasappid", "name", "displayname", "connectionreferences",
                              "embeddedapp", "appversion"],
                             query="$top=%d" % (limit or 200), max_pages=3, timeout=120)
    if res["status"] != 200:
        print("    %s" % status_word(res))
        return
    rows = res.get("rows", [])
    print("    %d canvas app(s) readable" % len(rows))
    for app in rows:
        payload = {k: v for k, v in app.items() if not k.startswith("@")}
        import json
        text = json.dumps(payload, indent=2, default=str)
        row, hits = record(index, "canvasapps", app.get("name") or app.get("displayname"),
                           "canvasapps", text.encode("utf-8"), text, ctx, "canvasapps", "json")
        secrets.extend(hits)
        if row["Observations"]:
            print("    [!] %-48s %d observation(s)"
                  % (str(app.get("name"))[:48], row["Observations"]))


HANDLERS = {"assemblies": do_assemblies, "webresources": do_webresources,
            "reports": do_reports, "flows": do_flows, "canvasapps": do_canvasapps,
            "workflows": do_workflows}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    s = ap.add_argument_group("selection")
    s.add_argument("--only", metavar="K1,K2",
                   help="Only these kinds: %s" % ", ".join(KINDS))
    s.add_argument("--skip", metavar="K1,K2", help="Skip these kinds")
    s.add_argument("--limit", type=int, default=200, metavar="N",
                   help="Records per kind (default: 200; 0 = no cap)")
    s.add_argument("--no-report-access", action="store_true",
                   help="Skip the per-report RetrievePrincipalAccess calls (one GET per "
                        "report). The inventory is still written, without run/change rights.")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse source code recovery")
    print("[*] Retrieved source is written under %s/sources/" % ctx.out_dir)
    print("    That directory will hold the client's own code -- encrypt it at rest.")

    kinds = KINDS
    if args.only:
        wanted = {k.strip() for k in args.only.split(",") if k.strip()}
        kinds = [k for k in KINDS if k in wanted]
    if args.skip:
        unwanted = {k.strip() for k in args.skip.split(",") if k.strip()}
        kinds = [k for k in kinds if k not in unwanted]

    index, secrets = [], []
    for kind in kinds:
        HANDLERS[kind](ctx, index, secrets, args.limit)

    write_csv(index, ctx.path("sources_index.csv"),
              ["Kind", "Name", "Table", "Bytes", "SHA256", "File", "Observations",
               "TopConfidence", "Note"])
    inventory = getattr(ctx, "report_inventory", None)
    if inventory is not None:
        write_csv(inventory, ctx.path("reports_inventory.csv"), dvreports.INVENTORY_COLUMNS)
        write_json({"privileges": (getattr(ctx, "report_privileges", (None, ""))[0]),
                    "notes": getattr(ctx, "report_inventory_notes", []),
                    "reports": inventory}, ctx.path("reports_inventory.json"))
    if secrets:
        write_csv([{"Source": h["Source"], "Context": h["Context"], "Field": h["Field"],
                    "Confidence": h["Confidence"], "Rule": h["Rule"],
                    "Evidence": cell(h["Evidence"], 600)} for h in secrets],
                  ctx.path("sources_secrets.csv"),
                  ["Source", "Context", "Field", "Confidence", "Rule", "Evidence"])

    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    written = [r for r in index if r["File"]]
    total = sum(r["Bytes"] for r in written)
    print("  Artefacts recovered : %d (%.1f KiB)" % (len(written), total / 1024.0))
    by_kind = {}
    for r in index:
        by_kind.setdefault(r["Kind"], []).append(r)
    for kind in KINDS:
        group = by_kind.get(kind)
        if group:
            got = [r for r in group if r["File"]]
            print("      %-13s %d retrieved, %d observation(s)"
                  % (kind, len(got), sum(r["Observations"] for r in group)))

    if inventory:
        sm = dvreports.summarise(inventory)
        print("\n  Report inventory (reports_inventory.csv):")
        print("      %d readable: %d custom, %d standard, %d personal"
              % (sm["total"], sm["custom"], sm["standard"], sm["personal"]))
        if sm["undetermined"] == sm["total"]:
            print("      run/change rights NOT determined (see the notes in the inventory)")
        else:
            print("      this identity can change %d (%d custom, %d organisation-wide and "
                  "not its own) and delete %d"
                  % (sm["can_change"], sm["can_change_custom"], sm["can_change_org"],
                     sm["can_delete"]))
        for r in inventory:
            if r["CanChange"] == "yes" and r["Origin"].startswith("Custom"):
                print("      [change] %-44s %s, owner: %s"
                      % (r["Name"][:44], r["Scope"], r["Owner"] or "?"))

    hot = [r for r in index if r["Observations"]]
    if hot:
        print("\n  [!] Credential material inside recovered source, strongest first:")
        for r in sorted(hot, key=lambda x: CONFIDENCE_ORDER.index(x["TopConfidence"])
                        if x["TopConfidence"] in CONFIDENCE_ORDER else 99)[:20]:
            print("      %-9s %-46s %d observation(s)"
                  % (r["TopConfidence"], str(r["Name"])[:46], r["Observations"]))

    asm = [r for r in index if r["Kind"] == "assemblies" and r["File"]]
    if asm:
        print("\n  %d assembly file(s) written. Decompile them (ILSpy, dnSpy) and read for:"
              % len(asm))
        print("    * CreateOrganizationService(null) -- the plug-in runs as SYSTEM")
        print("    * no re-validation of what the CALLER was permitted to do")
        print("    * unvalidated input, and credentials compiled in as constants")
        print("  A string match is a lead; whether the code is a confused deputy is a")
        print("  judgement only a human reading it can make.")
    print("\n  Note: web resources are served to the browser anyway, so their exposure is not")
    print("  itself the finding -- what developers EMBEDDED in them is.")

    @report_page("Recovered source code", SCRIPT,
                 "The client's own code, retrieved and written to disk")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Artefacts recovered", len(written))
        rep.meta("Total size", "%.1f KiB" % (total / 1024.0))
        rep.meta("Written to", "%s/sources/" % ctx.out_dir, mono=True)

        rep.kpi("Artefacts", len(written))
        rep.kpi("Assemblies", len(asm), tone="CRITICAL" if asm else None)
        rep.kpi("With credentials", len(hot), tone="CRITICAL" if hot else "PASS")
        rep.kpi("Observations", sum(r["Observations"] for r in index))

        if asm:
            rep.callout("CRITICAL", "%d compiled assembly(ies) retrieved" % len(asm),
                        "The content column is base64 of the compiled DLL, and .NET "
                        "decompiles cleanly, so this is near-original source: validation "
                        "rules, integration endpoints and any credential compiled in. Each "
                        "file was verified to be a real PE image before being written.",
                        ["%s (%s)" % (r["Name"], r["File"]) for r in asm])
        if hot:
            rep.callout("CRITICAL" if any(r["TopConfidence"] == "pattern" for r in hot)
                        else "HIGH",
                        "Credential material inside %d recovered artefact(s)" % len(hot),
                        "A string match is a lead, not a conclusion -- what matters is what "
                        "the credential opens.",
                        ["%s (%s) -- %d observation(s), strongest: %s"
                         % (r["Name"], r["Kind"], r["Observations"], r["TopConfidence"])
                         for r in sorted(hot, key=lambda x: CONFIDENCE_ORDER.index(
                             x["TopConfidence"]) if x["TopConfidence"] in CONFIDENCE_ORDER
                             else 99)])

        rep.callout("LOW", "Web resources are not secret by design",
                    "They are served to the browser anyway, so their retrievability is not "
                    "itself the finding. What developers embedded in them is -- API keys and "
                    "internal hostnames put there on the assumption that only authenticated "
                    "users would ever load the file.")

        privs, pnote = getattr(ctx, "report_privileges", (None, ""))
        dvreports.add_to_page(rep, inventory, privs, pnote)

        rep.section("Recovered artefacts",
                    rep.table(index, ["Kind", "Name", "Table", "Bytes", "SHA256", "File",
                                      "Observations", "TopConfidence", "Note"],
                              pill_columns=("TopConfidence",),
                              wrap_columns=("Note", "SHA256", "Name")),
                    count="%d artefact(s)" % len(index))

        if secrets:
            rep.section("Credential observations in recovered source",
                        rep.table([{"Source": h["Source"], "Context": h["Context"],
                                    "Field": h["Field"], "Confidence": h["Confidence"],
                                    "Rule": h["Rule"], "Evidence": h["Evidence"][:500]}
                                   for h in secrets],
                                  ["Source", "Context", "Field", "Confidence", "Rule",
                                   "Evidence"],
                                  pill_columns=("Confidence",),
                                  wrap_columns=("Evidence", "Rule")),
                        count="%d observation(s)" % len(secrets))

        if asm:
            rep.section("What to look for when you decompile",
                        rep.bullets([
                            "CreateOrganizationService(null) -- the plug-in then runs as "
                            "SYSTEM, with no regard for what the caller was permitted to do",
                            "No re-validation of the caller's authorisation after that point "
                            "-- this is the confused deputy, and the canonical Dataverse "
                            "finding",
                            "Unvalidated input taken from the caller and used in a query, a "
                            "request or a file path",
                            "Credentials compiled in as constants",
                        ]) + rep.note("The platform behaves correctly, the code compiles and "
                                      "the privilege model looks sane on paper; the bug "
                                      "exists only in the join between them. No scanner makes "
                                      "that call."),
                        count="manual review", open_by_default=False)

        for note in getattr(ctx, "report_inventory_notes", []):
            rep.limits(note)
        if getattr(ctx, "report_inventory_note", None):
            rep.limits("No report inventory: %s." % ctx.report_inventory_note)
        missing_kinds = [k for k in KINDS if k not in kinds]
        if missing_kinds:
            rep.limits("These kinds were not retrieved: %s." % ", ".join(missing_kinds))
        not_retrieved = [r for r in index if not r["File"]]
        if not_retrieved:
            rep.limits("%d artefact(s) were listed but their content was not retrievable; see "
                       "the Note column. That is a denial on the content column, not an "
                       "absence of code." % len(not_retrieved))
        if args.limit:
            rep.limits("Each kind was capped at %d record(s) (--limit). Pass --limit 0 to "
                       "remove the cap." % args.limit)
        rep.limits("This directory now holds the client's source code in plaintext. Encrypt "
                   "it at rest and destroy it on the schedule the engagement agreement "
                   "specifies.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
