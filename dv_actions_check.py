#!/usr/bin/env python3
"""
dv_actions_check.py -- custom OData Actions                          READ-ONLY

Phases 2 and 4 of the methodology: the same inventory as dv_functions_check.py,
for the operations that change state.

ACTIONS ARE NEVER INVOKED BY THIS SCRIPT
  An Action is invoked with POST and modifies data. There is no safe probe: a
  successful call executes the operation. So reachability is DERIVED, never
  tested, and the script issues GET requests only.

  The derivation comes from the privilege model. The customapi table records an
  executeprivilegename per operation; cross-referenced against the privileges
  the identity actually holds (direct roles AND roles inherited through teams),
  that yields four verdicts:

      UNGATED       no execute privilege -- ANY authenticated principal can call
                    it. The most consequential verdict here, because a custom
                    Action usually exists precisely to do something the caller
                    could not do through table privileges alone.
      CALLABLE      the identity holds the gate
      DENIED        it does not
      UNDETERMINED  the privilege model was unreadable, or this is a classic
                    Process Action (workflow category 3), whose authorisation
                    derives from the operations it performs internally rather
                    than from an execute privilege

TWO KINDS OF ACTION, AND WHY IT MATTERS
  A Custom API Action is a compiled C# plug-in -- so its source may be
  retrievable, and --export-dll writes it out.
  A classic Process Action is declarative XAML built in the workflow designer:
  there is no C# behind it, so "no assembly" is a real distinction and not a
  failure to look. The TraceNote column records which of the two you have.

  Note that category 3 is a classic Action and category 5 is a Power Automate
  cloud flow; tooling confuses these constantly. Flows are listed separately.

OUTPUT (in --out-dir)
  actions.json / actions.csv        one row per Action, with verdict, gate,
                                    implementing class and assembly
  action_requests.http              POST skeletons with typed placeholder
                                    bodies -- GENERATED, NOT SENT. Review each
                                    one and send it only under change control.
  assemblies/<name>.dll             exported compiled code (--export-dll)
  assemblies.csv, assembly_strings.csv
  cloud_flows.csv                   category-5 flows, whose clientdata holds
                                    the full definition including HTTP headers

EXAMPLES
  python3 dv_actions_check.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_actions_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --export-dll --flow-definitions
  python3 dv_actions_check.py --base-url https://host/Org --token "$TOKEN" --all-operations
"""

import argparse
import re
import sys
from urllib.parse import urlparse

import dvops
from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word,
                      resolve_identity, resolve_privileges, walk_for_secrets, cell,
                      get_with_select, emit_report, report_page)

SCRIPT = "actions"
KIND = "Action"


def collect_flow_definitions(ctx, flows, scan=True):
    """
    Cloud flow definitions. clientdata holds the full flow including HTTP action
    headers, a well-known home for inline credentials.
    """
    rows = []
    secrets = []
    for flow in flows:
        wid = flow.get("workflowid")
        row = {"Name": flow.get("name"), "UniqueName": flow.get("uniquename"),
               "StateCode": flow.get("statecode"), "WorkflowId": wid,
               "DefinitionRetrieved": "no", "Observations": 0, "Note": ""}
        if wid and scan:
            res, _ = get_with_select(ctx.http, ctx.base_url, "workflows(%s)" % wid,
                                     ["name", "clientdata"], collection=False, timeout=90)
            if res["status"] == 200 and isinstance(res["body"], dict):
                data = res["body"].get("clientdata")
                if data:
                    row["DefinitionRetrieved"] = "yes"
                    hits = walk_for_secrets(data, "flow:%s" % flow.get("name"),
                                            flow.get("name") or "", wid)
                    row["Observations"] = len(hits)
                    secrets.extend(hits)
            else:
                row["Note"] = status_word(res)
        rows.append(row)
    return rows, secrets


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    s = ap.add_argument_group("selection")
    s.add_argument("--all-operations", action="store_true",
                   help="Include built-in platform Actions, not only custom ones")
    s.add_argument("--include", metavar="REGEX", help="Only Actions whose name matches")
    s.add_argument("--custom-prefix", metavar="P1,P2",
                   help="Extra publisher prefixes, e.g. 'new_,contoso_'")
    c = ap.add_argument_group("checks")
    c.add_argument("--no-trace", action="store_true",
                   help="Skip tracing operations to their implementing plug-in")
    c.add_argument("--flow-definitions", action="store_true",
                   help="Retrieve each cloud flow's clientdata and scan it for credentials")
    o = ap.add_argument_group("output")
    o.add_argument("--export-dll", action="store_true",
                   help="Write every retrievable plug-in assembly to assemblies/<name>.dll")
    o.add_argument("--no-skeletons", action="store_true",
                   help="Do not write action_requests.http")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse custom Action assessment")
    print("[*] Actions are POST and are NEVER invoked by this script. Only GET is sent.")

    # ---- 1. discovery ----------------------------------------------------
    print("\n[1/5] $metadata -- operation definitions")
    res, ops = dvops.fetch_metadata(ctx.http, ctx.base_url)
    if not ops:
        print("    $metadata: %s -- cannot continue without it" % status_word(res))
        finish(ctx, SCRIPT)
        sys.exit(1)
    print("    OK -- %d operation signature(s) declared" % len(ops))

    capi_res, custom_apis = dvops.fetch_custom_apis(ctx.http, ctx.base_url)
    wf_res, classic, flows = dvops.fetch_workflows(ctx.http, ctx.base_url)
    prefixes = dvops.fetch_publisher_prefixes(ctx.http, ctx.base_url)
    print("    customapis: %s (%d readable)" % (status_word(capi_res), len(custom_apis)))
    print("    workflows : %s (%d classic Action(s), %d cloud flow(s))"
          % (status_word(wf_res), len(classic), len(flows)))
    print("    publisher prefixes: %s" % (", ".join(prefixes) or "(none readable)"))
    if capi_res["status"] != 200:
        print("    [!] customapis was not readable, so execute privileges cannot be resolved "
              "and most verdicts will be UNDETERMINED -- which is a coverage gap, not a pass.")

    extra = [p.strip() for p in (args.custom_prefix or "").split(",") if p.strip()]
    dvops.classify(ops, custom_apis, classic, prefixes, extra)

    targets = [o for o in ops if o["Kind"] == KIND]
    if not args.all_operations:
        targets = [o for o in targets if o["IsCustom"]]
    if args.include:
        rx = re.compile(args.include, re.I)
        targets = [o for o in targets if rx.search(o["Name"] or "")]
    targets.sort(key=lambda o: o["Name"] or "")
    print("    --> %d %s(s) selected" % (len(targets), KIND))
    if not targets:
        print("    Nothing to assess. Try --all-operations, or --custom-prefix if the "
              "publishers table was not readable.")
        finish(ctx, SCRIPT)
        sys.exit(0)

    # ---- 2. identity and privileges --------------------------------------
    print("\n[2/5] Identity and effective privileges")
    identity = resolve_identity(ctx.http, ctx.base_url)
    privileges, method, priv_note = resolve_privileges(ctx.http, ctx.base_url, identity)
    write_json({"identity": identity, "privilege_method": method,
                "privileges": sorted(privileges) if privileges else None,
                "note": priv_note}, ctx.path("identity.json"))

    # ---- 3. verdicts ------------------------------------------------------
    print("\n[3/5] Authorisation verdict per %s (derived, never tested)" % KIND)
    rows = []
    for op in targets:
        definition = custom_apis.get(op["Name"])
        verdict, basis, required = dvops.authorization_verdict(op, definition, privileges,
                                                               priv_note)
        rows.append({
            "Name": op["Name"], "Kind": op["Kind"], "IsBound": op["IsBound"],
            "BoundTo": dvops.describe_binding(op, definition),
            "ParamCount": op["ParamCount"],
            "Parameters": ", ".join("%s: %s" % (p["name"], p["type"])
                                    for p in op["Parameters"]),
            "ReturnType": op["ReturnType"], "Origin": op["Origin"],
            "IsCustom": op["IsCustom"], "RequiredPrivilege": required or "(none)",
            "Verdict": verdict, "Basis": basis,
            "ProbeStatus": "", "ProbeMeaning": "not probed -- Actions are never invoked",
            "ImplementedBy": "", "Assembly": "", "AssemblyVersion": "",
            "SourceAccessible": "", "AssemblyFile": "", "AssemblyBytes": "", "TraceNote": "",
        })
    for r in rows:
        marker = "[!]" if r["Verdict"] in ("UNGATED", "CALLABLE") else "   "
        print("    %s %-12s %-40s %s" % (marker, r["Verdict"], r["Name"][:40], r["Basis"][:52]))

    # ---- 4. implementation and assemblies ---------------------------------
    assemblies = {}
    if args.no_trace:
        print("\n[4/5] Implementation trace skipped (--no-trace)")
    else:
        print("\n[4/5] Tracing %s(s) to the C# that implements them" % KIND)
        traced, assembly_ids, notes = dvops.trace_implementations(
            ctx.http, ctx.base_url, [r["Name"] for r in rows])
        assemblies = dvops.export_assemblies(ctx, assembly_ids, export=args.export_dll)
        for r in rows:
            t = traced.get(r["Name"]) or {}
            r["ImplementedBy"] = t.get("ImplementedBy", "")
            r["Assembly"] = t.get("Assembly", "")
            r["TraceNote"] = t.get("TraceNote", "")
            if r["Origin"].startswith("classic") and not r["ImplementedBy"]:
                r["TraceNote"] = ("classic Process Action -- declarative XAML, no C# assembly "
                                  "exists to retrieve")
            info = assemblies.get(t.get("AssemblyId")) or {}
            r["SourceAccessible"] = info.get("SourceAccessible", "")
            r["AssemblyVersion"] = info.get("Version", "")
            r["AssemblyFile"] = info.get("File", "")
            r["AssemblyBytes"] = info.get("Bytes", "")
        if notes:
            print("    trace gaps: %s" % "; ".join(sorted(set(notes))))
        if not args.export_dll and any(i.get("SourceAccessible") == "yes"
                                       for i in assemblies.values()):
            print("    Pass --export-dll to write the retrievable assemblies to disk.")

    # ---- 5. cloud flows ---------------------------------------------------
    flow_rows, flow_secrets = ([], [])
    if flows:
        print("\n[5/5] Power Automate cloud flows (workflow category 5): %d" % len(flows))
        flow_rows, flow_secrets = collect_flow_definitions(ctx, flows, args.flow_definitions)
        if args.flow_definitions:
            got = sum(1 for f in flow_rows if f["DefinitionRetrieved"] == "yes")
            print("    %d of %d definition(s) retrieved, %d credential observation(s)"
                  % (got, len(flow_rows), len(flow_secrets)))
            for f in flow_rows:
                if f["Observations"]:
                    print("    [!] %-48s %d observation(s)"
                          % ((f["Name"] or "")[:48], f["Observations"]))
        else:
            print("    Pass --flow-definitions to retrieve clientdata and scan it.")
            for f in flow_rows[:10]:
                print("        %s" % (f["Name"] or f["UniqueName"]))
    else:
        print("\n[5/5] No Power Automate cloud flows were visible.")

    # ---- outputs ----------------------------------------------------------
    write_json(rows, ctx.path("actions.json"))
    write_csv([{k: cell(v, 2000) for k, v in r.items()} for r in rows],
              ctx.path("actions.csv"), dvops.OPERATION_COLUMNS)
    if flow_rows:
        write_csv(flow_rows, ctx.path("cloud_flows.csv"),
                  ["Name", "UniqueName", "StateCode", "WorkflowId", "DefinitionRetrieved",
                   "Observations", "Note"])
    if flow_secrets:
        write_csv([{"Source": h["Source"], "Field": h["Field"], "Confidence": h["Confidence"],
                    "Rule": h["Rule"], "Evidence": h["Evidence"]} for h in flow_secrets],
                  ctx.path("flow_definition_secrets.csv"),
                  ["Source", "Field", "Confidence", "Rule", "Evidence"])

    if assemblies:
        write_csv([{"Name": a["Name"], "AssemblyId": a["AssemblyId"], "Version": a["Version"],
                    "PublicKeyToken": a["PublicKeyToken"], "IsolationMode": a["IsolationMode"],
                    "SourceAccessible": a["SourceAccessible"], "Bytes": a["Bytes"],
                    "SHA256": a["SHA256"], "File": a["File"],
                    "CredentialStrings": len(a["Secrets"]), "Note": a["Note"]}
                   for a in assemblies.values()],
                  ctx.path("assemblies.csv"),
                  ["Name", "AssemblyId", "Version", "PublicKeyToken", "IsolationMode",
                   "SourceAccessible", "Bytes", "SHA256", "File", "CredentialStrings", "Note"])
        strings = [{"Assembly": a["Name"], "Field": h["Field"], "Confidence": h["Confidence"],
                    "Rule": h["Rule"], "Evidence": h["Evidence"]}
                   for a in assemblies.values() for h in a["Secrets"]]
        if strings:
            write_csv(strings, ctx.path("assembly_strings.csv"),
                      ["Assembly", "Field", "Confidence", "Rule", "Evidence"])

    if not args.no_skeletons:
        ops_by_name = {o["Name"]: o for o in targets}
        p = urlparse(ctx.base_url)
        path = dvops.write_skeletons(ctx, rows, ops_by_name, dvops.entity_set_index(ctx),
                                     "action_requests.http", p.netloc, p.path.rstrip("/"))
        print("\n[*] POST skeletons written (NOT sent): %s" % path)

    # ---- summary -----------------------------------------------------------
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    by_verdict = {}
    for r in rows:
        by_verdict.setdefault(r["Verdict"], []).append(r)
    for v in ("UNGATED", "CALLABLE", "DENIED", "UNDETERMINED"):
        if by_verdict.get(v):
            print("  %-13s %d" % (v, len(by_verdict[v])))

    ungated = by_verdict.get("UNGATED", [])
    if ungated:
        print("\n  [!] %d state-changing Action(s) define NO execute privilege. Any "
              "authenticated" % len(ungated))
        print("      principal can call them. Where such an operation performs privileged work")
        print("      internally, it bypasses the table-level security model entirely and will")
        print("      not appear in any review of security roles:")
        for r in ungated[:15]:
            print("      %-44s %s" % (r["Name"][:44], r["ImplementedBy"][:30]))

    exposed = [r for r in rows if r["SourceAccessible"] == "yes"]
    if exposed:
        print("\n  [!] Compiled source retrievable for %d Action(s):" % len(exposed))
        for r in exposed[:15]:
            print("      %-38s %-30s %s"
                  % (r["Name"][:38], r["ImplementedBy"][:30],
                     r["AssemblyFile"] or "(not written)"))

    classic_rows = [r for r in rows if r["Origin"].startswith("classic")]
    if classic_rows:
        print("\n  %d classic Process Action(s) -- declarative, no C# to recover. Their "
              "authorisation" % len(classic_rows))
        print("  comes from what they do internally and has to be reviewed in the designer.")

    undet = by_verdict.get("UNDETERMINED", [])
    if undet:
        print("\n  %d verdict(s) UNDETERMINED -- a coverage gap, NOT a pass. Each needs the "
              "gate confirmed manually." % len(undet))

    print("\n  Manual follow-up, which no scanner can do: for each Action, compare the privilege")
    print("  it REQUIRES against the privilege it EXERCISES. The gap between those two is where")
    print("  the findings are -- a plug-in running as SYSTEM that acts on caller-supplied input")
    print("  without re-checking the caller is a confused deputy, and the platform, the code and")
    print("  the role model each look correct in isolation.")
    print("\n  Sending a POST skeleton MODIFIES DATA. Agreed change window and rollback plan only.")

    @report_page("Custom OData Actions", SCRIPT,
                 "State-changing operations. Never invoked -- reachability is derived "
                 "from the privilege model")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Identity", identity.get("FullName") or "?")
        rep.meta("Privilege source", method or "none")
        rep.meta("Actions assessed", len(rows))
        rep.meta("Actions invoked", "none -- only GET was sent")

        rep.callout("LOW", "Nothing on this page was executed",
                    "An Action is invoked with POST and modifies data, so there is no safe "
                    "probe: a successful call performs the operation. Every verdict here is "
                    "derived from the execute privilege recorded against each Custom API, "
                    "cross-referenced with the privileges this identity holds. The request "
                    "skeletons are text for a human to review.")

        dvops.report_operations(rep, rows, assemblies, KIND, privileges, priv_note)

        if classic_rows:
            rep.section("Classic Process Actions",
                        rep.table([{"Name": r["Name"], "Verdict": r["Verdict"],
                                    "Basis": r["Basis"], "TraceNote": r["TraceNote"]}
                                   for r in classic_rows],
                                  ["Name", "Verdict", "Basis", "TraceNote"],
                                  pill_columns=("Verdict",),
                                  wrap_columns=("Basis", "TraceNote"))
                        + rep.note("These are declarative XAML built in the workflow "
                                   "designer, so there is no C# to recover -- 'no assembly' "
                                   "is a real distinction here, not a failure to look. Their "
                                   "authorisation derives from the operations they perform "
                                   "internally and has to be reviewed in the designer."),
                        count="%d action(s)" % len(classic_rows), open_by_default=False)

        if flow_rows:
            rep.section("Power Automate cloud flows",
                        rep.table(flow_rows, ["Name", "UniqueName", "StateCode",
                                              "DefinitionRetrieved", "Observations", "Note"],
                                  pill_columns=("DefinitionRetrieved",))
                        + rep.note("Category 5 is a cloud flow; category 3 is a classic "
                                   "Action. The clientdata column holds the full flow "
                                   "definition including HTTP action headers, a well-known "
                                   "home for inline credentials."),
                        count="%d flow(s)" % len(flow_rows), open_by_default=False)

        if flow_secrets:
            rep.section("Credential material in flow definitions",
                        rep.table([{"Source": h["Source"], "Field": h["Field"],
                                    "Confidence": h["Confidence"], "Rule": h["Rule"],
                                    "Evidence": h["Evidence"][:400]} for h in flow_secrets],
                                  ["Source", "Field", "Confidence", "Rule", "Evidence"],
                                  pill_columns=("Confidence",),
                                  wrap_columns=("Evidence", "Rule")),
                        count="%d observation(s)" % len(flow_secrets))

        if not args.no_skeletons:
            rep.section("Request skeletons",
                        rep.note("action_requests.http holds a POST skeleton per Action, "
                                 "built from retrieved metadata with typed placeholder "
                                 "bodies. Bound operations use the namespace-qualified OData "
                                 "form with the binding parameter expressed in the URL path "
                                 "rather than the body.")
                        + rep.code_block(
                            "SENDING ONE OF THESE MODIFIES DATA.\n"
                            "Review each request, then send it only under an agreed change "
                            "window with a rollback plan.\n"
                            "Write and modify testing is the other half of an authorisation "
                            "assessment and is out of scope for this read-only methodology."),
                        count="generated, not sent", open_by_default=False)

        if capi_res["status"] != 200:
            rep.limits("The customapis table was not readable (%s), so execute privileges "
                       "could not be resolved and most verdicts are UNDETERMINED."
                       % status_word(capi_res))
        if not args.export_dll:
            rep.limits("Assemblies were not written to disk (--export-dll).")
        if args.no_trace:
            rep.limits("The implementation trace was skipped (--no-trace).")
        if not args.flow_definitions:
            rep.limits("Cloud flow definitions were not retrieved (--flow-definitions), so "
                       "their clientdata was not scanned for inline credentials.")
        if not args.all_operations:
            rep.limits("Only operations identified as custom were assessed; pass "
                       "--all-operations to include built-in platform Actions.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
