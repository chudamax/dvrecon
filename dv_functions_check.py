#!/usr/bin/env python3
"""
dv_functions_check.py -- custom OData Functions                      READ-ONLY

Phases 2 and 4 of the methodology. Lists every custom Function, decides who can call
each one, traces it to the compiled C# that implements it, and exports those
assemblies to the file system.

WHY FUNCTIONS CAN BE PROBED AND ACTIONS CANNOT
  A Function is invoked with GET and is side-effect-free by OData convention,
  so calling one settles its authorisation directly. The status code says more
  than callable/denied:

      200  CALLABLE    it executed and returned data
      400  AUTHORISED  the authorisation check PASSED; only the parameters were
                       rejected -- proof of access without the operation having
                       returned anything, which is what makes it safe to assess
                       parameterised Functions and not just zero-argument ones
      403  DENIED      the identity lacks the gating privilege
      500  AUTHORISED  it ran and failed internally, so the gate was passed

  Where the probe and the privilege model disagree, the probe wins -- and the
  disagreement is itself a lead, because something gates the operation beyond
  the privilege recorded against it.

  THE ONE SOFT EDGE: the OData specification says Functions are side-effect
  free, and Dataverse surfaces a custom operation as a Function only when its
  author marked it as one -- but nothing stops that author's C# from writing to
  the database anyway. Probing is therefore safe BY CONVENTION, not by
  enforcement. --probe is opt-in for exactly that reason.

SOURCE RECOVERY
  A custom Function is in practice always a Custom API, which means a compiled
  .NET assembly. With --export-dll each retrievable assembly is base64-decoded,
  verified to be a real PE image and written to assemblies/<name>.dll, ready for
  ILSpy or dnSpy. Read it for CreateOrganizationService(null) (runs as SYSTEM),
  missing re-validation of the caller, unvalidated input and embedded secrets.

OUTPUT (in --out-dir)
  functions.json / functions.csv    one row per Function, with verdict, gate,
                                    implementing class, assembly and whether
                                    its source was retrievable
  assemblies/<name>.dll             the exported compiled code
  assemblies.csv                    per assembly: size, SHA-256, file, strings
  assembly_strings.csv              credential-shaped strings found inside
  function_requests.http            ready-to-review GET requests

EXAMPLES
  python3 dv_functions_check.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --probe --export-dll
  python3 dv_functions_check.py --base-url https://host/Org --token "$TOKEN" --all-operations
"""

import argparse
import sys
from urllib.parse import urlparse

import dvops
from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word, api,
                      resolve_identity, resolve_privileges, walk_for_secrets, cell,
                      access_state, error_message, emit_report, report_page)

SCRIPT = "functions"
KIND = "Function"


def probe_function(ctx, op):
    """
    One GET per Function. Unbound only: a bound Function needs a real record id,
    and inventing one would test the id rather than the authorisation.
    """
    entity_sets = dvops.entity_set_index(ctx)
    method, path, _, _ = dvops.build_request(op, entity_sets, org_path="")
    res = ctx.http.get("%s%s" % (ctx.base_url, path), timeout=60)
    status = res["status"]
    meaning = dvops.PROBE_MEANING.get(status, "HTTP %s -- interpret manually" % status)
    if res["error"]:
        meaning = "request failed: %s" % res["error"][:70]
    verdict = ("CALLABLE" if status in (200, 400, 500)
               else "DENIED" if status in (401, 403) else "")
    secrets = []
    if status == 200 and res["body"] is not None:
        secrets = walk_for_secrets(res["body"], "function:%s" % op["Name"], op["Name"])
    return status, meaning, verdict, secrets, res


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    s = ap.add_argument_group("selection")
    s.add_argument("--all-operations", action="store_true",
                   help="Include built-in platform Functions, not only custom ones")
    s.add_argument("--include", metavar="REGEX", help="Only Functions whose name matches")
    s.add_argument("--custom-prefix", metavar="P1,P2",
                   help="Extra publisher prefixes, e.g. 'new_,contoso_'")
    a = ap.add_argument_group("active checks")
    a.add_argument("--probe", action="store_true",
                   help="CALL each unbound custom Function over GET. Side-effect-free by OData "
                        "convention, not by enforcement -- see the header. Opt-in.")
    a.add_argument("--probe-bound", action="store_true",
                   help="Also probe bound Functions, using a record id from entities.json")
    a.add_argument("--no-trace", action="store_true",
                   help="Skip tracing operations to their implementing plug-in")
    o = ap.add_argument_group("output")
    o.add_argument("--export-dll", action="store_true",
                   help="Write every retrievable plug-in assembly to assemblies/<name>.dll")
    o.add_argument("--skeletons", action="store_true",
                   help="Write function_requests.http")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse custom Function assessment")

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
    print("    customapis: %s (%d readable)"
          % (status_word(capi_res), len(custom_apis)))
    print("    workflows : %s (%d classic Action(s), %d cloud flow(s))"
          % (status_word(wf_res), len(classic), len(flows)))
    print("    publisher prefixes: %s" % (", ".join(prefixes) or "(none readable)"))

    extra = [p.strip() for p in (args.custom_prefix or "").split(",") if p.strip()]
    dvops.classify(ops, custom_apis, classic, prefixes, extra)

    targets = [o for o in ops if o["Kind"] == KIND]
    if not args.all_operations:
        targets = [o for o in targets if o["IsCustom"]]
    if args.include:
        import re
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

    # ---- 3. authorisation verdict ----------------------------------------
    print("\n[3/5] Authorisation verdict per %s" % KIND)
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
            "Verdict": verdict, "Basis": basis, "ProbeStatus": "", "ProbeMeaning": "",
            "ImplementedBy": "", "Assembly": "", "AssemblyVersion": "",
            "SourceAccessible": "", "AssemblyFile": "", "AssemblyBytes": "", "TraceNote": "",
        })
    for r in rows:
        marker = "[!]" if r["Verdict"] in ("UNGATED", "CALLABLE") else "   "
        print("    %s %-12s %-40s %s" % (marker, r["Verdict"], r["Name"][:40], r["Basis"][:52]))

    # ---- 4. probe ---------------------------------------------------------
    probe_secrets = []
    if args.probe:
        pool = [o for o in targets if not o["IsBound"] or args.probe_bound]
        print("\n[4/5] Probing %d %s(s) over GET -- side-effect-free BY CONVENTION"
              % (len(pool), KIND))
        by_name = {r["Name"]: r for r in rows}
        for op in pool:
            status, meaning, verdict, secrets, _ = probe_function(ctx, op)
            r = by_name[op["Name"]]
            r["ProbeStatus"] = status if status is not None else ""
            r["ProbeMeaning"] = meaning
            probe_secrets.extend(secrets)
            if verdict:
                model = r["Verdict"]
                if model in ("CALLABLE", "DENIED", "UNGATED") and model != verdict:
                    # The probe is observation; the model was inference.
                    r["Basis"] = ("probed over GET: HTTP %s -- NOTE: the privilege model "
                                  "predicted %s (%s), so a further gate applies beyond the "
                                  "recorded execute privilege" % (status, model, r["Basis"]))
                else:
                    r["Basis"] = "probed over GET: HTTP %s" % status
                r["Verdict"] = verdict
            marker = "[!]" if verdict == "CALLABLE" else "   "
            print("    %s %-44s %-5s %s" % (marker, "%s()" % op["Name"][:42],
                                            status if status is not None else "ERR",
                                            meaning[:56]))
            if secrets:
                print("        %d credential observation(s) in the response" % len(secrets))
    else:
        print("\n[4/5] Probe skipped -- pass --probe to call each Function over GET.")
        print("      Without it, Function verdicts rest on the privilege model alone.")

    # ---- 5. implementation and assemblies ---------------------------------
    assemblies = {}
    if args.no_trace:
        print("\n[5/5] Implementation trace skipped (--no-trace)")
    else:
        print("\n[5/5] Tracing %s(s) to the C# that implements them" % KIND)
        names = [r["Name"] for r in rows]
        traced, assembly_ids, notes = dvops.trace_implementations(ctx.http, ctx.base_url, names)
        assemblies = dvops.export_assemblies(ctx, assembly_ids, export=args.export_dll)
        for r in rows:
            t = traced.get(r["Name"]) or {}
            r["ImplementedBy"] = t.get("ImplementedBy", "")
            r["Assembly"] = t.get("Assembly", "")
            r["TraceNote"] = t.get("TraceNote", "")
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

    # ---- outputs ----------------------------------------------------------
    write_json(rows, ctx.path("functions.json"))
    write_csv([{k: cell(v, 2000) for k, v in r.items()} for r in rows],
              ctx.path("functions.csv"), dvops.OPERATION_COLUMNS)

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

    if probe_secrets:
        write_csv([{"Source": h["Source"], "Field": h["Field"], "Confidence": h["Confidence"],
                    "Rule": h["Rule"], "Evidence": h["Evidence"]} for h in probe_secrets],
                  ctx.path("function_response_secrets.csv"),
                  ["Source", "Field", "Confidence", "Rule", "Evidence"])

    if args.skeletons:
        ops_by_name = {o["Name"]: o for o in targets}
        p = urlparse(ctx.base_url)
        path = dvops.write_skeletons(ctx, rows, ops_by_name, dvops.entity_set_index(ctx),
                                     "function_requests.http", p.netloc, p.path.rstrip("/"))
        print("\n[*] Request skeletons: %s" % path)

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
        print("\n  [!] %d %s(s) define no execute privilege -- callable by ANY authenticated "
              "principal:" % (len(ungated), KIND))
        for r in ungated[:15]:
            print("      %s" % r["Name"])

    exposed = [r for r in rows if r["SourceAccessible"] == "yes"]
    if exposed:
        print("\n  [!] Compiled source retrievable for %d %s(s):" % (len(exposed), KIND))
        for r in exposed[:15]:
            print("      %-38s %-30s %s"
                  % (r["Name"][:38], r["ImplementedBy"][:30], r["AssemblyFile"] or "(not written)"))
        reachable = [r for r in exposed if r["Verdict"] in ("CALLABLE", "UNGATED")]
        if reachable:
            print("\n      %d of these are ALSO callable by this identity -- the operation can "
                  "be both read and invoked:" % len(reachable))
            for r in reachable[:10]:
                print("        %s" % r["Name"])

    undet = by_verdict.get("UNDETERMINED", [])
    if undet:
        print("\n  %d verdict(s) UNDETERMINED -- not a pass. Probe them (--probe) or confirm "
              "the gate manually." % len(undet))

    print("\n  Manual follow-up, which no scanner can do: decompile the exported assemblies and")
    print("  read them for CreateOrganizationService(null) -- which runs as SYSTEM -- for a")
    print("  missing re-check of the caller's authorisation, and for unvalidated input. Whether")
    print("  a gate is APPROPRIATE for what the operation does cannot be inferred from its name.")

    @report_page("Custom OData Functions", SCRIPT,
                 "Who can call each custom Function, what implements it, and whether its "
                 "compiled source was retrievable")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Identity", identity.get("FullName") or "?")
        rep.meta("Privilege source", method or "none")
        rep.meta("Functions assessed", len(rows))
        rep.meta("Probed over GET", "yes" if args.probe else "no (--probe not passed)")

        dvops.report_operations(rep, rows, assemblies, KIND, privileges, priv_note,
                                probe_secrets)

        if args.probe:
            disagreements = [r for r in rows if "NOTE: the privilege model predicted"
                             in (r["Basis"] or "")]
            if disagreements:
                rep.callout("HIGH", "The probe and the privilege model disagree for %d "
                            "Function(s)" % len(disagreements),
                            "Observed behaviour beats inference, so the probe's verdict "
                            "stands -- but the disagreement is itself a lead: something "
                            "gates these operations beyond the execute privilege recorded "
                            "against them.",
                            [r["Name"] for r in disagreements])
            rep.section("How to read the probe status",
                        rep.bullets([
                            "200 -- callable: the operation executed and returned data",
                            "400 -- AUTHORISED: the authorisation check passed and only the "
                            "supplied parameters were rejected, which proves access without "
                            "the operation returning anything",
                            "403 -- denied: the identity lacks the gating privilege",
                            "500 -- authorised: it executed and failed internally, so the "
                            "gate was passed",
                        ]) + rep.note("That 400 is proof of access is what makes it possible "
                                      "to assess parameterised Functions safely, rather than "
                                      "only zero-argument ones."),
                        count="status codes", open_by_default=False)
        else:
            rep.limits("Functions were not probed (--probe), so their verdicts rest on the "
                       "privilege model alone rather than on observed behaviour.")
        if not args.export_dll:
            rep.limits("Assemblies were not written to disk (--export-dll), so retrievable "
                       "source was detected but not captured for decompilation.")
        if args.no_trace:
            rep.limits("The implementation trace was skipped (--no-trace), so no operation "
                       "was resolved to the code behind it.")
        if not args.all_operations:
            rep.limits("Only operations identified as custom were assessed; pass "
                       "--all-operations to include built-in platform Functions.")
        rep.limits("Probing a Function is safe BY CONVENTION, not by enforcement: OData says "
                   "Functions are side-effect-free and Dataverse surfaces an operation as a "
                   "Function only when its author marked it as one, but nothing prevents that "
                   "author's C# from writing to the database anyway.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
