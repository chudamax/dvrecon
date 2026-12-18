#!/usr/bin/env python3
"""
dv_assemblies_map.py -- what each plug-in assembly DOES and how to run it    READ-ONLY

dv_sources_check.py (and dvops.export_assemblies, used by dv_functions_check.py
and dv_actions_check.py) recover the compiled bytes of every plug-in assembly.
That answers "is the code retrievable"; it does not answer the next question an
assessor or a developer actually has: for a given DLL, what does it DO, and how
would you (or an attacker) actually invoke that functionality?

This script answers that in the other direction from dvops.trace_implementations
(which starts from a known custom Function/Action and finds its assembly). Here
we start from EVERY plug-in type registered in the environment and resolve:

  * Is it wired to a Custom API (callable from the Web API)? If so: which one,
    is it a GET (Function) or a POST (Action), what privilege gates it, does
    the tested identity hold that privilege, and what does the actual HTTP
    request look like (built from the same $metadata + build_request() logic
    dv_actions_check.py and dv_functions_check.py use for their skeletons)?
  * Is it wired to an SDK message processing step (an ordinary Create / Update
    / Delete / custom-message trigger)? If so: on which table, which stage
    (pre-validation / pre-operation / post-operation), sync or async, does it
    run impersonating someone other than the caller, and what pre/post images
    does it request?
  * Is it a classic Workflow Activity (usable as a step inside classic
    workflows or Business Process Flows, but never callable directly)?
  * Or is nothing registered against it at all -- in which case it is either
    dead code, registered as something this script does not enumerate (a PCF
    control, a canvas-app component), or the registration tables were denied.

Every one of those four lookups can be independently denied, exactly like the
rest of this toolkit: the output always says WHICH link broke, never silently
reads a denial as "nothing is registered".

OUTPUT (in --out-dir)
  assemblies_map.csv/.json        one row per ASSEMBLY: counts by category,
                                  isolation mode, and the exported file if one
                                  already exists in this --out-dir
  assemblies_map_types.csv        one row per plug-in TYPE (class): what it is
                                  wired to and, in plain text, how to run it
  assemblies_map_steps.csv        one row per registered STEP: message, table,
                                  stage, mode, impersonation, images -- the
                                  detail the Types sheet summarises

By default, this script shows only CUSTOM assemblies, plug-in types and Custom
APIs: those with ismanaged=False, Dataverse's own definition of "unmanaged",
i.e. built directly in this environment rather than arrived packaged in any
managed solution (the org's own or a third party's). Plug-in assemblies are not
a Microsoft-shipped registry to begin with -- the platform's own logic is not
rows in this table at all -- so this narrows an already-custom table further,
to "not from any packaged solution". Pass --no-custom-only to also see managed
ones. If a table does not expose ismanaged at all, that table is shown
unfiltered regardless, with a note explaining why.

EXAMPLES
  python3 dv_assemblies_map.py --base-url https://host/Org --cookie-file s.cookie
  python3 dv_assemblies_map.py --base-url https://host/Org --cookie-file s.cookie \\
      --html --export
  python3 dv_assemblies_map.py --base-url https://host/Org --cookie-file s.cookie \\
      --no-custom-only --html
"""

import argparse
import re
from urllib.parse import urlparse

import dvops
from dvcommon import (add_common_args, setup, finish, write_csv, write_json, status_word, api,
                      get_with_select, odata_or, emit_report, report_page, resolve_identity,
                      resolve_privileges, load_json_if_exists)

SCRIPT = "assemblies_map"

STAGE_LABELS = {10: "Pre-validation", 20: "Pre-operation", 40: "Post-operation"}
MODE_LABELS = {0: "Synchronous", 1: "Asynchronous"}
IMAGE_TYPE_LABELS = {0: "PreImage", 1: "PostImage", 2: "Both"}
ISOLATION_LABELS = {1: "None -- runs outside the sandbox (full trust)", 2: "Sandbox"}

ASSEMBLY_COLUMNS = ["Assembly", "AssemblyId", "Version", "IsolationMode", "SourceType",
                    "TypeCount", "CustomApiTypeCount", "TriggerTypeCount",
                    "WorkflowActivityTypeCount", "UnregisteredTypeCount", "File", "Note"]
TYPE_COLUMNS = ["Assembly", "AssemblyId", "TypeName", "FriendlyName", "PluginTypeId",
               "IsWorkflowActivity", "RunHow", "HowToRun", "CustomApiNames",
               "TriggerMessages", "Enabled", "Note"]
STEP_COLUMNS = ["Assembly", "TypeName", "Message", "Entity", "Stage", "Mode", "Rank", "State",
               "Impersonates", "Images", "StepId"]


def _batched(ids, batch=40):
    ids = list(ids)
    for i in range(0, len(ids), batch):
        yield ids[i:i + batch]


def fetch_table(ctx, table, fields, query="", label=None, max_pages=10):
    """
    get_with_select, returning (rows or None, note, fields_used). None for rows
    means UNDETERMINED. fields_used lets a caller tell whether an optional
    column it asked for (e.g. "ismanaged") actually survived, versus being
    silently dropped because this server does not recognise it.
    """
    res, used = get_with_select(ctx.http, ctx.base_url, table, fields, query=query,
                                max_pages=max_pages, timeout=120)
    if res["status"] != 200:
        return None, "%s: %s" % (label or table, status_word(res)), used
    return res.get("rows", []), "", used


def filter_unmanaged(rows, used_fields, label, notes, active):
    """
    When --custom-only is active, keeps only rows with ismanaged == False.
    If this server did not expose "ismanaged" on this table at all, the
    filter cannot be applied -- that is recorded as a limitation and every row
    is kept (fail open to "show everything", not to an empty, misleadingly
    "clean" result).
    """
    if not active:
        return rows
    if "ismanaged" not in used_fields:
        notes.append("Custom-only filtering is active by default, but this server does not expose "
                     "%s.ismanaged, so it could not be filtered -- showing all of them"
                     % label)
        return rows
    return [r for r in rows if r.get("ismanaged") is False]


def fetch_by_id_batched(ctx, table, id_field, ids, fields, label=None):
    """
    Same table, fetched in batches of matching ids (sdkmessagefilters,
    sdkmessageprocessingsteps, step images -- anything keyed by a list of GUIDs
    this script already knows about). Returns (rows or None, note). A table
    that is readable in principle but returns zero matches is [] with no note;
    a genuine denial is None with the status word that explains it.
    """
    ids = sorted({i for i in ids if i})
    if not ids:
        return [], ""
    rows = []
    for chunk in _batched(ids):
        res, _ = get_with_select(ctx.http, ctx.base_url, table, fields,
                                 query="$filter=%s" % odata_or(id_field, chunk, quoted=False),
                                 max_pages=5, timeout=90)
        if res["status"] != 200:
            return None, "%s: %s" % (label or table, status_word(res))
        rows.extend(res.get("rows", []))
    return rows, ""


def fetch_custom_apis_with_type(ctx):
    """
    customapis, with the lookup to the implementing plugintype. The lookup's
    navigation property name is not guaranteed identical across versions, so
    this is tried as its own request (not dvops.fetch_custom_apis, which does
    not ask for it) and get_with_select already drops it if the server does
    not recognise it -- recorded here as a limitation rather than a crash.
    """
    fields = ["customapiid", "uniquename", "name", "isfunction", "executeprivilegename",
             "bindingtype", "boundentitylogicalname", "isprivate", "_plugintypeid_value",
             "ismanaged"]
    res, used = get_with_select(ctx.http, ctx.base_url, "customapis", fields, max_pages=5)
    if res["status"] != 200:
        return None, [], "customapis: %s" % status_word(res), used
    rows = res.get("rows", [])
    note = ("" if "_plugintypeid_value" in used else
           "customapis was readable, but this server did not recognise the plugin-type lookup "
           "column, so Custom APIs could not be matched to the plug-in types that implement "
           "them (CustomApiNames below will be empty even where one exists)")
    return rows, rows, note, used


def fetch_classic_workflow_text(ctx, limit=500):
    """
    Classic process (category < 5) xaml, for a best-effort substring match
    against plug-in type names: a custom Workflow Activity is placed into a
    classic workflow by name, and that is the only record of the link other
    than opening the workflow designer by hand.
    """
    res, _ = get_with_select(ctx.http, ctx.base_url, "workflows",
                             ["workflowid", "name", "category", "xaml"],
                             query="$filter=category lt 5&$top=%d" % limit, max_pages=3,
                             timeout=120)
    if res["status"] != 200:
        return None, "workflows (xaml): %s" % status_word(res)
    return [(w.get("name") or w.get("workflowid"), w.get("xaml") or "")
            for w in res.get("rows", []) if w.get("xaml")], ""


def locate_existing_export(ctx, name):
    """
    A path to an already-exported DLL for this assembly name, read back from
    sources_index.csv (dv_sources_check.py --only assemblies) or assemblies.csv
    (dv_actions_check.py / dv_functions_check.py --export-dll) if either was
    written into this same --out-dir. Never fetches content itself.
    """
    import csv
    import os
    for fname, name_col, file_col, kind_col, kind_val in (
            ("sources_index.csv", "Name", "File", "Kind", "assemblies"),
            ("assemblies.csv", "Name", "File", None, None)):
        path = ctx.path(fname)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, newline="", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    if kind_col and row.get(kind_col) != kind_val:
                        continue
                    if row.get(name_col) == name and row.get(file_col):
                        return row[file_col]
        except OSError:
            continue
    return ""


def build_map(ctx, args):
    """
    Returns (assembly_rows, type_rows, step_rows, notes, identity). Every
    lookup degrades independently; `notes` lists every table that could not be
    read in full, in order, so a caller can tell a clean result from a result
    with a gap in it.
    """
    notes = []
    custom_only = bool(getattr(args, "custom_only", False))

    asm_rows, err, asm_used = fetch_table(
        ctx, "pluginassemblies",
        ["pluginassemblyid", "name", "version", "isolationmode", "sourcetype",
         "publickeytoken", "description", "ismanaged"],
        query="$top=%d" % (args.limit or 500))
    if asm_rows is None:
        notes.append(err)
        return [], [], [], notes, None
    # Always keep the full, unfiltered map for name lookups, so a plug-in type whose
    # assembly was excluded by --custom-only (or that was itself later filtered below)
    # still resolves to a real assembly name instead of a bare GUID.
    asm_by_id = {a["pluginassemblyid"]: a for a in asm_rows if a.get("pluginassemblyid")}
    print("    %d plug-in assembly(ies) readable" % len(asm_rows))
    asm_rows_out = filter_unmanaged(asm_rows, asm_used, "pluginassemblies", notes, custom_only)

    pt_rows, err, pt_used = fetch_table(
        ctx, "plugintypes",
        ["plugintypeid", "typename", "friendlyname", "_pluginassemblyid_value",
         "isworkflowactivity", "workflowactivitygroupname", "ismanaged"],
        query="$top=%d" % (args.limit or 2000))
    if pt_rows is None:
        notes.append(err)
        pt_rows = []
    print("    %d plug-in type(s) (class) readable" % len(pt_rows))
    full_type_count_by_asm = {}
    for p in pt_rows:
        a = p.get("_pluginassemblyid_value")
        if a:
            full_type_count_by_asm[a] = full_type_count_by_asm.get(a, 0) + 1
    pt_rows = filter_unmanaged(pt_rows, pt_used, "plugintypes", notes, custom_only)
    if custom_only:
        print("    %d plug-in type(s) remain after --custom-only" % len(pt_rows))
    pt_ids = [p["plugintypeid"] for p in pt_rows if p.get("plugintypeid")]

    steps, err = fetch_by_id_batched(ctx, "sdkmessageprocessingsteps", "_plugintypeid_value",
                                     pt_ids,
                                     ["sdkmessageprocessingstepid", "name", "stage", "mode",
                                      "rank", "statecode", "_sdkmessageid_value",
                                      "_sdkmessagefilterid_value", "_plugintypeid_value",
                                      "impersonatinguserid", "supporteddeployment"],
                                     label="sdkmessageprocessingsteps")
    if steps is None:
        notes.append(err)
        steps = []
    print("    %d SDK message processing step(s) readable" % len(steps))
    steps_by_type = {}
    for s in steps:
        steps_by_type.setdefault(s.get("_plugintypeid_value"), []).append(s)

    msg_rows, err, _ = fetch_table(ctx, "sdkmessages", ["sdkmessageid", "name"])
    if msg_rows is None:
        notes.append(err)
        msg_rows = []
    msg_name_by_id = {m["sdkmessageid"]: m.get("name") for m in msg_rows
                      if m.get("sdkmessageid")}

    filter_ids = {s.get("_sdkmessagefilterid_value") for s in steps}
    filt_rows, err = fetch_by_id_batched(ctx, "sdkmessagefilters", "sdkmessagefilterid",
                                        filter_ids,
                                        ["sdkmessagefilterid", "primaryobjecttypecode"],
                                        label="sdkmessagefilters")
    filt_denied = filt_rows is None
    if filt_denied:
        notes.append(err + " -- trigger entity names could not be resolved; the Message "
                     "column is still accurate, Entity will read '(unknown)'")
        filt_rows = []
    filt_by_id = {f["sdkmessagefilterid"]: f for f in filt_rows if f.get("sdkmessagefilterid")}

    step_ids = [s["sdkmessageprocessingstepid"] for s in steps
               if s.get("sdkmessageprocessingstepid")]
    images, err = fetch_by_id_batched(ctx, "sdkmessageprocessingstepimages",
                                      "_sdkmessageprocessingstepid_value", step_ids,
                                      ["sdkmessageprocessingstepimageid", "imagetype",
                                       "entityalias", "_sdkmessageprocessingstepid_value"],
                                      label="sdkmessageprocessingstepimages")
    if images is None:
        notes.append(err + " -- pre/post image detail will be blank, step registration is "
                     "still accurate")
        images = []
    images_by_step = {}
    for img in images:
        images_by_step.setdefault(img.get("_sdkmessageprocessingstepid_value"), []).append(img)

    capi_rows, _, capi_note, capi_used = fetch_custom_apis_with_type(ctx)
    if capi_rows is None:
        notes.append(capi_note)
        capi_rows = []
    elif capi_note:
        notes.append(capi_note)
    capi_rows = filter_unmanaged(capi_rows, capi_used, "customapis", notes, custom_only)
    capi_by_type = {}
    for c in capi_rows:
        pid = c.get("_plugintypeid_value")
        if pid:
            capi_by_type.setdefault(pid, []).append(c)
    capi_message_names = {c["uniquename"] for c in capi_rows if c.get("uniquename")}

    workflow_texts = []
    if not args.no_workflow_scan:
        workflow_texts, err = fetch_classic_workflow_text(ctx)
        if workflow_texts is None:
            notes.append(err + " -- links to classic workflows/Business Process Flows could "
                         "not be cross-referenced")
            workflow_texts = []
    else:
        notes.append("Classic-workflow cross-reference skipped (--no-workflow-scan)")

    ops_by_name, entity_sets, org_path = {}, {}, ""
    identity, privileges, priv_note = None, None, ""
    if not args.no_privilege_check:
        meta_res, ops = dvops.fetch_metadata(ctx.http, ctx.base_url)
        if meta_res["status"] != 200:
            notes.append("$metadata: %s -- example requests and gate verdicts for Custom API"
                         " -backed types will be limited to the bare uniquename"
                         % status_word(meta_res))
        else:
            ops_by_name = {o["Name"]: o for o in ops}
        entity_sets = dvops.entity_set_index(ctx)
        parsed = urlparse(ctx.base_url)
        org_path = parsed.path.rstrip("/")
        identity = resolve_identity(ctx.http, ctx.base_url, verbose=False)
        privileges, _, priv_note = resolve_privileges(ctx.http, ctx.base_url, identity,
                                                       verbose=False)
        if privileges is None:
            notes.append("Privileges could not be resolved (%s); Custom API gate verdicts "
                         "below will read UNDETERMINED" % priv_note)
    else:
        notes.append("Privilege/gate verdicts and example requests skipped "
                     "(--no-privilege-check)")

    # ---- assemble per-type rows --------------------------------------------
    type_rows, step_rows = [], []
    counts_by_asm = {}

    for pt in pt_rows:
        aid = pt.get("_pluginassemblyid_value")
        ptid = pt.get("plugintypeid")
        typename = pt.get("typename") or ""
        friendly = pt.get("friendlyname") or typename
        is_wf_activity = bool(pt.get("isworkflowactivity"))
        asm_name = (asm_by_id.get(aid) or {}).get("name") or aid or ""

        cnt = counts_by_asm.setdefault(aid, {"types": 0, "capi": 0, "trigger": 0, "wfact": 0,
                                             "unreg": 0})
        cnt["types"] += 1

        capi_here = capi_by_type.get(ptid, [])
        all_steps = steps_by_type.get(ptid, [])
        trigger_steps = [s for s in all_steps
                         if msg_name_by_id.get(s.get("_sdkmessageid_value")) not in
                         capi_message_names]
        backing_steps = [s for s in all_steps if s not in trigger_steps]

        # Checked regardless of isworkflowactivity: a type can be placed into a classic
        # workflow as a plain step without that flag being set.
        needle = typename or friendly
        wf_matches = ([wname for wname, xaml in workflow_texts if needle in xaml]
                     if needle else [])

        parts = []
        auth_ok_count, auth_total = 0, 0
        for c in capi_here:
            kind = "Function (GET)" if c.get("isfunction") else "Action (POST)"
            op = ops_by_name.get(c.get("uniquename"))
            verdict, reason, req = dvops.authorization_verdict(op, c, privileges, priv_note)
            auth_total += 1
            if verdict == "CALLABLE" or verdict == "UNGATED":
                auth_ok_count += 1
            if op:
                method, path, body, req_notes = dvops.build_request(op, entity_sets,
                                                                     org_path=org_path)
                example = "%s %s" % (method, path)
            elif args.no_privilege_check:
                example = ("$metadata not read (--no-privilege-check) -- try GET/POST "
                           "%s/api/data/v9.2/%s" % (org_path, c.get("uniquename")))
            else:
                example = ("operation not found in $metadata -- try GET/POST "
                           "%s/api/data/v9.2/%s" % (org_path, c.get("uniquename")))
            gate = c.get("executeprivilegename") or "(none -- UNGATED, any authenticated caller)"
            parts.append("Callable as Custom %s '%s': privilege=%s, this identity: %s -> %s"
                         % (kind, c.get("uniquename"), gate, verdict, example))

        for s in trigger_steps + backing_steps:
            msgname = msg_name_by_id.get(s.get("_sdkmessageid_value")) or "(message unknown)"
            filt = filt_by_id.get(s.get("_sdkmessagefilterid_value"))
            entity = (filt.get("primaryobjecttypecode") if filt else
                     ("(unknown -- sdkmessagefilters denied)" if filt_denied else
                      "(unbound message)"))
            stage = STAGE_LABELS.get(s.get("stage"), "Stage %s" % s.get("stage"))
            mode = MODE_LABELS.get(s.get("mode"), "Mode %s" % s.get("mode"))
            state = "Enabled" if s.get("statecode") == 0 else "Disabled"
            imp = s.get("impersonatinguserid")
            imgs = images_by_step.get(s.get("sdkmessageprocessingstepid"), [])
            img_txt = ("; images: " + ", ".join(
                IMAGE_TYPE_LABELS.get(i.get("imagetype"), "image") +
                ("(%s)" % i["entityalias"] if i.get("entityalias") else "")
                for i in imgs)) if imgs else ""
            is_backing = s in backing_steps
            step_rows.append({"Assembly": asm_name, "TypeName": typename, "Message": msgname,
                              "Entity": entity, "Stage": stage, "Mode": mode,
                              "Rank": s.get("rank"), "State": state,
                              "Impersonates": imp or "", "Images": imgs and img_txt[2:] or "",
                              "StepId": s.get("sdkmessageprocessingstepid") or ""})
            if is_backing:
                continue
            imp_txt = (" -- runs impersonating %s, not the caller" % imp) if imp else ""
            parts.append("Triggers automatically on %s (%s): %s / %s, rank %s, %s%s%s"
                         % (msgname, entity, stage, mode, s.get("rank"), state, imp_txt,
                            img_txt))

        if is_wf_activity:
            parts.append("Usable as a step inside classic workflows / Business Process Flows "
                         "(not directly callable via the Web API) -- in the client, open "
                         "Settings > Processes and look for a workflow using '%s'" % friendly)
        if wf_matches:
            parts.append("Referenced by classic workflow(s) by name match: %s"
                         % ", ".join(sorted(set(wf_matches))))

        if not parts:
            parts.append("No SDK message step, Custom API or workflow-activity registration "
                         "was found for this type. Possible reasons: dead/unused code, "
                         "registered as a step type this script does not enumerate (a PCF "
                         "control or a canvas-app component), or one of the registration "
                         "tables above was not fully readable.")

        if capi_here:
            run_how = "Custom API" + (" + trigger" if trigger_steps else "")
            cnt["capi"] += 1
            if trigger_steps:
                cnt["trigger"] += 1
        elif trigger_steps:
            run_how = "Automatic trigger"
            cnt["trigger"] += 1
        elif is_wf_activity or wf_matches:
            run_how = "Workflow activity"
            cnt["wfact"] += 1
        else:
            run_how = "No registration found"
            cnt["unreg"] += 1

        enabled = ("yes" if any(s.get("statecode") == 0 for s in all_steps) else
                  ("no" if all_steps else ""))
        note = ""
        if capi_here and auth_total and auth_ok_count == 0:
            note = "every Custom API this type implements is currently DENIED to this identity"

        type_rows.append({
            "Assembly": asm_name, "AssemblyId": aid or "", "TypeName": typename,
            "FriendlyName": friendly, "PluginTypeId": ptid or "",
            "IsWorkflowActivity": "yes" if is_wf_activity else "no", "RunHow": run_how,
            "HowToRun": " || ".join(parts), "CustomApiNames": "; ".join(
                sorted(c.get("uniquename", "") for c in capi_here)),
            "TriggerMessages": "; ".join(sorted(set(
                msg_name_by_id.get(s.get("_sdkmessageid_value"), "") for s in trigger_steps))),
            "Enabled": enabled, "Note": note,
        })

    # ---- assembly-level rollup ----------------------------------------------
    # Only assemblies that survived the --custom-only filter (or all of them, if it is
    # off) get a row; counts still come from counts_by_asm, which was built from the
    # already-filtered plug-in types above.
    asm_out = []
    for a in asm_rows_out:
        aid = a.get("pluginassemblyid")
        c = counts_by_asm.get(aid, {"types": 0, "capi": 0, "trigger": 0, "wfact": 0, "unreg": 0})
        iso = a.get("isolationmode")
        iso_label = ISOLATION_LABELS.get(iso, str(iso) if iso is not None else "")
        file_path = locate_existing_export(ctx, a.get("name") or "")
        notes_for_asm = []
        if iso == 1:
            notes_for_asm.append("runs outside the sandbox -- full-trust code, confirm this "
                                 "is intentional")
        if c["types"] == 0:
            if custom_only and full_type_count_by_asm.get(aid, 0) > 0:
                notes_for_asm.append("all %d plug-in type(s) in this assembly are managed and "
                                     "excluded by --custom-only"
                                     % full_type_count_by_asm[aid])
            else:
                notes_for_asm.append("no plug-in type is registered under this assembly")
        asm_out.append({"Assembly": a.get("name") or "", "AssemblyId": aid,
                        "Version": a.get("version") or "", "IsolationMode": iso_label,
                        "SourceType": a.get("sourcetype") if a.get("sourcetype") is not None
                        else "", "TypeCount": c["types"], "CustomApiTypeCount": c["capi"],
                        "TriggerTypeCount": c["trigger"],
                        "WorkflowActivityTypeCount": c["wfact"],
                        "UnregisteredTypeCount": c["unreg"], "File": file_path,
                        "Note": "; ".join(notes_for_asm)})

    return asm_out, type_rows, step_rows, notes, identity


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    ap.add_argument("--limit", type=int, default=500, metavar="N",
                    help="Assemblies/types to read (default: 500; 0 = no cap)")
    ap.add_argument("--no-privilege-check", action="store_true",
                    help="Skip identity/privilege resolution, $metadata and example-request "
                         "generation for Custom-API-backed types (fewer requests)")
    ap.add_argument("--no-workflow-scan", action="store_true",
                    help="Skip the classic-workflow xaml cross-reference")
    ap.add_argument("--no-custom-only", action="store_true",
                    help="Also show MANAGED assemblies, plug-in types and Custom APIs -- by "
                         "default (without this flag) only ismanaged=False rows are shown "
                         "(authored directly in this environment, Dataverse's own definition "
                         "of unmanaged/customization), excluding anything that arrived "
                         "packaged in a managed solution, the org's own or a third party's. "
                         "If a table does not expose ismanaged, that table is left unfiltered "
                         "either way, with a note saying so; registered steps are always "
                         "shown in full for whatever types are in scope.")
    ap.add_argument("--export", action="store_true",
                    help="Also export (to <out-dir>/assemblies/) any assembly that was not "
                         "already exported by an earlier dv_sources_check.py or "
                         "dv_actions_check.py/dv_functions_check.py --export-dll run in this "
                         "--out-dir")
    args = ap.parse_args()
    args.custom_only = not args.no_custom_only   # custom-only is the default; this is the opt-out

    ctx = setup(args, "Dataverse assembly-to-functionality map")
    print("\n[*] Reading plug-in registration: assemblies, types, steps, images, Custom APIs ...")
    asm_rows, type_rows, step_rows, notes, identity = build_map(ctx, args)

    if args.export and asm_rows:
        missing = {r["AssemblyId"]: r["Assembly"] for r in asm_rows
                  if r["AssemblyId"] and not r["File"]}
        if missing:
            print("\n[*] Exporting %d assembly(ies) not already on disk ..." % len(missing))
            exported = dvops.export_assemblies(ctx, missing, export=True, verbose=True)
            by_id = {r["AssemblyId"]: r for r in asm_rows}
            for aid, info in exported.items():
                if info.get("File"):
                    by_id[aid]["File"] = info["File"]

    write_csv(asm_rows, ctx.path("assemblies_map.csv"), ASSEMBLY_COLUMNS)
    write_csv(type_rows, ctx.path("assemblies_map_types.csv"), TYPE_COLUMNS)
    write_csv(step_rows, ctx.path("assemblies_map_steps.csv"), STEP_COLUMNS)
    write_json({"assemblies": asm_rows, "types": type_rows, "steps": step_rows, "notes": notes},
              ctx.path("assemblies_map.json"))

    callable_types = [r for r in type_rows if r["RunHow"].startswith("Custom API")]
    trigger_types = [r for r in type_rows if r["RunHow"] == "Automatic trigger"]
    wfact_types = [r for r in type_rows if r["RunHow"] == "Workflow activity"]
    unreg_types = [r for r in type_rows if r["RunHow"] == "No registration found"]
    full_trust = [r for r in asm_rows if "outside the sandbox" in (r["IsolationMode"] or "")]

    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print("  %d assembly(ies), %d plug-in type(s)  [%s]"
          % (len(asm_rows), len(type_rows),
             "custom only" if args.custom_only else "custom + managed (--no-custom-only)"))
    print("      %-24s %d" % ("Callable (Custom API):", len(callable_types)))
    print("      %-24s %d" % ("Automatic trigger:", len(trigger_types)))
    print("      %-24s %d" % ("Workflow activity:", len(wfact_types)))
    print("      %-24s %d" % ("No registration found:", len(unreg_types)))
    if full_trust:
        print("  [!] %d assembly(ies) run OUTSIDE THE SANDBOX (full trust): %s"
              % (len(full_trust), ", ".join(r["Assembly"] for r in full_trust)))
    for r in callable_types:
        print("      [callable] %-40s %s" % (r["TypeName"][:40], r["CustomApiNames"]))
    for n in notes:
        print("    note: %s" % n)

    @report_page("Assembly functionality map", SCRIPT,
                 "What each plug-in assembly implements, and how to run it")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Identity", (identity or {}).get("FullName") or "not resolved")
        rep.meta("Assemblies", len(asm_rows))
        rep.meta("Plug-in types", len(type_rows))
        rep.meta("Scope", ("Custom only (ismanaged=False): managed components excluded "
                           "wherever this server exposes ismanaged -- pass --no-custom-only "
                           "to include them") if args.custom_only else
                 "All (custom + managed) -- --no-custom-only was passed")

        rep.kpi("Assemblies", len(asm_rows))
        rep.kpi("Types", len(type_rows))
        rep.kpi("Callable (Custom API)", len(callable_types),
                tone="HIGH" if callable_types else None)
        rep.kpi("Outside sandbox", len(full_trust), tone="CRITICAL" if full_trust else "PASS")
        rep.kpi("No registration found", len(unreg_types))

        if full_trust:
            rep.callout("CRITICAL", "%d assembly(ies) run outside the sandbox" % len(full_trust),
                        "IsolationMode 1 (None) means the plug-in runs full-trust in the same "
                        "process as the platform, rather than sandboxed. This is legacy and "
                        "deprecated; confirm it is intentional and not an oversight.",
                        [r["Assembly"] for r in full_trust])
        if callable_types:
            rep.callout("HIGH" if any("UNGATED" in r["HowToRun"] for r in callable_types)
                        else "MEDIUM",
                        "%d plug-in type(s) are directly callable via the Web API"
                        % len(callable_types),
                        "Each implements one or more Custom APIs. 'UNGATED' in the detail "
                        "below means the Custom API defines no execute privilege at all -- "
                        "any authenticated principal can call it.",
                        ["%s: %s" % (r["TypeName"], r["CustomApiNames"])
                         for r in callable_types])
        if unreg_types:
            rep.callout("LOW", "%d plug-in type(s) have no registration this script could find"
                        % len(unreg_types),
                        "Not necessarily a finding on its own -- dead code, a step type this "
                        "script does not enumerate, or a denied registration table can all "
                        "produce this. Worth a manual look if the type name suggests live "
                        "functionality.",
                        [r["TypeName"] for r in unreg_types][:30])

        rep.section("Plug-in types: what each does and how to run it",
                    rep.table(type_rows, ["Assembly", "TypeName", "RunHow", "HowToRun",
                                         "CustomApiNames", "TriggerMessages", "Enabled"],
                              pill_columns=("RunHow",),
                              wrap_columns=("HowToRun", "TriggerMessages", "CustomApiNames")),
                    count="%d type(s)" % len(type_rows))
        rep.section("Registered steps (detail)",
                    rep.table(step_rows, STEP_COLUMNS, wrap_columns=("Images",)),
                    count="%d step(s)" % len(step_rows), open_by_default=False)
        rep.section("Assemblies",
                    rep.table(asm_rows, ASSEMBLY_COLUMNS, wrap_columns=("Note",)),
                    count="%d assembly(ies)" % len(asm_rows), open_by_default=False)

        for n in notes:
            rep.limits(n)
        if args.limit:
            rep.limits("Assemblies and types were each capped at %d record(s) (--limit). Pass "
                       "--limit 0 to remove the cap." % args.limit)
        rep.limits("A plug-in type with no registration found is a lead, not a conclusion: it "
                   "may be registered as a step type this script does not enumerate, such as a "
                   "PCF control or a canvas-app component.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
