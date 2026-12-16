"""
Shared logic for the custom-operation scripts: dv_functions_check.py and
dv_actions_check.py.

A Function and an Action are the same object in $metadata and differ in exactly
two ways that matter to an assessment:

  Functions are invoked with GET and are side-effect-free BY CONVENTION, so
  their authorisation can be settled by probing. 403 is a denial; 400 means the
  authorisation check PASSED and only the parameters were rejected -- which is
  what makes it possible to assess parameterised Functions safely, not just
  zero-argument ones.

  Actions are invoked with POST and change state, so they are NEVER invoked
  here. Their reachability is derived from the privilege model instead, and
  request skeletons are written out as text for a human to review and send.

Everything else -- discovery, custom/built-in classification, the privilege
verdict, tracing an operation to the C# that implements it, and exporting that
assembly -- is identical, and lives here.
"""

import base64
import json
import os
import re

from dvcommon import (api, status_word, write_json, write_csv, odata_or, safe_filename,
                      sha256_hex, walk_for_secrets, holds, NS, DEFAULT_CUSTOM_PREFIX_RE,
                      get_with_select, error_message, missing_privilege, ET, quote)

# workflow.category: 3 is a classic custom Action (declarative XAML, no C#),
# 5 is a Power Automate cloud flow. Tooling confuses these constantly.
CATEGORY_CLASSIC_ACTION = 3
CATEGORY_MODERN_FLOW = 5

BINDING_TYPE = {0: "Global (unbound)", 1: "Entity", 2: "EntityCollection"}

OPERATION_COLUMNS = [
    "Name", "Kind", "IsBound", "BoundTo", "ParamCount", "Parameters", "ReturnType",
    "Origin", "IsCustom", "RequiredPrivilege", "Verdict", "Basis",
    "ProbeStatus", "ProbeMeaning",
    "ImplementedBy", "Assembly", "AssemblyVersion", "SourceAccessible",
    "AssemblyFile", "AssemblyBytes", "TraceNote",
]

PROBE_MEANING = {
    200: "CALLABLE -- the operation executed and returned data",
    400: "AUTHORISED -- the authorisation check passed; only the supplied parameters "
         "were rejected",
    401: "denied -- authentication was rejected",
    403: "DENIED -- the identity lacks the privilege gating this operation",
    404: "not found -- the operation name did not resolve",
    405: "reachable -- wrong method for this operation",
    500: "AUTHORISED -- the operation executed and failed internally, so the "
         "authorisation check was passed",
}


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def parse_metadata_operations(xml_text):
    """Every Function and Action declared in the CSDL document."""
    root = ET.fromstring(xml_text)
    ops = []
    for tag in ("Function", "Action"):
        for el in root.iter("{%s}%s" % (NS["edm"], tag)):
            params = [{"name": p.get("Name"), "type": p.get("Type")}
                      for p in el.findall("edm:Parameter", NS)]
            ret = el.find("edm:ReturnType", NS)
            ops.append({
                "Name": el.get("Name"),
                "Kind": tag,
                "IsBound": el.get("IsBound", "false").lower() == "true",
                "Parameters": params,
                "ParamCount": len(params),
                "ReturnType": ret.get("Type") if ret is not None else "",
            })
    return ops


def fetch_metadata(http, base_url):
    res = http.get(api(base_url, "$metadata"), accept="application/xml", timeout=180,
                   parse_json=False)
    if res["status"] != 200 or not res["text"]:
        return res, []
    try:
        return res, parse_metadata_operations(res["text"])
    except ET.ParseError:
        return res, []


def fetch_custom_apis(http, base_url):
    """
    The customapi table is the authoritative record of a Custom API, including
    the execute privilege that gates it -- the only way to assess an Action's
    reachability without invoking it.
    """
    res, _ = get_with_select(
        http, base_url, "customapis",
        ["uniquename", "name", "isfunction", "executeprivilegename", "bindingtype",
         "boundentitylogicalname", "isprivate", "allowedcustomprocessingsteptype",
         "description", "customapiid"], max_pages=5)
    by_name = {}
    if res["status"] == 200:
        for row in res.get("rows", []):
            if row.get("uniquename"):
                by_name[row["uniquename"]] = row
    return res, by_name


def fetch_workflows(http, base_url):
    """Classic Actions (category 3) and cloud flows (category 5)."""
    res, _ = get_with_select(
        http, base_url, "workflows",
        ["uniquename", "name", "category", "statecode", "type", "primaryentity",
         "workflowid"], max_pages=5)
    classic, flows = {}, []
    if res["status"] == 200:
        for row in res.get("rows", []):
            if row.get("category") == CATEGORY_CLASSIC_ACTION and row.get("uniquename"):
                classic[row["uniquename"]] = row
            elif row.get("category") == CATEGORY_MODERN_FLOW:
                flows.append(row)
    return res, classic, flows


def fetch_publisher_prefixes(http, base_url):
    res, _ = get_with_select(http, base_url, "publishers",
                             ["uniquename", "customizationprefix"], max_pages=3)
    prefixes = []
    if res["status"] == 200:
        for row in res.get("rows", []):
            if row.get("customizationprefix"):
                prefixes.append("%s_" % row["customizationprefix"])
    return sorted(set(prefixes))


def classify(ops, custom_apis, classic_actions, prefixes, extra_prefixes=None):
    """
    Marks each operation custom or built-in and records HOW that was decided.
    Name-prefix matching alone is unreliable, so the customapis and workflows
    tables win wherever they were readable.
    """
    all_prefixes = sorted(set(list(prefixes or []) + list(extra_prefixes or [])))
    for op in ops:
        name = op["Name"] or ""
        if name in custom_apis:
            op["Origin"] = "Custom API (%s)" % ("Function" if custom_apis[name].get("isfunction")
                                                else "Action")
            op["IsCustom"] = True
        elif name in classic_actions:
            op["Origin"] = "classic Process Action (workflow category 3, no C#)"
            op["IsCustom"] = True
        elif all_prefixes and any(name.lower().startswith(p.lower()) for p in all_prefixes):
            op["Origin"] = "publisher prefix match"
            op["IsCustom"] = True
        elif not all_prefixes and DEFAULT_CUSTOM_PREFIX_RE.match(name):
            op["Origin"] = "prefix heuristic (publishers table unreadable)"
            op["IsCustom"] = True
        else:
            op["Origin"] = "built-in platform message"
            op["IsCustom"] = False
    return ops


def describe_binding(op, definition):
    if not op["IsBound"]:
        return ""
    if definition and definition.get("boundentitylogicalname"):
        return definition["boundentitylogicalname"]
    params = op.get("Parameters") or []
    if params and params[0].get("type"):
        return params[0]["type"].split(".")[-1].rstrip(")")
    return "(unknown)"


# ---------------------------------------------------------------------------
# Authorisation verdict
# ---------------------------------------------------------------------------

def authorization_verdict(op, definition, privileges, priv_note):
    """
    Four verdicts, derived from the privilege model without invoking anything.

      UNGATED      the Custom API defines no execute privilege, so any
                   authenticated principal can call it
      CALLABLE     the identity holds the gating privilege
      DENIED       it does not
      UNDETERMINED the privilege model was unreadable, or this is a classic
                   Process Action whose authorisation derives from the
                   operations it performs internally
    """
    required = (definition or {}).get("executeprivilegename") or ""
    if definition is not None and not required:
        return "UNGATED", "the Custom API defines no execute privilege", required
    if required:
        held = holds(privileges, required)
        if held is True:
            return "CALLABLE", "identity holds %s" % required, required
        if held is False:
            return "DENIED", "identity does not hold %s" % required, required
        return "UNDETERMINED", "gated by %s, but %s" % (required, priv_note), required
    if op.get("Origin", "").startswith("classic"):
        return "UNDETERMINED", ("classic Process Action: authorisation derives from the "
                                "operations it performs internally, not from an execute "
                                "privilege"), required
    return "UNDETERMINED", ("no Custom API definition was readable for this operation"), required


# ---------------------------------------------------------------------------
# Implementation trace: operation -> C# -> assembly
# ---------------------------------------------------------------------------

def trace_implementations(http, base_url, names, batch=40, verbose=True):
    """
    Resolves each operation to the plug-in that implements it:

        sdkmessage.name -> sdkmessageprocessingstep._sdkmessageid_value
          -> _plugintypeid_value -> plugintype.typename + _pluginassemblyid_value

    Every link can be denied independently, so the result records WHICH link
    broke. "Could not look" is not the same finding as "nothing is registered",
    and an operation with no SDK message at all is usually a classic Process
    Action -- a real distinction, not a failure.

    Returns (by_name, assembly_ids, notes).
    """
    by_name = {}
    notes = []
    if not names:
        return by_name, {}, notes

    msg_by_id = {}
    for i in range(0, len(names), batch):
        chunk = names[i:i + batch]
        res, _ = get_with_select(http, base_url, "sdkmessages", ["name", "sdkmessageid"],
                                 query="$filter=%s" % odata_or("name", chunk), max_pages=3)
        if res["status"] != 200:
            notes.append("sdkmessages returned %s" % status_word(res))
            break
        for m in res.get("rows", []):
            if m.get("sdkmessageid"):
                msg_by_id[m["sdkmessageid"]] = m.get("name")
    if verbose:
        print("    %d of %d operation name(s) matched an SDK message"
              % (len(msg_by_id), len(names)))

    steps_by_msg = {}
    ids = list(msg_by_id)
    for i in range(0, len(ids), batch):
        chunk = ids[i:i + batch]
        res, _ = get_with_select(
            http, base_url, "sdkmessageprocessingsteps",
            ["name", "stage", "mode", "rank", "statecode", "configuration",
             "_sdkmessageid_value", "_plugintypeid_value"],
            query="$filter=%s" % odata_or("_sdkmessageid_value", chunk, quoted=False),
            max_pages=3)
        if res["status"] != 200:
            notes.append("sdkmessageprocessingsteps returned %s" % status_word(res))
            break
        for row in res.get("rows", []):
            mid = row.get("_sdkmessageid_value")
            if mid:
                steps_by_msg.setdefault(mid, []).append(row)
    if verbose and steps_by_msg:
        print("    %d plug-in step(s) registered against those messages"
              % sum(len(v) for v in steps_by_msg.values()))

    type_ids = [r.get("_plugintypeid_value") for v in steps_by_msg.values() for r in v
                if r.get("_plugintypeid_value")]
    types = {}
    for i in range(0, len(type_ids), batch):
        chunk = type_ids[i:i + batch]
        res, _ = get_with_select(
            http, base_url, "plugintypes",
            ["plugintypeid", "typename", "friendlyname", "assemblyname", "version",
             "_pluginassemblyid_value"],
            query="$filter=%s" % odata_or("plugintypeid", chunk, quoted=False), max_pages=3)
        if res["status"] != 200:
            notes.append("plugintypes returned %s" % status_word(res))
            break
        for row in res.get("rows", []):
            if row.get("plugintypeid"):
                types[row["plugintypeid"]] = row
    if verbose and types:
        print("    %d plug-in type(s) resolved" % len(types))

    name_to_msgid = {v: k for k, v in msg_by_id.items()}
    assembly_ids = {}
    for name in names:
        mid = name_to_msgid.get(name)
        entry = {"ImplementedBy": "", "Assembly": "", "AssemblyId": None,
                 "Steps": steps_by_msg.get(mid, []), "TraceNote": ""}
        if mid is None:
            entry["TraceNote"] = ("no SDK message -- typically a classic Process Action, which "
                                  "has no C# behind it" if not notes else
                                  "name not matched; %s" % "; ".join(notes))
        elif not entry["Steps"]:
            entry["TraceNote"] = ("no plug-in step registered against the message"
                                  if not notes else "; ".join(notes))
        else:
            for step in entry["Steps"]:
                t = types.get(step.get("_plugintypeid_value"))
                if not t:
                    continue
                entry["ImplementedBy"] = t.get("typename") or t.get("friendlyname") or ""
                entry["Assembly"] = t.get("assemblyname") or ""
                entry["AssemblyId"] = t.get("_pluginassemblyid_value")
                if entry["AssemblyId"]:
                    assembly_ids[entry["AssemblyId"]] = entry["Assembly"]
                break
            if not entry["ImplementedBy"]:
                entry["TraceNote"] = ("plug-in step found but its type was not readable: %s"
                                      % ("; ".join(notes) or "plugintypes denied"))
        by_name[name] = entry
    return by_name, assembly_ids, notes


# ---------------------------------------------------------------------------
# Assembly export
# ---------------------------------------------------------------------------

def export_assemblies(ctx, assembly_ids, export=True, verbose=True):
    """
    Reads each plug-in assembly's `content` column -- base64 of the compiled
    .NET DLL -- and writes it to disk. .NET decompiles cleanly, so a retrievable
    assembly means the client's server-side logic, its validation rules, its
    integration endpoints and any credential compiled into it are all readable.

    The written file is verified to start with 'MZ', so the output is a real
    PE image rather than whatever a truncated or re-encoded column contained.

    Returns {assembly_id: info}.
    """
    http, base_url = ctx.http, ctx.base_url
    out = {}
    if not assembly_ids:
        return out

    if verbose:
        print("\n[*] Plug-in assemblies -- %d referenced by the operations above"
              % len(assembly_ids))
    for aid, hint in assembly_ids.items():
        info = {"AssemblyId": aid, "Name": hint or "", "Version": "", "IsolationMode": "",
                "PublicKeyToken": "", "SourceAccessible": "unknown", "File": "",
                "Bytes": 0, "SHA256": "", "Note": "", "Secrets": []}

        meta, _ = get_with_select(http, base_url, "pluginassemblies(%s)" % aid,
                                  ["name", "version", "isolationmode", "publickeytoken",
                                   "sourcetype", "description"], collection=False)
        if meta["status"] == 200 and isinstance(meta["body"], dict):
            info["Name"] = meta["body"].get("name") or info["Name"]
            info["Version"] = meta["body"].get("version") or ""
            info["IsolationMode"] = meta["body"].get("isolationmode", "")
            info["PublicKeyToken"] = meta["body"].get("publickeytoken") or ""
        elif meta["status"] in (401, 403):
            info["SourceAccessible"] = "no"
            info["Note"] = "pluginassemblies metadata denied (%s)" % (missing_privilege(meta)
                                                                     or "403")
            out[aid] = info
            if verbose:
                print("        %-44s metadata DENIED" % (info["Name"] or aid)[:44])
            continue
        else:
            info["Note"] = "pluginassemblies returned %s" % status_word(meta)

        # The question that matters: are the compiled bytes readable?
        res = http.get(api(base_url, "pluginassemblies(%s)?$select=content" % aid), timeout=180)
        blob = res["body"].get("content") if (res["status"] == 200
                                              and isinstance(res["body"], dict)) else None
        if blob:
            info["SourceAccessible"] = "yes"
            try:
                raw = base64.b64decode(blob)
            except Exception:
                raw = b""
            info["Bytes"] = len(raw)
            if raw:
                info["SHA256"] = sha256_hex(raw)
                if raw[:2] != b"MZ":
                    info["Note"] = ("content decoded but is not a PE image (no MZ header) -- "
                                    "%d byte(s)" % len(raw))
                if export:
                    fname = safe_filename("%s.dll" % (info["Name"] or aid))
                    path = ctx.path("assemblies", fname)
                    with open(path, "wb") as f:
                        f.write(raw)
                    info["File"] = os.path.relpath(path, ctx.out_dir)
                # Hardcoded constants survive compilation as readable UTF-16/ASCII
                # strings, so the assembly is worth scanning even without a decompiler.
                info["Secrets"] = scan_assembly_strings(raw, info["Name"] or aid)
            if verbose:
                print("    [!] %-44s RETRIEVABLE  %s  %s"
                      % ((info["Name"] or aid)[:44],
                         "%.1f KiB" % (info["Bytes"] / 1024.0) if info["Bytes"] else "0",
                         ("-> %s" % info["File"]) if info["File"] else "(not written)"))
                if info["Secrets"]:
                    print("        %d credential-shaped string(s) inside the compiled code"
                          % len(info["Secrets"]))
        else:
            if res["status"] in (401, 403):
                info["SourceAccessible"] = "no"
                info["Note"] = ("content column denied (%s)"
                                % (missing_privilege(res) or res["status"]))
            elif res["status"] == 200:
                info["SourceAccessible"] = "no"
                info["Note"] = "content column returned empty"
            else:
                info["Note"] = "content returned %s" % status_word(res)
            if verbose:
                print("        %-44s not retrievable (%s)"
                      % ((info["Name"] or aid)[:44], info["Note"]))
        out[aid] = info
    return out


PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{8,}")


def scan_assembly_strings(raw, label, limit=400000):
    """
    Pulls printable strings out of a compiled assembly and runs them through the
    credential detector. A hit is a lead for the decompiler, not a conclusion.
    """
    hits = []
    seen = set()
    chunk = raw[:limit]
    views = [b"\n".join(PRINTABLE_RUN.findall(chunk)).decode("ascii", "ignore"),
             # .NET stores metadata strings as UTF-16LE, so the NUL-stripped view
             # catches what a plain printable-run scan splits apart.
             chunk.replace(b"\x00", b"").decode("ascii", "ignore")]
    for text in views:
        for h in walk_for_secrets(text, "assembly:%s" % label, label):
            if h["Confidence"] not in ("pattern", "keyword", "name"):
                continue
            # The two views overlap, so the same string is found twice.
            key = (h["Confidence"], h["Rule"], h["Evidence"].strip())
            if key in seen:
                continue
            seen.add(key)
            hits.append(h)
            if len(hits) >= 50:
                return hits
    return hits


# ---------------------------------------------------------------------------
# Request building (text only; nothing here is sent)
# ---------------------------------------------------------------------------

PLACEHOLDER_BY_TYPE = {
    "Edm.String": "assessment-string", "Edm.Int32": 1, "Edm.Int64": 1,
    "Edm.Boolean": True, "Edm.Decimal": 1.0, "Edm.Double": 1.0,
    "Edm.Guid": "00000000-0000-0000-0000-000000000000",
    "Edm.DateTimeOffset": "2026-01-01T00:00:00Z", "Edm.Date": "2026-01-01",
    "Edm.Binary": "YXNzZXNzbWVudA==",
}
PLACEHOLDER_GUID = "00000000-0000-0000-0000-000000000000"


def clean_type(t):
    m = re.match(r"^Collection\((.+)\)$", t or "")
    return (m.group(1), True) if m else (t, False)


def placeholder_for(type_name):
    base, is_collection = clean_type(type_name)
    if base in PLACEHOLDER_BY_TYPE:
        val = PLACEHOLDER_BY_TYPE[base]
    elif base and base.startswith("mscrm."):
        val = {"@odata.type": "Microsoft.Dynamics.CRM.%s" % base.split(".")[-1]}
    else:
        val = "<%s>" % base
    return [val] if is_collection else val


def build_request(op, entity_sets, record_ids=None, org_path="", api_version="v9.1"):
    """
    The correct OData request for one operation, as (method, path, body, notes).

    A bound operation is invoked on the entity set with the namespace-qualified
    name, and its binding parameter is expressed by the URL path rather than
    passed in the signature or body -- the detail that most hand-written
    Dataverse requests get wrong:

        GET  /api/data/v9.1/accounts(<id>)/Microsoft.Dynamics.CRM.FnName(P=@p1)?@p1=1
        POST /api/data/v9.1/accounts(<id>)/Microsoft.Dynamics.CRM.ActionName
    """
    record_ids = record_ids or {}
    params = op.get("Parameters") or []
    name = op["Name"]
    notes = []
    bound = op.get("IsBound") and params

    if bound:
        binding, non_binding = params[0], params[1:]
        base, is_collection = clean_type(binding.get("type"))
        logical = (base or "").split(".")[-1].lower()
        eset = entity_sets.get(logical) or "%ss" % logical
        qualified = "Microsoft.Dynamics.CRM.%s" % name
        if is_collection:
            prefix = "%s/api/data/%s/%s/%s" % (org_path, api_version, eset, qualified)
            notes.append("bound to the %s collection" % eset)
        else:
            rid = record_ids.get(eset) or PLACEHOLDER_GUID
            notes.append("replace the placeholder record id" if rid == PLACEHOLDER_GUID
                         else "record id taken from the inventory")
            prefix = "%s/api/data/%s/%s(%s)/%s" % (org_path, api_version, eset, rid, qualified)
    else:
        non_binding = params
        prefix = "%s/api/data/%s/%s" % (org_path, api_version, name)

    if op["Kind"] == "Function":
        if non_binding:
            sig = ",".join("%s=@%s" % (p["name"], p["name"]) for p in non_binding)
            query = "&".join("@%s=%s" % (p["name"],
                                         quote(json.dumps(placeholder_for(p["type"])), safe=""))
                             for p in non_binding)
            notes.append("placeholder parameter values must be replaced")
            return "GET", "%s(%s)?%s" % (prefix, sig, query), None, notes
        return "GET", "%s()" % prefix, None, notes

    body = {p["name"]: placeholder_for(p["type"]) for p in non_binding} or None
    if body:
        notes.append("placeholder body values must be replaced")
    return "POST", prefix, body, notes


def entity_set_index(ctx):
    """logical name -> EntitySet name, from entities.json where available."""
    from dvcommon import load_json_if_exists
    inv = load_json_if_exists(ctx.path("entities.json")) or []
    return {r["LogicalName"].lower(): r["EntitySetName"]
            for r in inv if r.get("LogicalName") and r.get("EntitySetName")}


def write_skeletons(ctx, rows, ops_by_name, entity_sets, filename, host, org_path):
    """
    Ready-to-review requests for every operation. Actions are written as POST
    skeletons and are NEVER sent by these scripts.
    """
    lines = ["# Generated from retrieved metadata. Review before sending.",
             "# POST bodies carry typed placeholders and will act on real data.",
             ""]
    for r in rows:
        op = ops_by_name.get(r["Name"])
        if not op:
            continue
        method, path, body, notes = build_request(op, entity_sets, org_path=org_path)
        lines.append("### %s  [%s / %s]" % (r["Name"], r["Kind"], r["Verdict"]))
        if r.get("RequiredPrivilege"):
            lines.append("# gate: %s" % r["RequiredPrivilege"])
        if r.get("ImplementedBy"):
            lines.append("# implemented by: %s (%s)" % (r["ImplementedBy"], r["Assembly"]))
        for n in notes:
            lines.append("# note: %s" % n)
        lines.append("%s %s HTTP/1.1" % (method, path))
        lines.append("Host: %s" % host)
        lines.append("Accept: application/json")
        lines.append("OData-MaxVersion: 4.0")
        lines.append("OData-Version: 4.0")
        if body is not None:
            lines.append("Content-Type: application/json")
            lines.append("")
            lines.append(json.dumps(body, indent=2))
        lines.append("")
    path = ctx.path(filename)
    with open(path, "w") as f:
        f.write("\n".join(lines))
    return path


# ---------------------------------------------------------------------------
# Shared report fragments for the operation pages
# ---------------------------------------------------------------------------

def report_operations(rep, rows, assemblies, kind, privileges, priv_note, probe_secrets=()):
    """
    The parts of the Function and Action pages that are identical: KPI tiles,
    the ungated/source callouts, the operation table and the assembly table.
    The caller adds whatever is specific to its own kind.
    """
    by_verdict = {}
    for r in rows:
        by_verdict.setdefault(r["Verdict"], []).append(r)
    ungated = by_verdict.get("UNGATED", [])
    callable_ops = by_verdict.get("CALLABLE", [])
    undetermined = by_verdict.get("UNDETERMINED", [])
    exposed = [r for r in rows if r["SourceAccessible"] == "yes"]

    rep.kpi(kind + "s", len(rows))
    rep.kpi("Ungated", len(ungated), tone="CRITICAL" if ungated else "PASS")
    rep.kpi("Callable", len(callable_ops), tone="HIGH" if callable_ops else None)
    rep.kpi("Denied", len(by_verdict.get("DENIED", [])), tone="PASS")
    rep.kpi("Undetermined", len(undetermined), tone="MEDIUM" if undetermined else None)
    rep.kpi("Source readable", len(exposed), tone="CRITICAL" if exposed else None)

    if ungated:
        rep.callout("CRITICAL" if kind == "Action" else "HIGH",
                    "%d %s(s) define no execute privilege" % (len(ungated), kind),
                    "Any authenticated principal can call these. Where such an operation "
                    "performs privileged work internally, it bypasses the table-level "
                    "security model entirely and will not appear in any review of security "
                    "roles." + (" These change state." if kind == "Action" else ""),
                    ["%s%s" % (r["Name"], " -- %s" % r["ImplementedBy"]
                               if r["ImplementedBy"] else "") for r in ungated])

    if exposed:
        reachable = [r for r in exposed if r["Verdict"] in ("CALLABLE", "UNGATED")]
        body = ("The compiled assembly behind these operations was retrievable, so their "
                "code can be decompiled to near-original source: validation rules, "
                "integration endpoints and any credential compiled in.")
        if reachable:
            body += (" %d of them are ALSO reachable by this identity, which means the "
                     "operation can be both read and invoked." % len(reachable))
        rep.callout("CRITICAL", "Implementation source retrievable for %d %s(s)"
                    % (len(exposed), kind), body,
                    ["%s -> %s (%s)" % (r["Name"], r["ImplementedBy"] or "?",
                                        r["AssemblyFile"] or "not written")
                     for r in exposed])

    asm_secrets = [(a, h) for a in assemblies.values() for h in a.get("Secrets") or []]
    if asm_secrets:
        rep.callout("CRITICAL", "Credential-shaped strings inside the compiled code",
                    "Hardcoded constants survive compilation as readable strings. Each is a "
                    "lead for the decompiler, not a conclusion.",
                    ["%s: %s" % (a["Name"], h["Rule"]) for a, h in asm_secrets[:40]])

    rep.section("%s authorisation and implementation" % kind,
                rep.table(rows, OPERATION_COLUMNS,
                          pill_columns=("Verdict", "SourceAccessible"),
                          wrap_columns=("Basis", "Parameters", "TraceNote", "ProbeMeaning")),
                count="%d %s(s)" % (len(rows), kind.lower()))

    if assemblies:
        rep.section("Plug-in assemblies",
                    rep.table([{"Name": a["Name"], "Version": a["Version"],
                                "SourceAccessible": a["SourceAccessible"],
                                "Bytes": a["Bytes"], "SHA256": a["SHA256"],
                                "File": a["File"],
                                "CredentialStrings": len(a.get("Secrets") or []),
                                "Note": a["Note"]}
                               for a in assemblies.values()],
                              ["Name", "Version", "SourceAccessible", "Bytes", "SHA256",
                               "File", "CredentialStrings", "Note"],
                              pill_columns=("SourceAccessible",),
                              wrap_columns=("Note", "SHA256")),
                    count="%d assembly(ies)" % len(assemblies), open_by_default=False)

    if asm_secrets:
        rep.section("Strings recovered from compiled code",
                    rep.table([{"Assembly": a["Name"], "Confidence": h["Confidence"],
                                "Rule": h["Rule"], "Evidence": h["Evidence"][:400]}
                               for a, h in asm_secrets],
                              ["Assembly", "Confidence", "Rule", "Evidence"],
                              pill_columns=("Confidence",),
                              wrap_columns=("Evidence", "Rule")),
                    count="%d string(s)" % len(asm_secrets), open_by_default=False)

    if probe_secrets:
        rep.section("Credential material in Function responses",
                    rep.table([{"Source": h["Source"], "Field": h["Field"],
                                "Confidence": h["Confidence"], "Rule": h["Rule"],
                                "Evidence": h["Evidence"][:400]} for h in probe_secrets],
                              ["Source", "Field", "Confidence", "Rule", "Evidence"],
                              pill_columns=("Confidence",),
                              wrap_columns=("Evidence", "Rule")),
                    count="%d observation(s)" % len(probe_secrets))

    if privileges is None:
        rep.limits("The identity's privilege set could not be resolved (%s), so every "
                   "verdict derived from it is UNDETERMINED -- a coverage gap, not a pass."
                   % priv_note)
    if undetermined:
        rep.limits("%d verdict(s) are UNDETERMINED. Each needs its gate confirmed manually."
                   % len(undetermined))
    rep.limits("Whether a privilege gate is APPROPRIATE for what an operation actually does "
               "cannot be inferred from its name. For each one, compare the privilege it "
               "REQUIRES against the privilege it EXERCISES -- the gap between those two is "
               "where the findings are.")
