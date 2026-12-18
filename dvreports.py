"""
dvreports.py -- report inventory: what each report IS and what THIS identity can do with it.

dv_sources_check.py recovers the RDL itself. That answers "what does the report
run"; it does not answer the questions an assessor asks next:

  * Is this report custom, or a stock platform report?            (Origin)
  * Where is it offered to users, and in which category?          (Visibility, Categories)
  * Who owns it, and is it personal or organisation-wide?         (Owner, Scope)
  * Can the tested identity RUN it, CHANGE it, DELETE it, SHARE it? (Can* columns)

Everything here is a GET. Per-record access comes from RetrievePrincipalAccess,
which is the platform's own answer for the identity -- it already folds in the
security role depth, ownership, team membership and explicit sharing, so it is
more reliable than reasoning from privilege names alone.

A report only appears in the inventory if the identity could READ the row.
Reports it cannot read are invisible to it and cannot be listed, so an
inventory is a lower bound on what exists, never a count of it.
"""

import argparse
import json
from urllib.parse import quote

from dvcommon import api, get_with_select, status_word, resolve_identity, \
    resolve_privileges, add_common_args, setup, finish, write_csv, write_json, \
    emit_report, report_page

# Columns vary between on-premises versions and online; get_with_select drops any
# the server does not know, so asking for a superset is safe.
REPORT_META_FIELDS = [
    "reportid", "name", "filename", "description", "reporttypecode", "ismanaged",
    "iscustomreport", "ispersonal", "isscheduledreport", "componentstate",
    "_ownerid_value", "_createdby_value", "_modifiedby_value", "createdon", "modifiedon",
    "languagecode", "_parentreportid_value", "bodyurl", "iscustomizable",
]

# Used only if the option-set metadata is denied. The server's own labels win.
FALLBACK_TYPE = {1: "SSRS report (RDL)", 2: "Other file", 3: "Linked report", 4: "Link"}
FALLBACK_VISIBILITY = {1: "Reports area", 2: "Forms for related records",
                       3: "Lists for related records"}
FALLBACK_CATEGORY = {1: "Sales", 2: "Service", 3: "Marketing", 4: "Administrative"}

# The report privileges, in the order they matter.
REPORT_PRIVS = [("Read", "prvReadReport"), ("Write", "prvWriteReport"),
                ("Create", "prvCreateReport"), ("Delete", "prvDeleteReport"),
                ("Assign", "prvAssignReport"), ("Share", "prvShareReport")]

SCRIPT = "reports"

INVENTORY_COLUMNS = [
    "Name", "Origin", "ReportType", "Scope", "Owner", "OwnedByMe", "Visibility",
    "Categories", "RelatedEntities", "CanRun", "CanChange", "CanDelete", "CanShare",
    "CanAssign", "AccessRights", "AccessNote", "Scheduled", "ParentReport",
    "Created", "Modified", "FileName", "RdlRecovered", "File", "ReportId",
]


def option_labels(http, base_url, entity, attribute, fallback):
    """{value: label} for a picklist, from metadata; the fallback if that is denied."""
    url = api(base_url, "EntityDefinitions(LogicalName='%s')/Attributes(LogicalName='%s')/"
                        "Microsoft.Dynamics.CRM.PicklistAttributeMetadata"
                        "?$select=LogicalName&$expand=OptionSet($select=Options)"
              % (entity, attribute))
    res = http.get(url, timeout=60)
    if res["status"] == 200 and isinstance(res["body"], dict):
        out = {}
        for opt in ((res["body"].get("OptionSet") or {}).get("Options") or []):
            label = (((opt.get("Label") or {}).get("UserLocalizedLabel") or {})
                     .get("Label"))
            if opt.get("Value") is not None and label:
                out[opt["Value"]] = label
        if out:
            return out
    return dict(fallback)


def classify_origin(row):
    """
    Custom versus stock. iscustomreport is the platform's own flag (set for any
    report a person uploaded); ismanaged says it arrived in a managed solution.
    The two are independent, which is why four outcomes exist.
    """
    custom = bool(row.get("iscustomreport"))
    managed = bool(row.get("ismanaged"))
    if custom and managed:
        return "Custom (managed solution)"
    if custom:
        return "Custom"
    if managed:
        return "Standard (managed)"
    return "Unmanaged (not flagged custom)"


def retrieve_principal_access(http, base_url, user_id, report_id):
    """
    The identity's effective rights on one report, as (set of right names, note).
    None for the set means UNDETERMINED -- callers must not read it as "no access".
    """
    target = quote(json.dumps({"@odata.id": "reports(%s)" % report_id}), safe="")
    res = http.get(api(base_url,
                       "systemusers(%s)/Microsoft.Dynamics.CRM.RetrievePrincipalAccess"
                       "(Target=@t)?@t=%s" % (user_id, target)), timeout=60)
    if res["status"] == 200 and isinstance(res["body"], dict):
        raw = res["body"].get("AccessRights") or ""
        return {r.strip() for r in raw.split(",") if r.strip()}, ""
    return None, status_word(res)


def _lookup_table(http, base_url, table, key_field, value_field, label_map, max_pages=10):
    """{report_id: [labels]} from one of the small report relationship tables."""
    res, used = get_with_select(http, base_url, table, ["_reportid_value", value_field],
                                max_pages=max_pages)
    if res["status"] != 200:
        return None, status_word(res)
    out = {}
    for row in res.get("rows", []):
        rid = row.get("_reportid_value")
        val = row.get(value_field)
        if rid is None or val is None:
            continue
        out.setdefault(rid, []).append(label_map.get(val, str(val)))
    return out, ""


def _resolve_owner_names(http, base_url, owner_ids, me):
    """Owner GUID -> name. Users first, then teams. Unresolvable ids stay as GUIDs."""
    names = {}
    if me and me.get("UserId") and me.get("FullName"):
        names[me["UserId"].lower()] = me["FullName"]
    for oid in sorted(owner_ids):
        if oid.lower() in names:
            continue
        u, _ = get_with_select(http, base_url, "systemusers(%s)" % oid, ["fullname"],
                               collection=False)
        if u["status"] == 200 and isinstance(u["body"], dict) and u["body"].get("fullname"):
            names[oid.lower()] = u["body"]["fullname"]
            continue
        t, _ = get_with_select(http, base_url, "teams(%s)" % oid, ["name"], collection=False)
        if t["status"] == 200 and isinstance(t["body"], dict) and t["body"].get("name"):
            names[oid.lower()] = "%s (team)" % t["body"]["name"]
    return names


def build_inventory(ctx, rows, check_access=True, identity=None, privileges=None):
    """
    One inventory row per report the identity can read.

    `rows` are the report records as returned by the API. Returns
    (inventory, notes): notes lists anything that could not be determined, in words
    suitable for the "coverage gaps" panel -- never silently dropped.
    """
    http, base = ctx.http, ctx.base_url
    notes = []

    types = option_labels(http, base, "report", "reporttypecode", FALLBACK_TYPE)
    vis_labels = option_labels(http, base, "reportvisibility", "visibilitycode",
                               FALLBACK_VISIBILITY)
    cat_labels = option_labels(http, base, "reportcategory", "categorycode", FALLBACK_CATEGORY)

    vis, err = _lookup_table(http, base, "reportvisibilities", "reportid", "visibilitycode",
                             vis_labels)
    if vis is None:
        vis = {}
        notes.append("Where each report is offered (reportvisibilities) was not readable: %s."
                     % err)
    cats, err = _lookup_table(http, base, "reportcategories", "reportid", "categorycode",
                              cat_labels)
    if cats is None:
        cats = {}
        notes.append("Report categories (reportcategories) were not readable: %s." % err)
    ents, err = _lookup_table(http, base, "reportentities", "reportid", "objecttypecode", {})
    if ents is None:
        ents = {}
        notes.append("Related tables (reportentities) were not readable: %s." % err)

    uid = (identity or {}).get("UserId")
    if check_access and not uid:
        check_access = False
        notes.append("WhoAmI returned no UserId, so per-report access (run / change / delete) "
                     "was not determined.")

    owner_ids = {r["_ownerid_value"] for r in rows if r.get("_ownerid_value")}
    owner_names = _resolve_owner_names(http, base, owner_ids, identity)
    parent_names = {r["reportid"]: r.get("name") for r in rows if r.get("reportid")}

    inventory = []
    access_failed = 0
    for r in rows:
        rid = r.get("reportid")
        owner = r.get("_ownerid_value")
        row = {
            "Name": r.get("name") or "", "Origin": classify_origin(r),
            "ReportType": types.get(r.get("reporttypecode"), r.get("reporttypecode") or ""),
            "Scope": "Personal" if r.get("ispersonal") else "Organization",
            "Owner": owner_names.get((owner or "").lower(), owner or ""),
            "OwnedByMe": ("yes" if uid and owner and owner.lower() == uid.lower() else "no")
            if owner else "",
            "Visibility": "; ".join(sorted(set(vis.get(rid, [])))) or "not offered / unknown",
            "Categories": "; ".join(sorted(set(cats.get(rid, [])))),
            "RelatedEntities": "; ".join(sorted(set(ents.get(rid, [])))),
            "CanRun": "", "CanChange": "", "CanDelete": "", "CanShare": "", "CanAssign": "",
            "AccessRights": "", "AccessNote": "",
            "Scheduled": "yes" if r.get("isscheduledreport") else "",
            "ParentReport": parent_names.get(r.get("_parentreportid_value"),
                                             r.get("_parentreportid_value") or ""),
            "Created": (r.get("createdon") or "")[:10],
            "Modified": (r.get("modifiedon") or "")[:10],
            "FileName": r.get("filename") or "", "RdlRecovered": "", "File": "",
            "ReportId": rid or "",
        }
        if check_access and rid:
            rights, why = retrieve_principal_access(http, base, uid, rid)
            if rights is None:
                access_failed += 1
                row["AccessNote"] = "RetrievePrincipalAccess: %s" % why
                # The row was returned, so read access is proven even if the call failed.
                row["CanRun"] = "yes (row readable)"
            else:
                row["AccessRights"] = ", ".join(sorted(rights))
                yn = lambda right: "yes" if right in rights else "no"
                row["CanRun"] = yn("ReadAccess")
                row["CanChange"] = yn("WriteAccess")
                row["CanDelete"] = yn("DeleteAccess")
                row["CanShare"] = yn("ShareAccess")
                row["CanAssign"] = yn("AssignAccess")
                if row["CanChange"] == "yes" and r.get("ismanaged"):
                    row["AccessNote"] = ("write right held, but the report is in a managed "
                                         "layer: edits land in an unmanaged layer on top")
        else:
            row["CanRun"] = "yes (row readable)"
        inventory.append(row)

    if access_failed:
        notes.append("RetrievePrincipalAccess failed for %d of %d report(s); their Can* "
                     "columns other than CanRun are blank, which means UNDETERMINED, not "
                     "'no'." % (access_failed, len(inventory)))
    notes.append("Only reports this identity can read are listed. Reports it cannot read are "
                 "invisible to it, so this inventory is a lower bound on what exists.")
    return inventory, notes


def privilege_summary(ctx, identity):
    """
    The identity's report privileges and depths, as [{Privilege, Depth}], plus a
    note. Depth matters: Basic means 'my own reports', Global means 'everyone's'.
    """
    privs, method, note = resolve_privileges(ctx.http, ctx.base_url, identity, verbose=False)
    if privs is None:
        return None, note
    lower = {k.lower(): (k, v) for k, v in privs.items()}
    rows = []
    for label, name in REPORT_PRIVS:
        hit = lower.get(name.lower())
        rows.append({"Right": label, "Privilege": name,
                     "Depth": hit[1] if hit else "not held"})
    return rows, note


def get_identity(ctx):
    """WhoAmI plus roles, resolved once per run and cached on the context."""
    ident = getattr(ctx, "identity_cache", None)
    if ident is None:
        ident = resolve_identity(ctx.http, ctx.base_url, verbose=False)
        ctx.identity_cache = ident
    return ident


def summarise(inventory):
    """Counts the report page and the console summary both use."""
    def n(pred):
        return sum(1 for r in inventory if pred(r))
    custom = lambda r: r["Origin"].startswith("Custom")
    return {
        "total": len(inventory),
        "custom": n(custom),
        "standard": n(lambda r: r["Origin"].startswith("Standard")),
        "personal": n(lambda r: r["Scope"] == "Personal"),
        "can_change": n(lambda r: r["CanChange"] == "yes"),
        "can_change_custom": n(lambda r: r["CanChange"] == "yes" and custom(r)),
        "can_change_org": n(lambda r: r["CanChange"] == "yes" and r["Scope"] == "Organization"
                            and r["OwnedByMe"] != "yes"),
        "can_delete": n(lambda r: r["CanDelete"] == "yes"),
        "undetermined": n(lambda r: r["CanChange"] == ""),
    }


def add_to_page(rep, inventory, privileges=None, privilege_note=""):
    """
    Adds the inventory to an HTML page: KPI tiles, the 'changeable organisation-wide
    report' finding, the privilege table and the inventory table. Shared by the
    standalone page and the Sources page so the two cannot drift apart.
    Coverage notes are left to the caller (rep.limits).
    """
    if not inventory:
        return
    sm = summarise(inventory)
    rep.kpi("Reports readable", sm["total"])
    rep.kpi("Custom reports", sm["custom"])
    rep.kpi("Custom, changeable", sm["can_change_custom"],
            tone="HIGH" if sm["can_change_custom"] else "PASS")
    rep.kpi("Changeable (all)", sm["can_change"])

    if sm["can_change_org"]:
        rep.callout("HIGH", "%d organisation-wide report(s) this identity can change"
                    % sm["can_change_org"],
                    "A report runs its SQL for every user who opens it. Write access to an "
                    "organisation-wide report that the identity does not own lets it replace "
                    "what other people's sessions execute -- the SQL injection and credential "
                    "findings in the RDL become reachable by anyone who can edit the file.",
                    ["%s (%s, owner: %s)" % (r["Name"], r["Origin"], r["Owner"] or "?")
                     for r in inventory if r["CanChange"] == "yes"
                     and r["Scope"] == "Organization" and r["OwnedByMe"] != "yes"])
    if privileges:
        rep.section("Report privileges held by this identity",
                    rep.table(privileges, ["Right", "Privilege", "Depth"], filterable=False)
                    + rep.note("Depth is the scope: Basic = own records, Local = business "
                               "unit, Deep = business unit and children, Global = the whole "
                               "organisation. " + (privilege_note or "")),
                    count="%d privilege(s)" % len(privileges), open_by_default=False)
    rep.section("Report inventory",
                rep.table(inventory, ["Name", "Origin", "Scope", "Owner", "Visibility",
                                      "Categories", "CanRun", "CanChange", "CanDelete",
                                      "CanShare", "AccessNote", "RdlRecovered"],
                          wrap_columns=("Name", "Visibility", "Categories", "AccessNote",
                                        "Owner")),
                count="%d report(s)" % len(inventory))


def main():
    """
    Standalone run: the inventory only, no RDL download.

        python3 dvreports.py --base-url https://host/Org --cookie-file session.cookie

    Writes reports_inventory.csv and reports_inventory.json to --out-dir, and, unless
    --no-html is given, a self-contained report_reports.html. To also
    recover the RDL files and scan them for credentials, use
    dv_sources_check.py --only reports, which produces the same inventory.
    """
    ap = argparse.ArgumentParser(description=main.__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    ap.add_argument("--limit", type=int, default=200, metavar="N",
                    help="Reports to read (default: 200; 0 = no cap)")
    ap.add_argument("--no-report-access", action="store_true",
                    help="Skip the per-report RetrievePrincipalAccess calls")
    ap.add_argument("--no-html", action="store_true",
                    help="CSV and JSON only. This script writes report_reports.html by "
                         "default (--html is accepted for consistency and is the default)")
    args = ap.parse_args()
    args.html = not args.no_html   # on by default here, unlike the other scripts

    ctx = setup(args, "Dataverse report inventory")
    # Metadata only: bodybinary is the heavy column and is not needed here.
    res, _ = get_with_select(ctx.http, ctx.base_url, "reports", REPORT_META_FIELDS,
                             query="$top=%d" % (args.limit or 200), max_pages=3, timeout=120)
    if res["status"] != 200:
        print("\n[!] reports table: %s -- nothing to inventory" % status_word(res))
        finish(ctx, SCRIPT)
        return
    rows = res.get("rows", [])
    print("\n[*] %d report(s) readable" % len(rows))

    check = not args.no_report_access
    identity = get_identity(ctx) if check else None
    inventory, notes = build_inventory(ctx, rows, check, identity)
    privs = privilege_summary(ctx, identity) if check else (None, "access check disabled")

    for r in inventory:
        r["RdlRecovered"] = "not requested"
    write_csv(inventory, ctx.path("reports_inventory.csv"), INVENTORY_COLUMNS)
    write_json({"privileges": privs[0], "notes": notes, "reports": inventory},
               ctx.path("reports_inventory.json"))

    sm = summarise(inventory)
    print("    %d custom, %d standard, %d personal" % (sm["custom"], sm["standard"],
                                                      sm["personal"]))
    if sm["undetermined"] == sm["total"]:
        print("    run/change rights NOT determined")
    else:
        print("    identity can change %d (%d custom, %d organisation-wide and not its own),"
              " delete %d" % (sm["can_change"], sm["can_change_custom"],
                              sm["can_change_org"], sm["can_delete"]))
    for r in inventory:
        if r["CanChange"] == "yes":
            print("      [change] %-44s %-12s %s" % (r["Name"][:44], r["Origin"], r["Scope"]))
    for n in notes:
        print("    note: %s" % n)

    @report_page("Report inventory", SCRIPT,
                 "What each report is, who owns it, and what this identity can do with it")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Identity", (identity or {}).get("FullName") or "not resolved")
        rep.meta("Reports readable", len(inventory))
        add_to_page(rep, inventory, privs[0], privs[1])
        for n in notes:
            rep.limits(n)
        rep.limits("RDL bodies were not downloaded in this run, so nothing here says what "
                   "the reports' SQL does. Run dv_sources_check.py --only reports for that.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
