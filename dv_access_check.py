#!/usr/bin/env python3
"""
dv_access_check.py -- who else can reach a given table, and how           READ-ONLY

The reverse direction from dv_identity_check.py. That script answers "what can
THIS identity do"; this one answers the natural follow-up once a dangerous
table is found (a table behind a generic command dispatcher like adssf_command,
a misconfigured custom entity, anything dv_sources_check.py / dv_misconfig_check.py
/ manual review turned up): is the tested identity's access typical of a handful
of accounts, or does most of the organisation have it.

HOW IT RESOLVES "WHO"
  1. privileges         -- every privilege whose name matches the requested
                           right(s) (Create/Read/Write/Delete/Append/AppendTo/
                           Assign/Share, case-insensitively) for this table's
                           logical name. Privilege naming is not perfectly
                           consistent across versions (seen in this toolkit's
                           own testing: prvCreateadssf_command vs
                           prvReadadssf_GlobalConfiguration), so this matches
                           by prefix + suffix rather than building one exact
                           name.
  2. roles(<id>)/Microsoft.Dynamics.CRM.RetrieveRolePrivilegesRole()
                        -- every role in the organisation, checked for a matching
                           privilege at what depth (Basic/Local/Deep/Global --
                           Global means org-wide, not "their own records"). The
                           same bound-function family this toolkit already uses
                           for a user's own privileges (RetrieveUserPrivileges),
                           applied per role -- querying the roleprivileges table
                           directly is not reliable across Dataverse versions.
  3. For each role:
       systemuserroles_association  -- users holding it DIRECTLY
       teamroles_association        -- teams holding it
         teammembership_association -- members of each such team (one fetch
                                       per distinct team, cached across roles)
  4. Flattened into one row per (user, role, how they hold it), plus a
     role-level summary.

Every one of these four steps can be independently denied; a gap is reported
as a limitation, never silently read as "nobody has access".

OUTPUT (in --out-dir)
  access_roles.csv/.json   one row per matching role: privilege(s), depth,
                           direct user count, team count, total reachable users
  access_users.csv         one row per (user, role, how): the flattened list
                           this script exists to produce

EXAMPLES
  python3 dv_access_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --entity adssf_command
  python3 dv_access_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --entity adssf_command --rights Create,Delete --html
"""

import argparse
import time

from dvcommon import (add_common_args, setup, finish, write_csv, write_json, status_word,
                      error_message, api, get_with_select, emit_report, report_page)

SCRIPT = "access"

DEFAULT_RIGHTS = ["Create", "Read", "Write", "Delete", "Append", "AppendTo", "Assign", "Share"]
DEPTH_LABELS = {1: "Basic (own records)", 2: "Local (business unit)",
               4: "Deep (business unit + children)", 8: "Global (whole organisation)"}

ROLE_COLUMNS = ["Role", "RoleId", "BusinessUnit", "Rights", "MaxDepth", "DirectUserCount",
               "TeamCount", "UsersViaTeamsCount", "TotalReachableUsers"]
USER_COLUMNS = ["FullName", "DomainName", "UserId", "Role", "Right", "Depth", "Via"]


def _err(res, label):
    """status word plus the server's own error text (Dataverse's 400 messages name the
    exact bad property/relationship, so surfacing this is what lets a failure be fixed
    on the next attempt instead of guessed at again)."""
    msg = error_message(res)
    return "%s: %s%s" % (label, status_word(res), " -- %s" % msg[:200] if msg else "")


def fetch_all(ctx, table, fields, query="", label=None):
    res, _ = get_with_select(ctx.http, ctx.base_url, table, fields, query=query, max_pages=20,
                             timeout=90)
    if res["status"] != 200:
        return None, _err(res, label or table)
    return res.get("rows", []), ""


def fetch_related(ctx, entity_set, entity_id, relationship, fields, label):
    """GET <entity_set>(<id>)/<relationship>?$select=... -- a role's or team's
    related users/teams. Returns (rows or None, note)."""
    url = api(ctx.base_url, "%s(%s)/%s?$select=%s" % (entity_set, entity_id, relationship,
                                                       ",".join(fields)))
    res = ctx.http.get_all(url, max_pages=10, timeout=60)
    if res["status"] != 200:
        return None, _err(res, label)
    return res.get("rows", []), ""


def fetch_role_privileges(ctx, roleid):
    """
    Tries roles(<id>)/Microsoft.Dynamics.CRM.RetrieveRolePrivilegesRole() first -- the
    same bound-function family this toolkit already uses successfully for a USER's
    privileges (RetrieveUserPrivileges, in dvcommon.resolve_privileges), applied to a
    role instead. Confirmed live that this function does not exist on every API
    version (one on-premises org: consistent 404 "Resource not found for the segment"
    for every role), so on any failure this falls back to the roleprivileges table --
    the same source dvcommon.resolve_privileges itself falls back to for a user. That
    table only works FILTERED: an unfiltered read of this computed/virtual entity also
    404s (confirmed live, in this script's own first attempt). privilegedepthmask uses
    the same integer values (1/2/4/8) as the bound function's Depth, so no conversion
    is needed between the two sources.
    Returns (rows shaped like {"PrivilegeId", "Depth"} or None, note).
    """
    res = ctx.http.get(api(ctx.base_url,
                          "roles(%s)/Microsoft.Dynamics.CRM.RetrieveRolePrivilegesRole()"
                          % roleid), timeout=60)
    if res["status"] == 200 and isinstance(res["body"], dict):
        return res["body"].get("RolePrivileges", []) or [], ""

    fres, _ = get_with_select(ctx.http, ctx.base_url, "roleprivileges",
                              ["_privilegeid_value", "privilegedepthmask"],
                              query="$filter=_roleid_value eq %s" % roleid,
                              max_pages=10, timeout=60)
    if fres["status"] != 200:
        return None, _err(fres, "roleprivileges for role %s (RetrieveRolePrivilegesRole "
                          "also failed: %s)" % (roleid, status_word(res)))
    rows = [{"PrivilegeId": r.get("_privilegeid_value"), "Depth": r.get("privilegedepthmask")}
           for r in fres.get("rows", [])]
    return rows, ""


def build_access_map(ctx, entity, rights, dedup_roles=True):
    """Returns (role_rows, user_rows, notes)."""
    notes = []

    priv_rows, err = fetch_all(ctx, "privileges", ["privilegeid", "name"])
    if priv_rows is None:
        notes.append(err)
        return [], [], notes
    entity_l = entity.lower()
    wanted_prefixes = tuple("prv%s" % r.lower() for r in rights)
    matched_privs = [p for p in priv_rows if p.get("name") and p.get("privilegeid")
                     and p["name"].lower().startswith(wanted_prefixes)
                     and p["name"].lower().endswith(entity_l)]
    if not matched_privs:
        notes.append("No privilege name matched '%s' for rights %s out of %d privilege(s) "
                     "read -- check the entity's logical name is exact (e.g. "
                     "'adssf_command', not the display name)" % (entity, rights, len(priv_rows)))
        return [], [], notes
    print("    %d privilege(s) matched: %s" % (len(matched_privs),
          ", ".join(sorted(p["name"] for p in matched_privs))))
    priv_name_by_id = {p["privilegeid"]: p["name"] for p in matched_privs}

    role_rows_raw, err = fetch_all(ctx, "roles", ["roleid", "name", "_businessunitid_value"])
    if role_rows_raw is None:
        notes.append(err)
        return [], [], notes

    # A named security role is copied into EVERY business unit in Dataverse, so a modest
    # number of actually-distinct roles routinely explodes into thousands of rows here --
    # seen directly in testing (one real org: ~30 names, 8690 role rows). Checking every
    # one individually is both slow and, past a certain size, likely to run into rate
    # limiting. By default this checks the privilege set of ONE representative per NAME
    # and applies that result to every business-unit copy of it -- an approximation that
    # breaks only if a role's privileges were deliberately customised per-business-unit
    # after Dataverse's initial copy, which --no-dedup-roles checks for exhaustively.
    by_name = {}
    for r in role_rows_raw:
        if r.get("roleid") and r.get("name"):
            by_name.setdefault(r["name"], []).append(r)
    to_check = role_rows_raw if not dedup_roles else [names[0] for names in by_name.values()]
    if dedup_roles and len(to_check) < len(role_rows_raw):
        print("    %d role row(s) are %d distinct name(s) (each name copied per business "
              "unit) -- checking one representative per name (--no-dedup-roles for every "
              "copy individually)" % (len(role_rows_raw), len(to_check)))
    else:
        print("    checking %d role(s) for a matching privilege ..." % len(to_check))

    grants_by_name = {}
    checked, failed = 0, 0
    total = len(to_check)
    started = time.time()
    progress_every = max(1, total // 20)  # ~20 updates regardless of size
    for role in to_check:
        rid = role.get("roleid")
        if not rid:
            continue
        rp_rows, rerr = fetch_role_privileges(ctx, rid)
        checked += 1
        if checked % progress_every == 0 or checked == total:
            elapsed = time.time() - started
            rate = checked / elapsed if elapsed > 0 else 0
            remaining = (total - checked) / rate if rate > 0 else 0
            print("        %d/%d checked (%.1f/s, ~%ds remaining)"
                  % (checked, total, rate, remaining))
        if rp_rows is None:
            failed += 1
            if failed <= 3:  # one is enough to diagnose; avoid flooding notes for every role
                notes.append(rerr)
            continue
        for rp in rp_rows:
            name = rp.get("PrivilegeName")
            pid = rp.get("PrivilegeId")
            if name and name not in priv_name_by_id.values():
                # Some versions return the name directly; match it the same way the
                # initial privileges-table scan did, independent of PrivilegeId.
                if not (name.lower().startswith(wanted_prefixes)
                       and name.lower().endswith(entity_l)):
                    continue
                matched_name = name
            elif pid in priv_name_by_id:
                matched_name = priv_name_by_id[pid]
            else:
                continue
            key = role.get("name") if dedup_roles else rid
            grants_by_name.setdefault(key, {})[matched_name] = rp.get("Depth")
    if failed:
        notes.append("RetrieveRolePrivilegesRole failed for %d of %d role(s) checked "
                     "(see the sample error(s) above); those roles' access could not be "
                     "determined, which may understate the true reach." % (failed, checked))

    if not grants_by_name:
        notes.append("Matched privileges exist, but no role currently grants any of them.")
        return [], [], notes

    # Expand back out to every actual role id (every business-unit copy, if deduped) --
    # the privilege check above was per NAME, but who holds each copy is still per id.
    role_grants = {}
    if dedup_roles:
        for name, grants in grants_by_name.items():
            for r in by_name.get(name, []):
                role_grants[r["roleid"]] = grants
    else:
        role_grants = grants_by_name
    role_by_id = {r["roleid"]: r for r in role_rows_raw if r.get("roleid")}

    role_out, user_out = [], []
    team_members_cache = {}  # teamid -> rows, fetched once regardless of how many roles share it

    for rid, grants in role_grants.items():
        role = role_by_id.get(rid, {})
        role_name = role.get("name") or rid
        depths = [DEPTH_LABELS.get(d, str(d)) for d in grants.values() if d is not None]
        max_depth = max(grants.values()) if any(d is not None for d in grants.values()) else None

        direct_users, err = fetch_related(ctx, "roles", rid, "systemuserroles_association",
                                          ["fullname", "domainname", "systemuserid"],
                                          "direct role members for '%s'" % role_name)
        if direct_users is None:
            notes.append(err)
            direct_users = []
        for u in direct_users:
            for right_name in grants:
                user_out.append({"FullName": u.get("fullname") or "", "DomainName":
                                u.get("domainname") or "", "UserId": u.get("systemuserid") or "",
                                "Role": role_name, "Right": right_name,
                                "Depth": DEPTH_LABELS.get(grants[right_name], ""),
                                "Via": "direct"})

        teams, err = fetch_related(ctx, "roles", rid, "teamroles_association",
                                   ["teamid", "name"], "teams holding '%s'" % role_name)
        if teams is None:
            notes.append(err)
            teams = []
        users_via_teams = 0
        for team in teams:
            tid = team.get("teamid")
            if not tid:
                continue
            if tid not in team_members_cache:
                members, err = fetch_related(ctx, "teams", tid, "teammembership_association",
                                             ["fullname", "domainname", "systemuserid"],
                                             "members of team '%s'" % (team.get("name") or tid))
                if members is None:
                    notes.append(err)
                    members = []
                team_members_cache[tid] = members
            members = team_members_cache[tid]
            users_via_teams += len(members)
            for u in members:
                for right_name in grants:
                    user_out.append({"FullName": u.get("fullname") or "", "DomainName":
                                    u.get("domainname") or "",
                                    "UserId": u.get("systemuserid") or "", "Role": role_name,
                                    "Right": right_name,
                                    "Depth": DEPTH_LABELS.get(grants[right_name], ""),
                                    "Via": "team: %s" % (team.get("name") or tid)})

        role_out.append({"Role": role_name, "RoleId": rid,
                         "BusinessUnit": role.get("_businessunitid_value") or "",
                         "Rights": "; ".join(sorted(grants)),
                         "MaxDepth": DEPTH_LABELS.get(max_depth, ""),
                         "DirectUserCount": len(direct_users), "TeamCount": len(teams),
                         "UsersViaTeamsCount": users_via_teams,
                         "TotalReachableUsers": len(direct_users) + users_via_teams})
        print("      %-40s %-28s direct=%d teams=%d (+%d users)"
              % (role_name[:40], DEPTH_LABELS.get(max_depth, "")[:28], len(direct_users),
                 len(teams), users_via_teams))

    return role_out, user_out, notes


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    ap.add_argument("--entity", required=True, metavar="LOGICALNAME",
                    help="Table logical name, e.g. adssf_command (not the display name)")
    ap.add_argument("--rights", metavar="R1,R2", default=",".join(DEFAULT_RIGHTS),
                    help="Rights to resolve, comma-separated (default: %s)"
                         % ",".join(DEFAULT_RIGHTS))
    ap.add_argument("--no-dedup-roles", action="store_true",
                    help="Check every business-unit copy of every role individually "
                         "instead of one representative per role name (slower, but "
                         "exhaustive if a role's privileges were customised per-BU)")
    args = ap.parse_args()
    rights = [r.strip() for r in args.rights.split(",") if r.strip()]

    ctx = setup(args, "Dataverse table access resolver")
    print("\n[*] Resolving who can reach '%s' for rights: %s" % (args.entity, ", ".join(rights)))
    role_rows, user_rows, notes = build_access_map(ctx, args.entity, rights,
                                                    dedup_roles=not args.no_dedup_roles)

    write_csv(role_rows, ctx.path("access_roles.csv"), ROLE_COLUMNS)
    write_csv(user_rows, ctx.path("access_users.csv"), USER_COLUMNS)
    write_json({"entity": args.entity, "rights": rights, "roles": role_rows,
               "users": user_rows, "notes": notes}, ctx.path("access.json"))

    distinct_users = {(u["UserId"], u["DomainName"]) for u in user_rows if u["UserId"]}
    global_roles = [r for r in role_rows if "Global" in r["MaxDepth"]]

    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print("  %d role(s) grant access to '%s'" % (len(role_rows), args.entity))
    print("  %d distinct user(s) reachable (direct + via team membership)"
          % len(distinct_users))
    if global_roles:
        print("  [!] %d role(s) grant GLOBAL (org-wide) depth: %s"
              % (len(global_roles), ", ".join(r["Role"] for r in global_roles)))
    for n in notes:
        print("    note: %s" % n)

    @report_page("Table access resolver", SCRIPT,
                 "Every role, user and team that can reach one table")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Entity", args.entity, mono=True)
        rep.meta("Rights resolved", ", ".join(rights))
        rep.kpi("Roles", len(role_rows))
        rep.kpi("Distinct users reachable", len(distinct_users))
        rep.kpi("Global-depth roles", len(global_roles),
                tone="CRITICAL" if global_roles else "PASS")

        if global_roles:
            rep.callout("HIGH", "%d role(s) grant GLOBAL depth on '%s'"
                        % (len(global_roles), args.entity),
                        "Global depth means organisation-wide, not 'their own records'. "
                        "Anyone holding one of these roles -- directly or through a team -- "
                        "can reach every record in this table.",
                        ["%s: %s (%d user(s) reachable)"
                         % (r["Role"], r["Rights"], r["TotalReachableUsers"])
                         for r in global_roles])

        rep.section("Roles granting access",
                    rep.table(role_rows, ROLE_COLUMNS, pill_columns=("MaxDepth",)),
                    count="%d role(s)" % len(role_rows))
        rep.section("Users reachable (flattened)",
                    rep.table(user_rows, USER_COLUMNS, wrap_columns=("Via",)),
                    count="%d row(s)" % len(user_rows), open_by_default=False)

        for n in notes:
            rep.limits(n)
        rep.limits("A user is counted once per (role, right) combination they hold; the same "
                   "person can appear more than once in the flattened table if they hold "
                   "several of the matched roles, or hold one both directly and via a team.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
