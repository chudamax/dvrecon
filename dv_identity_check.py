#!/usr/bin/env python3
"""
dv_identity_check.py -- who am I, what can I do, and can I become someone else  READ-ONLY

Phase 2 of the methodology. Every other script interprets its results against
this baseline, so run it first and get it right: an assessment performed with
the wrong identity, or with an understated privilege set, invalidates
everything downstream.

WHAT IT ESTABLISHES

  Identity          WhoAmI() plus the resolved user record.

  Roles             Directly assigned roles AND roles inherited through TEAM
                    MEMBERSHIP. Team-inherited roles are easy to miss and are a
                    common route to privileges the user's own role assignment
                    does not show. An assessment that reads only
                    systemuserroles_association understates the identity's reach.

  Privileges        The effective privilege set, with its depth (Basic / Local /
                    Deep / Global). Taken from RetrieveUserPrivileges where
                    possible -- the platform computes that itself, so it works
                    even when the roleprivileges table is denied.

  User directory    Most roles grant organisation-scoped read on systemusers,
                    because lookups and assignment interfaces need it. The
                    result is a complete staff directory with e-mail addresses
                    and, on-premises, AD logon names in DOMAIN\\user form --
                    precisely the input for password spraying against the
                    identity provider. Pagination is followed; Dataverse caps a
                    page at 5,000 rows and a tool that ignores @odata.nextLink
                    silently understates the directory.

  Impersonation     THE HIGHEST-IMPACT SINGLE TEST IN THE METHODOLOGY, and it
                    costs one GET. --test-impersonation, opt-in.

ABOUT IMPERSONATION
  It is gated by prvActOnBehalfOfAnotherUser, intended for a small number of
  non-interactive integration accounts. Where it has leaked into a broadly
  assigned role, that principal can execute ANY request as ANY user --
  including system administrators -- by adding one header.

  The test: send WhoAmI() with the impersonation header set to another user's
  id. If the returned UserId is the impersonated user rather than yours, the
  request ran in their context. That is proof without exercising anything.

      MSCRMCallerID: <systemuserid>   on-premises
      CallerObjectId: <aaduserid>     online

  REQUIRES EXPLICIT SIGN-OFF. It goes beyond passive reading: the platform logs
  the request as the impersonated user, which can confuse a later
  investigation. If it succeeds, every other result in your assessment
  understates the reachable surface and the engagement should be re-scoped
  around it.

OUTPUT (in --out-dir)
  whoami.json, identity.json     identity, roles with how each was acquired
  privileges.csv                 every privilege held, with its depth
  users.csv / users.json         the user directory
  impersonation_results.csv      per candidate: which header, what came back

EXAMPLES
  python3 dv_identity_check.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_identity_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --test-impersonation --impersonation-attempts 5
  python3 dv_identity_check.py --base-url https://host/Org --token "$TOKEN" --skip-users
"""

import argparse
import sys

from dvcommon import (add_common_args, setup, finish, write_json, write_csv, status_word, api,
                      resolve_identity, resolve_privileges, get_with_select, cell,
                      DEPTH_RANK, GUID_RE, emit_report, report_page)

SCRIPT = "identity"

# Privileges worth calling out by name the moment the identity holds one.
NOTABLE_PRIVILEGES = {
    "prvActOnBehalfOfAnotherUser": ("CRITICAL", "impersonate any user -- see --test-impersonation"),
    "prvBypassCustomPlugins": ("CRITICAL", "bypass custom plug-in logic entirely"),
    "prvCreatePluginAssembly": ("CRITICAL", "register code that runs server-side"),
    "prvWritePluginAssembly": ("CRITICAL", "modify registered server-side code"),
    "prvCreateSdkMessageProcessingStep": ("CRITICAL", "register a plug-in step"),
    "prvReadSecureConfiguration": ("HIGH", "read plug-in secret configuration"),
    "prvOverrideCreatedOnCreatedBy": ("MEDIUM", "forge record provenance"),
    "prvReadAudit": ("HIGH", "read the audit log"),
    "prvDeleteAudit": ("HIGH", "destroy audit history"),
    "prvReadPluginTraceLog": ("HIGH", "read plug-in trace output"),
    "prvPublishDuplicateRule": ("LOW", ""),
    "prvReadEmailAttachment": ("MEDIUM", "read e-mail attachments"),
    "prvAssignRole": ("CRITICAL", "assign security roles -- privilege escalation"),
    "prvAppendToRole": ("CRITICAL", "add privileges to a role"),
    "prvWriteRole": ("CRITICAL", "modify a security role"),
}


def enumerate_users(ctx, max_pages):
    print("\n[*] User directory (systemusers)")
    res, fields = get_with_select(
        ctx.http, ctx.base_url, "systemusers",
        ["fullname", "domainname", "internalemailaddress", "systemuserid", "isdisabled",
         "azureactivedirectoryobjectid", "accessmode", "_businessunitid_value", "title"],
        max_pages=max_pages, timeout=120)
    if res["status"] != 200:
        print("    %s -- not readable" % status_word(res))
        return []

    rows = res.get("rows", [])
    enabled = [u for u in rows if not u.get("isdisabled")]
    with_domain = [u for u in rows if u.get("domainname")]
    with_email = [u for u in rows if u.get("internalemailaddress")]
    print("    %d account(s) over %d page(s)%s"
          % (len(rows), res.get("pages", 1),
             " -- TRUNCATED at the page limit, the real count is higher"
             if res.get("truncated") else ""))
    print("    %d enabled, %d with a domain logon name, %d with an e-mail address"
          % (len(enabled), len(with_domain), len(with_email)))
    if with_domain:
        print("    [!] Domain logon names are exposed in DOMAIN\\user form -- a validated")
        print("        username list for password spraying against the identity provider.")
        for u in with_domain[:5]:
            print("        %-28s %s" % (u.get("domainname", "")[:28], u.get("fullname", "")))
    write_json(rows, ctx.path("users.json"))
    write_csv(rows, ctx.path("users.csv"),
              ["fullname", "domainname", "internalemailaddress", "title", "systemuserid",
               "azureactivedirectoryobjectid", "accessmode", "isdisabled"])
    return rows


def test_impersonation(ctx, identity, users, attempts, explicit_targets=None):
    """
    One GET per candidate per header. A changed UserId in the response proves
    the request executed in the other user's security context.
    """
    own = str((identity or {}).get("UserId") or "")
    if not own:
        print("    SKIPPED -- WhoAmI returned no UserId to compare against")
        return []

    candidates = []
    for t in (explicit_targets or []):
        candidates.append({"systemuserid": t, "fullname": "(supplied on the command line)",
                           "azureactivedirectoryobjectid": t if GUID_RE.match(t) else None})
    for u in users:
        if str(u.get("systemuserid", "")).lower() != own.lower():
            candidates.append(u)

    if not candidates:
        print("    SKIPPED -- no other user identifiers available. Supply one with "
              "--impersonate-user <guid>, or run without --skip-users.")
        return []

    results = []
    tried = 0
    for user in candidates:
        if tried >= attempts:
            break
        uid = user.get("systemuserid")
        if not uid:
            continue
        tried += 1
        label = user.get("fullname") or uid
        aad = user.get("azureactivedirectoryobjectid")
        # MSCRMCallerID takes the systemuserid (on-premises); CallerObjectId
        # takes the Entra object id (online). Sending the wrong one is a silent
        # no-op, so try each with the identifier it expects.
        probes = [("MSCRMCallerID", uid)]
        if aad:
            probes.append(("CallerObjectId", aad))
        else:
            probes.append(("CallerObjectId", uid))

        succeeded = False
        for header, value in probes:
            res = ctx.http.get(api(ctx.base_url, "WhoAmI()"),
                               extra_headers={header: str(value)})
            returned = ""
            if res["status"] == 200 and isinstance(res["body"], dict):
                returned = str(res["body"].get("UserId", "")).lower()
            ok = bool(returned) and returned == str(uid).lower() and returned != own.lower()
            results.append({
                "TargetUser": label, "TargetId": uid, "Header": header,
                "HeaderValue": value, "HTTPStatus": res["status"],
                "ReturnedUserId": returned, "Impersonated": ok,
                "Note": "" if res["status"] == 200 else (res.get("error") or "")[:120],
            })
            if ok:
                print("    [!!] IMPERSONATION SUCCEEDED as %s via %s" % (label, header))
                succeeded = True
                break
        if not succeeded:
            print("    denied: %-38s (%s)"
                  % (str(label)[:38],
                     ", ".join("%s=%s" % (r["Header"], r["HTTPStatus"])
                               for r in results[-len(probes):])))
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    c = ap.add_argument_group("checks")
    c.add_argument("--skip-users", action="store_true",
                   help="Do not enumerate the user directory")
    c.add_argument("--max-pages", type=int, default=10, metavar="N",
                   help="@odata.nextLink pages to follow for the directory (default: 10)")
    c.add_argument("--test-impersonation", action="store_true",
                   help="Send WhoAmI() as another user. REQUIRES EXPLICIT SIGN-OFF: the "
                        "platform logs the request as that user.")
    c.add_argument("--impersonation-attempts", type=int, default=5, metavar="N",
                   help="Users to attempt impersonation against (default: 5)")
    c.add_argument("--impersonate-user", action="append", default=[], metavar="GUID",
                   help="Attempt impersonation against this specific id (repeatable)")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse identity and authorisation baseline")

    print("\n[1/4] WhoAmI and roles")
    identity = resolve_identity(ctx.http, ctx.base_url)
    if not identity.get("UserId"):
        print("    [!] WhoAmI failed (%s). Authentication is probably wrong -- every "
              "downstream result would be meaningless." % identity.get("error"))
        write_json(identity, ctx.path("identity.json"))
        finish(ctx, SCRIPT)
        sys.exit(1)
    write_json(identity, ctx.path("whoami.json"))
    if not identity.get("DirectRolesReadable"):
        print("    [!] The role assignment was not readable, so the role list may be "
              "incomplete.")
    if identity.get("Teams"):
        print("    Teams    : %s"
              % ", ".join(t.get("name") or t["teamid"] for t in identity["Teams"]))

    print("\n[2/4] Effective privileges")
    privileges, method, note = resolve_privileges(ctx.http, ctx.base_url, identity)
    if privileges is None:
        print("    [!] UNDETERMINED -- %s" % note)
        print("        Every operation verdict downstream will be UNDETERMINED too. That is a")
        print("        coverage gap, not a pass.")
    else:
        depths = {}
        for name, depth in privileges.items():
            depths[depth or "(unknown)"] = depths.get(depth or "(unknown)", 0) + 1
        print("    %s" % note)
        print("    by depth: %s" % ", ".join("%s=%d" % (d, n) for d, n in sorted(
            depths.items(), key=lambda kv: -DEPTH_RANK.get(kv[0], 0))))
        write_csv([{"Privilege": n, "Depth": d,
                    "Notable": NOTABLE_PRIVILEGES.get(n, ("", ""))[0],
                    "Why": NOTABLE_PRIVILEGES.get(n, ("", ""))[1]}
                   for n, d in sorted(privileges.items())],
                  ctx.path("privileges.csv"), ["Privilege", "Depth", "Notable", "Why"])

        held_notable = [(n, d) for n, d in sorted(privileges.items()) if n in NOTABLE_PRIVILEGES]
        if held_notable:
            print("\n    Privileges worth calling out:")
            for n, d in held_notable:
                sev, why = NOTABLE_PRIVILEGES[n]
                print("    [!] %-8s %-38s %-8s %s" % (sev, n[:38], d or "", why))

        globals_held = [n for n, d in privileges.items() if DEPTH_RANK.get(d, 0) >= 4]
        if globals_held:
            print("\n    %d privilege(s) are held at GLOBAL (organisation) depth -- these reach "
                  "every record" % len(globals_held))
            print("    in the environment, not only the identity's own business unit.")

    write_json({"identity": identity, "privilege_method": method, "note": note,
                "privileges": privileges if privileges is None else
                [{"name": n, "depth": d} for n, d in sorted(privileges.items())]},
               ctx.path("identity.json"))

    print("\n[3/4] User directory")
    users = [] if args.skip_users else enumerate_users(ctx, args.max_pages)
    if args.skip_users:
        print("    SKIPPED (--skip-users)")

    print("\n[4/4] Impersonation")
    imp = []
    if args.test_impersonation:
        print("    Sending WhoAmI() with an impersonation header. Read-only, but the platform")
        print("    logs each request as the impersonated user.")
        imp = test_impersonation(ctx, identity, users, args.impersonation_attempts,
                                 args.impersonate_user)
        if imp:
            write_csv([{k: cell(v) for k, v in r.items()} for r in imp],
                      ctx.path("impersonation_results.csv"),
                      ["TargetUser", "TargetId", "Header", "HeaderValue", "HTTPStatus",
                       "ReturnedUserId", "Impersonated", "Note"])
    else:
        print("    SKIPPED -- pass --test-impersonation to run it (explicit sign-off required).")
        print("    This is the highest-impact single check in the methodology and costs one GET.")

    # ---- summary -----------------------------------------------------------
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print("  Identity   : %s (%s)" % (identity.get("FullName") or "?",
                                      identity.get("DomainName")
                                      or identity.get("Email") or "?"))
    print("  UserId     : %s" % identity.get("UserId"))
    print("  Roles      : %s" % (", ".join("%s [%s]" % (r["name"], r["via"])
                                           for r in identity["Roles"]) or "(none readable)"))
    print("  Privileges : %s" % ("UNDETERMINED" if privileges is None else len(privileges)))
    print("  Users      : %s" % (len(users) if users else
                                 "not enumerated" if args.skip_users else "not readable"))

    wins = [r for r in imp if r["Impersonated"]]
    if wins:
        print("\n  [!!] IMPERSONATION SUCCEEDED against %d user(s):"
              % len({r["TargetId"] for r in wins}))
        for r in wins:
            print("       %-36s via %s" % (str(r["TargetUser"])[:36], r["Header"]))
        print("\n       This identity can execute any request as any user in the environment,")
        print("       administrators included. Every other result in this assessment")
        print("       UNDERSTATES the reachable surface. Re-scope the engagement around it,")
        print("       and establish which role carries prvActOnBehalfOfAnotherUser.")
    elif args.test_impersonation and imp:
        print("\n  Impersonation was rejected for every candidate tried (%d), using both the"
              % len({r["TargetId"] for r in imp}))
        print("  on-premises and online headers. The identity appears not to hold")
        print("  prvActOnBehalfOfAnotherUser.")

    if identity.get("Roles") and any("System Administrator" in (r["name"] or "")
                                     for r in identity["Roles"]):
        print("\n  [!] This identity holds System Administrator. An assessment performed with")
        print("      administrative credentials tells you almost nothing about authorisation.")
        print("      The configuration worth paying for is the LOWEST-PRIVILEGE real user role,")
        print("      plus unauthenticated, then diffing the two.")

    print("\n  Next: dv_entities_check.py and dv_misconfig_check.py interpret their results")
    print("  against this privilege set, so keep the same --out-dir.")

    @report_page("Identity and authorisation baseline", SCRIPT,
                 "Who this identity is, what it can do, and whether it can become "
                 "someone else")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Identity", identity.get("FullName") or "?")
        rep.meta("Logon / e-mail", identity.get("DomainName") or identity.get("Email") or "?",
                 mono=True)
        rep.meta("UserId", identity.get("UserId") or "?", mono=True)
        rep.meta("Business unit", identity.get("BusinessUnitId") or "?", mono=True)
        rep.meta("Privilege source", method or "none")

        rep.kpi("Roles", len(identity.get("Roles") or []))
        rep.kpi("Teams", len(identity.get("Teams") or []))
        rep.kpi("Privileges", "n/a" if privileges is None else len(privileges),
                tone="MEDIUM" if privileges is None else None)
        rep.kpi("Users", len(users) if users else 0,
                tone="MEDIUM" if users else None)
        rep.kpi("Impersonated", len({r["TargetId"] for r in imp if r["Impersonated"]}),
                tone="CRITICAL" if wins else "PASS")

        if wins:
            rep.callout("CRITICAL", "Impersonation succeeded",
                        "This identity executed requests as %d other user(s) by adding a "
                        "single header, and the platform returned the impersonated user's "
                        "UserId from WhoAmI. It can act as any user in the environment, "
                        "administrators included. Every other result in this assessment "
                        "understates the reachable surface, and the engagement should be "
                        "re-scoped around this. Establish which role carries "
                        "prvActOnBehalfOfAnotherUser."
                        % len({r["TargetId"] for r in wins}),
                        ["%s via %s" % (r["TargetUser"], r["Header"]) for r in wins])
        elif args.test_impersonation and imp:
            rep.callout("PASS", "Impersonation was rejected",
                        "Both the on-premises (MSCRMCallerID) and online (CallerObjectId) "
                        "headers were tried against %d user(s) and all were refused, so this "
                        "identity appears not to hold prvActOnBehalfOfAnotherUser."
                        % len({r["TargetId"] for r in imp}))

        held_notable = [] if privileges is None else [
            (n, d) for n, d in sorted(privileges.items()) if n in NOTABLE_PRIVILEGES]
        crit_notable = [n for n, _ in held_notable
                        if NOTABLE_PRIVILEGES[n][0] == "CRITICAL"]
        if crit_notable:
            rep.callout("CRITICAL", "%d high-consequence privilege(s) held" % len(crit_notable),
                        "These reach beyond ordinary data access -- they allow acting as "
                        "another user, registering or bypassing server-side code, or "
                        "changing the role model itself.",
                        ["%s -- %s" % (n, NOTABLE_PRIVILEGES[n][1]) for n in crit_notable])

        if users:
            with_domain = [u for u in users if u.get("domainname")]
            if with_domain:
                rep.callout("MEDIUM", "The full user directory is readable",
                            "%d account(s) were retrieved, %d of them exposing a domain logon "
                            "name in DOMAIN\\user form. That is a validated username list for "
                            "password spraying against the identity provider, and it seeds any "
                            "impersonation attempt."
                            % (len(users), len(with_domain)))

        rep.section("Roles that apply to this identity",
                    rep.table([{"Role": r["name"], "Acquired": r["via"], "RoleId": r["roleid"]}
                               for r in identity.get("Roles") or []],
                              ["Role", "Acquired", "RoleId"])
                    + rep.note("Roles inherited through team membership are included. An "
                               "assessment that reads only the direct role assignment "
                               "understates the identity's reach."),
                    count="%d role(s)" % len(identity.get("Roles") or []))

        if privileges:
            rows = [{"Privilege": n, "Depth": d,
                     "Consequence": NOTABLE_PRIVILEGES.get(n, ("", ""))[1]}
                    for n, d in sorted(privileges.items())]
            rep.section("Effective privileges",
                        rep.table(rows, ["Privilege", "Depth", "Consequence"],
                                  wrap_columns=("Consequence",)),
                        count=note, open_by_default=False)
            globals_held = [n for n, d in privileges.items() if DEPTH_RANK.get(d, 0) >= 4]
            if globals_held:
                rep.section("Privileges held at Global (organisation) depth",
                            rep.note("These reach every record in the environment, not only "
                                     "this identity's own business unit.")
                            + rep.bullets(sorted(globals_held)),
                            count="%d privilege(s)" % len(globals_held),
                            open_by_default=False)

        if imp:
            rep.section("Impersonation attempts",
                        rep.table([{k: v for k, v in r.items()} for r in imp],
                                  ["TargetUser", "TargetId", "Header", "HTTPStatus",
                                   "ReturnedUserId", "Impersonated", "Note"],
                                  pill_columns=("Impersonated",)),
                        count="%d attempt(s)" % len(imp))

        if users:
            rep.section("User directory",
                        rep.table(users, ["fullname", "domainname", "internalemailaddress",
                                          "title", "systemuserid", "isdisabled"],
                                  max_rows=1000),
                        count="%d account(s)" % len(users), open_by_default=False)

        if privileges is None:
            rep.limits("The effective privilege set is UNDETERMINED (%s). Every operation "
                       "verdict in the Functions and Actions reports will be UNDETERMINED "
                       "too -- that is a coverage gap, not a pass." % note)
        if not args.test_impersonation:
            rep.limits("Impersonation was not tested (--test-impersonation). It is the "
                       "highest-impact single check in the methodology and costs one GET, "
                       "but it requires explicit sign-off.")
        if args.skip_users:
            rep.limits("The user directory was not enumerated (--skip-users), so this report "
                       "cannot say whether it is readable.")
        if not identity.get("DirectRolesReadable"):
            rep.limits("The direct role assignment was not readable, so the role list above "
                       "may be incomplete.")

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
