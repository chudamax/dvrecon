#!/usr/bin/env python3
"""
dv_surface_check.py -- alternate and adjacent surface                      READ-ONLY

Phase 7 of the methodology. The current Web API is not the only way in, and the
organisation under test is not necessarily the only organisation reachable.

  1. LEGACY AND ALTERNATE ENDPOINTS
     Authorisation runs along different code paths on deprecated interfaces, and
     they commonly fall outside monitoring and WAF rules written for /api/data/.
     A restriction verified on the current API is not necessarily applied on the
     2011 SOAP service. Earlier Web API versions are probed too: occasionally an
     older version serves metadata or collections the current one refuses, so
     where --diff-versions is passed each version is asked for the same
     collection and the answers are compared.

  2. DEPLOYMENT DISCOVERY
     A deployment commonly hosts several organisations: production, test,
     training and historical copies. Non-production copies routinely hold full
     production data under materially weaker access control and with no
     monitoring.

     ENUMERATE, THEN STOP. This script lists them and does not touch them. Which
     of them are in scope is always a conversation, never an inference -- and
     the scope fence stays pinned to the target host so a discovery result
     cannot pull testing off-target by accident.

  3. THE ANONYMOUS BASELINE
     Repeats the core probes with NO credentials at all -- no cookie, no
     Authorization header -- and diffs against the authenticated run. Anything
     returning data in both is reachable anonymously.

     Dataverse requires authentication by default, so an anonymous response
     containing data indicates a serious failure: typically an over-permissive
     portal configuration, a reverse proxy terminating authentication without
     enforcing it, or an IFD claims error. TREAT IT AS AN INCIDENT RATHER THAN
     A FINDING -- it means there is no access control left to bypass.

     This is the cheapest way to turn an inventory into a finding, and it costs
     about seven requests.

OUTPUT (in --out-dir)
  legacy_endpoints.csv       every endpoint probed, with its verdict
  discovery_instances.csv    sibling organisations, enumerated not accessed
  anonymous_baseline.csv     per probe: status, whether data came back
  version_diff.csv           same collection across API versions (--diff-versions)

EXAMPLES
  python3 dv_surface_check.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_surface_check.py --base-url https://host/Org --cookie-file s.cookie \\
      --discovery --diff-versions
  python3 dv_surface_check.py --base-url https://host/Org --anon-only
"""

import argparse
from urllib.parse import urlparse

import requests

from dvcommon import (add_common_args, setup, finish, write_csv, write_json, status_word, api,
                      Http, walk_for_secrets, cell, API_VERSION, emit_report, report_page)

SCRIPT = "surface"

OLDER_VERSIONS = ["v8.0", "v8.1", "v8.2", "v9.0", "v9.1", "v9.2"]

# The core probes repeated without credentials. Seven requests, per the PDF.
ANON_PROBES = [
    ("service document", ""),
    ("WhoAmI", "WhoAmI()"),
    ("EntityDefinitions", "EntityDefinitions?$top=1"),
    ("systemusers", "systemusers?$top=1"),
    ("accounts", "accounts?$top=1"),
    ("contacts", "contacts?$top=1"),
    ("annotations", "annotations?$top=1"),
]


def probe_legacy(ctx):
    base = ctx.base_url
    p = urlparse(base)
    host_root = "%s://%s" % (p.scheme, p.netloc)
    org_path = p.path.rstrip("/")

    targets = [
        ("2011 SOAP organisation service", "%s/XRMServices/2011/Organization.svc" % base),
        ("2011 OData v2 (OrganizationData.svc)",
         "%s/XRMServices/2011/OrganizationData.svc/" % base),
        ("2011 discovery service", "%s/XRMServices/2011/Discovery.svc" % host_root),
        ("2011 SOAP (WSDL)", "%s/XRMServices/2011/Organization.svc?wsdl" % base),
        ("Legacy web services (SOAP 2007)",
         "%s/MSCRMServices/2007/CrmService.asmx" % base),
    ]
    for ver in OLDER_VERSIONS:
        if ver == API_VERSION:
            continue
        targets.append(("Web API %s" % ver, "%s%s/api/data/%s/" % (host_root, org_path, ver)))

    print("\n[1/4] Legacy and alternate endpoints -- %d probe(s)" % len(targets))
    rows = []
    for label, url in targets:
        res = ctx.http.get(url, accept="application/xml, application/json", timeout=30,
                           parse_json=False)
        # 400 on a SOAP endpoint usually means "reachable, wrong verb/payload".
        reachable = res["status"] in (200, 400)
        rows.append({"Endpoint": label, "Url": url,
                     "HTTPStatus": res["status"] if res["status"] is not None else "",
                     "Reachable": reachable,
                     "Note": (res.get("error") or "")[:160]})
        word = ("REACHABLE (HTTP %s)" % res["status"]) if reachable else status_word(res)
        print("    %s %-38s %s" % ("[!]" if reachable else "   ", label[:38], word))
    return rows


def diff_versions(ctx):
    """
    Ask each API version for the same collection. A version that answers where
    the current one refuses is a genuine authorisation inconsistency.
    """
    p = urlparse(ctx.base_url)
    host_root = "%s://%s" % (p.scheme, p.netloc)
    org_path = p.path.rstrip("/")
    collections = ["systemusers?$top=1", "roleprivileges?$top=1", "pluginassemblies?$top=1",
                   "audits?$top=1", "secureconfigurations?$top=1"]

    print("\n[2/4] API version comparison -- the same collection across %d version(s)"
          % len(OLDER_VERSIONS))
    rows = []
    for coll in collections:
        name = coll.split("?")[0]
        statuses = {}
        for ver in OLDER_VERSIONS:
            url = "%s%s/api/data/%s/%s" % (host_root, org_path, ver, coll)
            res = ctx.http.get(url, timeout=30)
            got_data = (res["status"] == 200 and isinstance(res["body"], dict)
                        and bool(res["body"].get("value")))
            statuses[ver] = (res["status"], got_data)
            rows.append({"Collection": name, "Version": ver,
                         "HTTPStatus": res["status"] if res["status"] is not None else "",
                         "DataReturned": got_data})
        current = statuses.get(API_VERSION, (None, False))
        better = [v for v, (s, d) in statuses.items() if d and not current[1]]
        line = "  ".join("%s=%s" % (v, s if s is not None else "ERR")
                         for v, (s, d) in statuses.items())
        print("    %-24s %s" % (name[:24], line))
        if better:
            print("        [!] %s returns DATA on %s but not on the current %s"
                  % (name, ", ".join(better), API_VERSION))
    return rows


def discover(ctx):
    """Enumerate sibling organisations. Enumerate only -- never follow."""
    p = urlparse(ctx.base_url)
    host_root = "%s://%s" % (p.scheme, p.netloc)
    print("\n[3/4] Deployment discovery -- enumerate, then STOP")
    rows = []
    for url in ("%s/api/discovery/v9.1/Instances" % host_root,
                "%s/api/discovery/v9.0/Instances" % host_root,
                "%s/XRMServices/2011/Discovery.svc" % host_root):
        res = ctx.http.get(url, timeout=30, parse_json=not url.endswith(".svc"))
        if res["status"] == 200 and isinstance(res["body"], dict):
            for inst in res["body"].get("value", []) or []:
                rows.append({"UniqueName": inst.get("UniqueName") or "",
                             "FriendlyName": inst.get("FriendlyName") or "",
                             "Url": inst.get("Url") or "",
                             "State": inst.get("State", ""),
                             "Source": url})
            if rows:
                break
        else:
            print("    %-46s %s" % (url.split("//")[-1][:46], status_word(res)))

    if rows:
        print("    [!] %d organisation(s) visible to this identity:" % len(rows))
        for r in rows:
            print("        %-28s %s" % ((r["UniqueName"] or r["FriendlyName"])[:28], r["Url"]))
        print("\n        These were ENUMERATED, not accessed. Non-production copies routinely")
        print("        hold full production data under weaker access control and with no")
        print("        monitoring. Confirm IN WRITING which are in scope before touching any.")
    else:
        print("    No sibling organisations were enumerable.")
    return rows


def anonymous_baseline(ctx, args):
    """
    A brand-new session with no cookies, no auth and none of this run's extra
    headers -- otherwise an Authorization header would leak in and the baseline
    would be meaningless.
    """
    print("\n[4/4] Anonymous baseline -- the core probes with NO credentials")
    session = requests.Session()
    session.verify = args.verify_ssl
    if args.proxy:
        proxy = args.proxy if "://" in args.proxy else "http://%s" % args.proxy
        session.proxies.update({"http": proxy, "https": proxy})
    anon = Http(session, token=None, extra_headers={}, allowed_hosts=ctx.allowed_hosts,
                max_retries=1, delay=args.delay)

    rows, secrets = [], []
    for label, path in ANON_PROBES:
        url = api(ctx.base_url, path)
        res = anon.get(url, timeout=30)
        body = res["body"] if isinstance(res["body"], dict) else {}
        got_data = res["status"] == 200 and bool(body.get("value") or body.get("UserId"))
        rows.append({"Probe": label, "Url": url,
                     "HTTPStatus": res["status"] if res["status"] is not None else "",
                     "DataReturned": got_data,
                     "Sample": cell(body.get("value") or body.get("UserId"), 400)
                               if got_data else ""})
        if got_data:
            secrets.extend(walk_for_secrets(body, "anonymous:%s" % label, label))
        print("    %s %-20s %s%s"
              % ("[!!]" if got_data else "    ", label,
                 status_word(res), "  <-- DATA RETURNED ANONYMOUSLY" if got_data else ""))

    # The anonymous session's requests belong in this run's evidence trail.
    ctx.http.log.extend(anon.log)
    ctx.http.request_count += anon.request_count
    return rows, secrets


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    c = ap.add_argument_group("checks")
    c.add_argument("--discovery", action="store_true",
                   help="Enumerate sibling organisations on the deployment")
    c.add_argument("--diff-versions", action="store_true",
                   help="Ask every API version for the same collections and compare")
    c.add_argument("--skip-legacy", action="store_true", help="Skip legacy endpoint probing")
    c.add_argument("--skip-anon", action="store_true", help="Skip the anonymous baseline")
    c.add_argument("--anon-only", action="store_true",
                   help="Only the anonymous baseline (about seven requests)")
    args = ap.parse_args()

    ctx = setup(args, "Dataverse alternate and adjacent surface")

    legacy_rows, version_rows, org_rows, anon_rows, secrets = [], [], [], [], []

    if not args.anon_only:
        if not args.skip_legacy:
            legacy_rows = probe_legacy(ctx)
        if args.diff_versions:
            version_rows = diff_versions(ctx)
        else:
            print("\n[2/4] API version comparison -- skipped (pass --diff-versions)")
        if args.discovery:
            org_rows = discover(ctx)
        else:
            print("\n[3/4] Deployment discovery -- skipped (pass --discovery). Sibling")
            print("      organisations are frequently out of scope; enumerate only with "
                  "sign-off.")

    if not args.skip_anon:
        anon_rows, secrets = anonymous_baseline(ctx, args)
    else:
        print("\n[4/4] Anonymous baseline -- SKIPPED. Without it this assessment cannot state")
        print("      whether any endpoint is reachable with no credentials at all.")

    # ---- outputs ----------------------------------------------------------
    if legacy_rows:
        write_csv(legacy_rows, ctx.path("legacy_endpoints.csv"),
                  ["Endpoint", "Url", "HTTPStatus", "Reachable", "Note"])
    if version_rows:
        write_csv(version_rows, ctx.path("version_diff.csv"),
                  ["Collection", "Version", "HTTPStatus", "DataReturned"])
    if org_rows:
        write_csv(org_rows, ctx.path("discovery_instances.csv"),
                  ["UniqueName", "FriendlyName", "Url", "State", "Source"])
        write_json(org_rows, ctx.path("discovery_instances.json"))
    if anon_rows:
        write_csv(anon_rows, ctx.path("anonymous_baseline.csv"),
                  ["Probe", "Url", "HTTPStatus", "DataReturned", "Sample"])
    if secrets:
        write_csv([{"Source": h["Source"], "Field": h["Field"], "Confidence": h["Confidence"],
                    "Rule": h["Rule"], "Evidence": cell(h["Evidence"], 600)} for h in secrets],
                  ctx.path("anonymous_secrets.csv"),
                  ["Source", "Field", "Confidence", "Rule", "Evidence"])

    # ---- summary -----------------------------------------------------------
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    anon_exposed = [r for r in anon_rows if r["DataReturned"]]
    if anon_exposed:
        print("  [!!] INCIDENT, not a finding: %d endpoint(s) returned data to a session with"
              % len(anon_exposed))
        print("       no cookie and no Authorization header:")
        for r in anon_exposed:
            print("       %-20s %s" % (r["Probe"], r["Url"]))
        print("\n       There is no access control left to bypass on these endpoints. The usual")
        print("       causes are an over-permissive portal configuration, a reverse proxy")
        print("       terminating authentication without enforcing it, or an IFD claims error.")
        print("       Escalate this to the client now rather than at report time.")
    elif anon_rows:
        print("  Anonymous baseline: no endpoint returned data without credentials.")
        print("  Authentication is being enforced on the probed paths.")

    reachable = [r for r in legacy_rows if r["Reachable"]]
    if reachable:
        print("\n  [!] %d deprecated or alternate endpoint(s) responded:" % len(reachable))
        for r in reachable:
            print("      %-40s HTTP %s" % (r["Endpoint"][:40], r["HTTPStatus"]))
        print("      Authorisation is enforced along different code paths on these interfaces,")
        print("      and they commonly fall outside monitoring and WAF rules written for")
        print("      /api/data/. Repeat the access-control testing against each.")

    if org_rows:
        print("\n  [!] %d organisation(s) enumerated on this deployment. NOT accessed."
              % len(org_rows))
        print("      Whether non-production copies are in scope is a conversation to have in")
        print("      writing before any of them is touched.")

    if not args.anon_only and args.skip_anon:
        print("\n  COVERAGE GAP: the anonymous baseline did not run, and it is the cheapest")
        print("  way to turn an inventory into a finding.")

    @report_page("Alternate and adjacent surface", SCRIPT,
                 "Legacy endpoints, sibling organisations, and what is reachable with no "
                 "credentials at all")
    def page(ctx, rep):
        rep.meta("Target", ctx.base_url, mono=True)
        rep.meta("Scope fence", ", ".join(ctx.allowed_hosts), mono=True)
        rep.meta("Current API version", API_VERSION)

        rep.kpi("Endpoints probed", len(legacy_rows))
        rep.kpi("Reachable", len(reachable), tone="MEDIUM" if reachable else "PASS")
        rep.kpi("Anonymous hits", len(anon_exposed),
                tone="CRITICAL" if anon_exposed else "PASS")
        rep.kpi("Organisations", len(org_rows), tone="MEDIUM" if org_rows else None)

        if anon_exposed:
            rep.callout("CRITICAL", "Data is reachable with no credentials at all",
                        "%d endpoint(s) returned data to a session with no cookie and no "
                        "Authorization header. Dataverse requires authentication by default, "
                        "so this is an INCIDENT rather than a finding -- there is no access "
                        "control left to bypass. The usual causes are an over-permissive "
                        "portal configuration, a reverse proxy terminating authentication "
                        "without enforcing it, or an IFD claims error. Escalate to the client "
                        "now rather than at report time." % len(anon_exposed),
                        ["%s -- %s" % (r["Probe"], r["Url"]) for r in anon_exposed])
        elif anon_rows:
            rep.callout("PASS", "Nothing was reachable anonymously",
                        "No core endpoint returned data to an unauthenticated session, so "
                        "authentication is being enforced on the probed paths.")

        if reachable:
            rep.callout("MEDIUM", "%d deprecated or alternate endpoint(s) responded"
                        % len(reachable),
                        "Authorisation runs along different code paths on these interfaces, "
                        "and they commonly fall outside monitoring and WAF rules written for "
                        "/api/data/. A restriction verified on the current API is not "
                        "necessarily applied here, so the access-control testing should be "
                        "repeated against each.",
                        ["%s -- HTTP %s" % (r["Endpoint"], r["HTTPStatus"])
                         for r in reachable])

        if org_rows:
            rep.callout("MEDIUM", "%d organisation(s) enumerated on this deployment"
                        % len(org_rows),
                        "ENUMERATED, NOT ACCESSED. Non-production copies routinely hold full "
                        "production data under materially weaker access control and with no "
                        "monitoring. Whether any of them is in scope is always a "
                        "conversation, never an inference -- confirm in writing before "
                        "touching one.",
                        ["%s -- %s" % (r["UniqueName"] or r["FriendlyName"], r["Url"])
                         for r in org_rows])

        if anon_rows:
            rep.section("Anonymous baseline",
                        rep.table(anon_rows, ["Probe", "Url", "HTTPStatus", "DataReturned",
                                              "Sample"],
                                  pill_columns=("DataReturned",),
                                  wrap_columns=("Url", "Sample"))
                        + rep.note("A brand-new session with no cookies, no Authorization "
                                   "header and none of this run's extra headers -- otherwise "
                                   "credentials would leak in and the baseline would be "
                                   "meaningless."),
                        count="%d probe(s)" % len(anon_rows))
        if legacy_rows:
            rep.section("Legacy and alternate endpoints",
                        rep.table(legacy_rows, ["Endpoint", "Url", "HTTPStatus", "Reachable",
                                               "Note"],
                                  pill_columns=("Reachable",),
                                  wrap_columns=("Url", "Note"))
                        + rep.note("HTTP 400 on a SOAP endpoint usually means reachable with "
                                   "the wrong verb or payload, so it counts as reachable."),
                        count="%d endpoint(s)" % len(legacy_rows))
        if version_rows:
            rep.section("API version comparison",
                        rep.table(version_rows, ["Collection", "Version", "HTTPStatus",
                                                 "DataReturned"],
                                  pill_columns=("DataReturned",))
                        + rep.note("A version that answers where the current one refuses is a "
                                   "genuine authorisation inconsistency, not just an old "
                                   "endpoint."),
                        count="%d probe(s)" % len(version_rows), open_by_default=False)
        if org_rows:
            rep.section("Organisations on this deployment",
                        rep.table(org_rows, ["UniqueName", "FriendlyName", "Url", "State",
                                             "Source"], wrap_columns=("Url", "Source")),
                        count="%d organisation(s)" % len(org_rows))
        if secrets:
            rep.section("Credential material in anonymously-reachable data",
                        rep.table([{"Source": h["Source"], "Field": h["Field"],
                                    "Confidence": h["Confidence"], "Rule": h["Rule"],
                                    "Evidence": h["Evidence"][:400]} for h in secrets],
                                  ["Source", "Field", "Confidence", "Rule", "Evidence"],
                                  pill_columns=("Confidence",),
                                  wrap_columns=("Evidence", "Rule")),
                        count="%d observation(s)" % len(secrets))

        if args.skip_anon:
            rep.limits("The anonymous baseline did not run (--skip-anon). Without it this "
                       "assessment cannot state whether any endpoint is reachable with no "
                       "credentials -- and it is the cheapest way to turn an inventory into "
                       "a finding.")
        if args.skip_legacy or args.anon_only:
            rep.limits("Legacy endpoints were not probed, so those code paths are untested.")
        if not args.discovery:
            rep.limits("Deployment discovery did not run (--discovery), so this report cannot "
                       "say whether sibling organisations are enumerable.")
        if not args.diff_versions:
            rep.limits("Earlier API versions were not compared (--diff-versions); "
                       "occasionally an older version serves what the current one refuses.")
        if org_rows:
            rep.limits("The organisations above were enumerated and deliberately NOT "
                       "accessed. The scope fence stayed pinned to %s so a discovery result "
                       "could not pull testing off-target."
                       % ", ".join(ctx.allowed_hosts))

    emit_report(ctx, page)
    finish(ctx, SCRIPT)


if __name__ == "__main__":
    main()
