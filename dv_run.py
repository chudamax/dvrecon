#!/usr/bin/env python3
"""
dv_run.py -- run the split scripts in order, into one output directory  READ-ONLY

A thin orchestrator. It runs each dv_*_check.py as a separate process with the
target and authentication arguments you give it, in the order the methodology
expects, so later scripts can use what earlier ones wrote (dv_entities_check.py
writes entities.json and columns_secured.csv, which dv_bypass_check.py reads).

ORDER, AND WHY
  1. identity    establishes the identity and privilege set that EVERY later
                 verdict is interpreted against. Getting this wrong invalidates
                 everything downstream, so it runs first.
  2. entities    the complete table assessment: export, per-table read check,
                 credential-bearing columns, and (with --read-data) the full
                 contents of everything readable.
  3. misconfig   the cheap platform-misconfiguration sweep over built-in tables.
  4. functions   custom Functions: verdict, implementation, assemblies.
  5. actions     custom Actions: verdict from the privilege model only, never
                 invoked.
  6. bypass      what a denied read did not actually protect. Runs after
                 entities because it needs the denied list and the secured
                 columns.
  7. sources     recovers the client's own source code to disk.
  8. surface     legacy endpoints, sibling orgs, the anonymous baseline.

  Each script writes its own request log, so the evidence trail stays
  attributable per step rather than merging into one undifferentiated list.

PROFILES
  --profile quick   identity, entities, misconfig, surface -- the cheap pass.
                    Metadata and one-row probes only; no table is read in full.
  --profile standard (default)  all eight, and entities reads table contents.
  --profile full    all eight with every opt-in check: --probe, --export-dll,
                    --fetchxml, --forms, --diff-versions, --discovery,
                    --save-records, --column-limit 0. Still read-only, but
                    --probe calls custom Functions and --discovery enumerates
                    sibling organisations, so this needs sign-off.
                    Impersonation always requires --impersonation.

EXAMPLES
  python3 dv_run.py --base-url https://host/Org --cookie-file session.cookie
  python3 dv_run.py --base-url https://host/Org --cookie-file s.cookie \\
      --profile full --out-dir ./assessment --delay 0.3
  python3 dv_run.py --base-url https://host/Org --token "$TOKEN" \\
      --profile quick --dry-run
"""

import argparse
import os
import subprocess
import sys
import time

# read_csv_rows also raises the csv field-size limit on import: secret_records.csv
# holds a whole record per field and overflows the module default.
from dvcommon import read_csv_rows as read_rows

HERE = os.path.dirname(os.path.abspath(__file__))


def truthy(value):
    return str(value or "").strip().lower() in ("true", "yes", "1")


def collect_highlights(out_dir):
    """
    Reads back what the steps wrote and pulls out the few findings worth seeing
    before opening anything else, most severe first.
    """
    out = []

    imp = [r for r in read_rows(out_dir, "impersonation_results.csv")
           if truthy(r.get("Impersonated"))]
    if imp:
        out.append(("CRITICAL", "Impersonation succeeded",
                    "This identity executed requests as %d other user(s) by adding one "
                    "header. It can act as any user in the environment, administrators "
                    "included, so every other result here understates the reachable "
                    "surface. See the Identity report."
                    % len({r.get("TargetId") for r in imp})))

    anon = [r for r in read_rows(out_dir, "anonymous_baseline.csv")
            if truthy(r.get("DataReturned"))]
    if anon:
        out.append(("CRITICAL", "Data reachable with no credentials",
                    "%d endpoint(s) returned data to a session with no cookie and no "
                    "Authorization header. Treat this as an incident rather than a finding: "
                    "there is no access control left to bypass. See the Surface report."
                    % len(anon)))

    mis = read_rows(out_dir, "misconfig_findings.csv")
    crit = [r for r in mis if r.get("Severity") == "CRITICAL"
            and r.get("Access") == "ACCESSIBLE"]
    if crit:
        out.append(("CRITICAL", "%d critical platform table(s) readable" % len(crit),
                    "Including %s. The usual cause is a single over-broad security role "
                    "granting organisation-scoped read -- identify the role rather than the "
                    "table. See the Misconfiguration report."
                    % ", ".join(r.get("EntitySet", "") for r in crit[:4])))

    flagged = read_rows(out_dir, "secret_records.csv")
    if flagged:
        out.append(("HIGH", "Credential material found in %d record(s)" % len(flagged),
                    "The complete record is included as evidence for each. The finding is "
                    "not the string, though -- it is what the string opens, and establishing "
                    "that is manual work. See the Tables report."))

    cred_cols = read_rows(out_dir, "columns_credential_named.csv")
    if cred_cols:
        denied_names = {r.get("LogicalName") for r in read_rows(out_dir, "entities.csv")
                        if r.get("Access") == "DENIED"}
        on_denied = sorted({c.get("Entity") for c in cred_cols
                            if c.get("Entity") in denied_names})
        if on_denied:
            out.append(("MEDIUM", "Credential-named columns on %d table(s) whose rows are "
                        "denied" % len(on_denied),
                        "Column metadata is readable even where the rows are not, so these "
                        "are known credential stores that a direct read will not reach. The "
                        "route to their values is sharing, impersonation or relationship "
                        "traversal. See the Tables and Bypass reports."))

    ungated = [r for r in read_rows(out_dir, "actions.csv") if r.get("Verdict") == "UNGATED"]
    if ungated:
        out.append(("CRITICAL", "%d state-changing Action(s) have no execute privilege"
                    % len(ungated),
                    "Any authenticated principal can call these. Where such an operation "
                    "performs privileged work internally it bypasses the table-level "
                    "security model entirely, and it will not appear in any review of "
                    "security roles. See the Actions report."))

    src = [r for r in read_rows(out_dir, "sources_index.csv")
           if r.get("Kind") == "assemblies" and r.get("File")]
    if src:
        out.append(("HIGH", "%d compiled assembly(ies) recovered" % len(src),
                    "These decompile to near-original source. Read them for "
                    "CreateOrganizationService(null), which runs as SYSTEM, and for a "
                    "missing re-check of the caller's authorisation. See the Sources report."))

    leaked = [r for r in read_rows(out_dir, "bypass_expand.csv")
              if truthy(r.get("DataReturned"))]
    leaked += [r for r in read_rows(out_dir, "bypass_fetchxml.csv")
               if truthy(r.get("DataReturned"))]
    if leaked:
        out.append(("HIGH", "%d denied table(s) were reachable anyway" % len(leaked),
                    "Relationship traversal or a FetchXML join returned data that a direct "
                    "read refused, so those denials are not protecting the data. See the "
                    "Bypass report."))

    if not out:
        out.append(("PASS", "No high-severity finding was surfaced automatically",
                    "Read that together with each report's coverage gaps: a check that could "
                    "not run is not a check that passed."))
    return out

# name -> (script, extra args by profile)
STEPS = [
    ("identity",  "dv_identity_check.py",  {"full": []}),
    ("entities",  "dv_entities_check.py",  {"standard": ["--read-data"],
                                            "full": ["--read-data", "--column-limit", "0",
                                                     "--lookups", "--save-records"]}),
    ("misconfig", "dv_misconfig_check.py", {"full": ["--extra-tables"]}),
    ("functions", "dv_functions_check.py", {"full": ["--probe", "--export-dll",
                                                     "--skeletons"]}),
    ("actions",   "dv_actions_check.py",   {"full": ["--export-dll", "--flow-definitions"]}),
    ("bypass",    "dv_bypass_check.py",    {"full": ["--fetchxml", "--forms"]}),
    ("sources",   "dv_sources_check.py",   {}),
    ("surface",   "dv_surface_check.py",   {"full": ["--diff-versions", "--discovery"]}),
]

PROFILES = {
    "quick": ["identity", "entities", "misconfig", "surface"],
    "standard": [name for name, _, _ in STEPS],
    "full": [name for name, _, _ in STEPS],
}

# Arguments every script accepts, forwarded as given.
PASSTHROUGH_VALUE = ["--base-url", "--out-dir", "--allowed-hosts", "--token", "--username",
                     "--password", "--domain", "--cookie", "--cookie-file", "--proxy",
                     "--delay", "--max-retries"]
PASSTHROUGH_FLAG = ["--verify-ssl", "--verbose"]


def build_args(args, name, script_extra):
    out = [sys.executable, os.path.join(HERE, script_extra[0])]
    for flag in PASSTHROUGH_VALUE:
        value = getattr(args, flag.lstrip("-").replace("-", "_"), None)
        if value not in (None, ""):
            out += [flag, str(value)]
    for flag in PASSTHROUGH_FLAG:
        if getattr(args, flag.lstrip("-").replace("-", "_"), False):
            out.append(flag)
    out += script_extra[1]
    if name == "identity" and args.impersonation:
        out.append("--test-impersonation")
    if not args.no_html:
        # Each step writes its own page; only the last run needs to rebuild the
        # index, but rebuilding it every time keeps it correct if a step fails.
        out.append("--html")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", required=True, help="e.g. https://host/OrgName")
    ap.add_argument("--out-dir", default="dv_output",
                   help="Shared output directory for every step (default: dv_output)")
    ap.add_argument("--allowed-hosts", help="Hard-pin the engagement scope")
    ap.add_argument("--token")
    ap.add_argument("--username")
    ap.add_argument("--password")
    ap.add_argument("--domain")
    ap.add_argument("--cookie")
    ap.add_argument("--cookie-file")
    ap.add_argument("--proxy", help="Proxy, e.g. 127.0.0.1:8080")
    ap.add_argument("--verify-ssl", action="store_true")
    ap.add_argument("--delay", type=float, help="Delay before each request, in seconds")
    ap.add_argument("--max-retries", type=int)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--profile", choices=sorted(PROFILES), default="standard",
                   help="Which steps to run and how hard (default: standard)")
    ap.add_argument("--only", metavar="S1,S2",
                   help="Run only these steps: %s" % ", ".join(n for n, _, _ in STEPS))
    ap.add_argument("--skip", metavar="S1,S2", help="Skip these steps")
    ap.add_argument("--impersonation", action="store_true",
                   help="Add --test-impersonation to the identity step. EXPLICIT SIGN-OFF "
                        "REQUIRED: the platform logs each request as the impersonated user.")
    ap.add_argument("--no-html", action="store_true",
                   help="Do not write the per-module HTML reports (CSV and JSON only)")
    ap.add_argument("--dry-run", action="store_true",
                   help="Print the command line for each step and exit, sending nothing")
    ap.add_argument("--keep-going", action="store_true",
                   help="Continue after a step exits non-zero (default: continue anyway, "
                        "this flag is kept for clarity)")
    args = ap.parse_args()

    selected = list(PROFILES[args.profile])
    if args.only:
        wanted = {s.strip() for s in args.only.split(",") if s.strip()}
        selected = [s for s in selected if s in wanted] or [s for s in wanted]
    if args.skip:
        unwanted = {s.strip() for s in args.skip.split(",") if s.strip()}
        selected = [s for s in selected if s not in unwanted]

    by_name = {name: (script, extras) for name, script, extras in STEPS}
    plan = []
    for name in [n for n, _, _ in STEPS if n in selected]:
        script, extras = by_name[name]
        # Per-profile extra arguments; a profile with no entry gets the plain run.
        plan.append((name, build_args(args, name, (script, extras.get(args.profile, [])))))

    print("=" * 78)
    print("Dataverse assessment -- %s profile, %d step(s)  [READ-ONLY]"
          % (args.profile, len(plan)))
    print("=" * 78)
    print("Target     : %s" % args.base_url)
    print("Output     : %s/" % args.out_dir)
    print("Steps      : %s" % ", ".join(name for name, _ in plan))
    if args.profile == "full":
        print("\nNOTE: the full profile calls custom Functions (--probe) and enumerates sibling")
        print("      organisations (--discovery). Both go beyond passive reading. Everything")
        print("      stays GET; Actions are never invoked.")
    if args.impersonation:
        print("\nNOTE: impersonation testing is ENABLED. The platform logs each probe as the")
        print("      impersonated user. Confirm this is signed off.")

    if args.dry_run:
        print("\nDry run -- nothing was sent. Commands:\n")
        for name, cmd in plan:
            print("  # %s" % name)
            print("  %s\n" % " ".join(cmd))
        return 0

    os.makedirs(args.out_dir, exist_ok=True)
    results = []
    started = time.time()
    for i, (name, cmd) in enumerate(plan, 1):
        print("\n" + "#" * 78)
        print("# [%d/%d] %s" % (i, len(plan), name))
        print("#" * 78)
        step_started = time.time()
        try:
            proc = subprocess.run(cmd)
            code = proc.returncode
        except KeyboardInterrupt:
            print("\n[!] Interrupted. Output written so far is in %s/" % args.out_dir)
            return 130
        except OSError as e:
            print("[!] Could not run %s: %s" % (name, e))
            code = -1
        results.append((name, code, time.time() - step_started))
        # A non-zero exit usually means "this check could not run here" (metadata
        # denied, no portal, nothing to assess) rather than a broken run, so the
        # sequence continues and the summary records it.
        if code != 0:
            print("\n[!] %s exited with code %s -- continuing." % (name, code))

    # Rebuild the index once at the end, now that every page exists and the
    # findings from all of them can be summarised on it.
    if not args.no_html:
        try:
            import dvreport
            highlights = collect_highlights(args.out_dir)
            identity = None
            ident_path = os.path.join(args.out_dir, "identity.json")
            if os.path.isfile(ident_path):
                import json
                with open(ident_path) as f:
                    data = json.load(f)
                ident = data.get("identity") if isinstance(data, dict) else None
                if isinstance(ident, dict):
                    identity = "%s (%s)" % (ident.get("FullName") or "?",
                                            ident.get("DomainName")
                                            or ident.get("Email") or "?")
            index = dvreport.write_index(args.out_dir, base_url=args.base_url,
                                         identity=identity, highlights=highlights)
            print("\n[*] Overview report: %s" % index)
            for tone, heading, _ in highlights:
                print("    [%s] %s" % (tone, heading))
        except Exception as e:                      # noqa: BLE001
            # The overview only summarises what the steps already wrote. Every
            # step has finished by this point, so a failure here must not
            # discard a completed assessment -- deliberately broad, and it
            # reports what survived rather than just the error.
            print("\n[!] Could not build the overview page: %s: %s"
                  % (type(e).__name__, e))
            print("    Every step above has already written its own CSV, JSON and HTML into")
            print("    %s/ -- that output is complete and unaffected. Only the combined"
                  % args.out_dir)
            print("    index.html is missing; open the individual report_*.html files instead.")

    elapsed = time.time() - started
    print("\n" + "=" * 78)
    print("RUN SUMMARY")
    print("=" * 78)
    for name, code, took in results:
        print("  %-11s %-14s %5.1fs" % (name, "ok" if code == 0 else "exit %s" % code, took))
    print("\n  %d step(s) in %d min %d sec. All output in %s/"
          % (len(results), elapsed // 60, elapsed % 60, args.out_dir))
    failed = [n for n, c, _ in results if c != 0]
    if failed:
        print("  Steps that did not complete cleanly: %s" % ", ".join(failed))
        print("  Re-run one on its own to see why -- a non-zero exit is usually 'nothing to")
        print("  assess here' or 'metadata denied', which is a coverage gap, not a pass.")
    print("\n  The output directory now holds recovered credentials, the client's user")
    print("  directory and decoded source code in plaintext. It is normally the most")
    print("  sensitive artefact of the engagement: encrypt it at rest, keep it out of version")
    print("  control, and destroy it on the schedule the engagement agreement specifies.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
