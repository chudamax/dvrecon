# Dataverse / Dynamics 365 assessment toolkit

Read-only security assessment tooling for applications built on Microsoft
Dataverse. Companion to `Dataverse_Assessment_Methodology.pdf`.

**Every request is an HTTP GET.** Nothing is created, updated or deleted, and no
OData Action is ever invoked. This is structural rather than disciplinary: the
shared HTTP client in `dvcommon.py` exposes only `get()`, so there is no code
path that could issue a write.

> Only run this against an environment you have **written permission** to test.

---

## Layout

The toolkit is one shared runtime plus focused scripts that each answer one
question and share an output directory.

| File | What it is |
|---|---|
| `dvcommon.py` | Shared runtime: GET-only HTTP client, authentication, credential detector, CLI options, identity and privilege resolution. Every script uses it, so a result means the same thing everywhere. |
| `dvchecks.py` | The check catalogue (35 checks) and the sensitive-table definitions, with severity, rationale, impact and remediation text. |
| `dvops.py` | Operation logic shared by the Function and Action scripts: discovery, authorisation verdicts, tracing an operation to its C#, and assembly export. |
| `dvreport.py` | The one copy of the report stylesheet, the page shell and the HTML helpers. Used by both the per-module pages and the full report. |
| `dataverse_recon.py` | The original all-in-one runner, unchanged in behaviour. Produces the single combined report with the full check catalogue. |
| `dv_run.py` | Runs the scripts below in methodology order into one output directory, then builds the overview page. |

### The checks

One script per subject, each complete for that subject end to end.

| Script | Question it answers | Phase |
|---|---|---|
| `dv_identity_check.py` | Who am I, what privileges do I hold, who else exists, and **can I become them**? | 2 |
| `dv_entities_check.py` | Everything about tables: what exists, who can read it, which columns look like credential storage, and what the rows hold. | 1, 5 |
| `dv_misconfig_check.py` | The low-hanging fruit: which platform tables are readable that never should be? | 3 |
| `dv_functions_check.py` | Which custom Functions can this identity call, and is their compiled source retrievable? | 2, 4 |
| `dv_actions_check.py` | Same, for the operations that change state. Never invoked. | 2, 4 |
| `dv_bypass_check.py` | What did a denied read not actually protect? | 6 |
| `dv_sources_check.py` | Recover the client's own source code to the file system. | 4 |
| `dv_surface_check.py` | Legacy endpoints, sibling organisations, and the anonymous baseline. | 7 |

#### `dv_entities_check.py` runs in four stages

1. **Export** — every table from `EntityDefinitions` as JSON and CSV, falling
   back to the service document if metadata is denied.
2. **Read check** — one GET per table. A denial carries the privilege that
   would open it, taken from the platform's own 403 message at no extra request.
3. **Columns** — credential-named, File/Image and field-secured columns. *This
   is the stage that works when everything else is denied*: column names are
   metadata and are readable even where the rows are not, so it maps credential
   storage regardless of row-level access.
4. **Data** — `--read-data`: reads every accessible table and reports the
   complete record wherever credential material is found. Opt-in, because it is
   the slow stage and it writes the client's data to disk. Capped at 1000 rows
   per table by default; anything beyond that is reported as partial coverage
   rather than passed over silently.

Keeping these together is what lets the report say *"this table's rows are
denied, but its metadata names a credential column"* — a correlation that
separate scripts could not make.

Every script takes the same target, authentication and network options, so the
command lines are interchangeable:

```
--base-url --out-dir --allowed-hosts
--token | --username/--password/--domain | --cookie | --cookie-file
--proxy --verify-ssl --header --delay --max-retries --verbose
--html --no-index
```

---

## HTML reports

Each script writes **its own self-contained page** with `--html`, and refreshes
an `index.html` that links them:

```
index.html              overview: target, identity, the severe findings, links
report_identity.html    report_functions.html   report_bypass.html
report_entities.html    report_actions.html     report_sources.html
report_misconfig.html                           report_surface.html
```

`dv_run.py` passes `--html` to every step by default (`--no-html` to turn it
off) and, at the end, rebuilds the index with a cross-module summary — reading
back what the steps wrote, so the worst findings surface without opening
anything.

Every page carries KPI tiles, severity-coloured callouts explaining *why* each
result matters, filterable tables, and — importantly — a **Coverage gaps**
panel listing what did not run. A clean page has to be read together with that
panel: a check that could not run is never a pass.

Pages have no external CSS, fonts or scripts, so they open from disk, print to
PDF, and survive being e-mailed individually. A step that did not run is shown
greyed out in the navigation rather than omitted, so it is visible that it is
missing.

`dataverse_recon.py --html` still produces the single combined
`assessment_report.html` with the full check catalogue, severity-rated findings,
remediation guidance and the methodology appendix. Both share one stylesheet.

---

## Quick start

```bash
# 1. Verify the credential detector offline. No target required, nothing sent.
python3 dataverse_recon.py --self-test

# 2. Exercise everything against the bundled mock, in another terminal:
python3 mock_dataverse.py 8099
python3 dv_run.py --base-url http://127.0.0.1:8099/MOCKCRM \
    --out-dir ./demo_output --profile full --impersonation

# 3. See what a run would do, without sending a single request:
python3 dv_run.py --base-url https://host/Org --cookie-file ./session.cookie \
    --profile full --dry-run

# 4. A real engagement, through Burp, paced for production:
python3 dv_run.py \
    --base-url https://host/Org \
    --cookie-file ./session.cookie \
    --proxy 127.0.0.1:8080 \
    --allowed-hosts host \
    --delay 0.3 \
    --out-dir ./assessment
# then open ./assessment/index.html
```

---

## Authentication

Pick **one** mode. Supplying more than one is refused rather than guessed at.

```bash
# Captured browser session (most common for on-premises / IFD)
--cookie-file ./session.cookie          # file holding the raw Cookie header
--cookie "ReqClientId=...; orgId=..."   # or inline

# OAuth2 bearer token (Dataverse online / Entra ID)
--token "$TOKEN"

# Direct NTLM (on-premises; needs: pip install requests_ntlm)
--username svc_assess --password 'Passw0rd!' --domain CONTOSO

# Nothing at all: relies on an auto-authenticating proxy (CNTLM, Px, Burp
# Platform Auth), or tests genuine anonymous access
```

Save a cookie safely — never on the command line, where it lands in shell
history and `ps`:

```bash
read -rs COOKIE && printf '%s' "$COOKIE" > ./session.cookie && chmod 600 ./session.cookie
```

---

## Options every script accepts

```bash
--base-url https://host/OrgName   # required
--out-dir ./assessment            # share one directory across scripts
--allowed-hosts host1,host2       # hard scope fence; defaults to the --base-url host
--proxy 127.0.0.1:8080            # route everything through Burp / ZAP
--verify-ssl                      # TLS verification on (off by default for proxies)
--header 'X-Engagement: PT-2026-014'   # repeatable
--delay 0.3                       # pause before each request
--max-retries 5                   # retries on HTTP 429 service protection limits
--html                            # write this module's report + refresh index.html
--no-index                        # with --html, do not touch index.html
--verbose                         # per-request diagnostics
```

Pacing a production environment: `--delay 0.3 --max-retries 5` keeps clear of
service protection limits. A request that stays throttled is reported as
**inconclusive**, never as a denial, so a run that hits limits is visibly
incomplete rather than quietly clean.

---

## Running the orchestrator

```bash
# Default (standard): all eight checks, table contents read
python3 dv_run.py --base-url https://host/Org --cookie-file s.cookie

# Cheap first pass: metadata and one-row probes only, nothing read in full
python3 dv_run.py --base-url https://host/Org --cookie-file s.cookie --profile quick

# Everything, including the opt-in active checks (needs sign-off)
python3 dv_run.py --base-url https://host/Org --cookie-file s.cookie \
    --profile full --impersonation

# Just a couple of steps, or everything except one
python3 dv_run.py --base-url https://host/Org --cookie-file s.cookie \
    --only entities,functions
python3 dv_run.py --base-url https://host/Org --cookie-file s.cookie \
    --skip sources,surface

# CSV and JSON only, no HTML
python3 dv_run.py --base-url https://host/Org --cookie-file s.cookie --no-html
```

Step names for `--only` / `--skip`: `identity`, `entities`, `misconfig`,
`functions`, `actions`, `bypass`, `sources`, `surface`.

| Profile | What it runs |
|---|---|
| `quick` | identity, entities, misconfig, surface — metadata and one-row probes, no table read in full |
| `standard` *(default)* | all eight; entities reads table contents |
| `full` | all eight with every opt-in check: `--probe`, `--export-dll`, `--fetchxml`, `--forms`, `--diff-versions`, `--discovery`, `--save-records`, `--column-limit 0` |

`--impersonation` is never implied by a profile, not even `full`.

---

## Running each check on its own

Scripts work standalone and in any order. Each reads what earlier ones wrote
from the shared `--out-dir`, and rebuilds what it needs if it is absent — so
`dv_bypass_check.py` on an empty directory will build the inventory itself.

### `dv_identity_check.py` — identity, privileges, impersonation

```bash
# Baseline: WhoAmI, roles (direct and team-inherited), privileges, user directory
python3 dv_identity_check.py --base-url https://host/Org --cookie-file s.cookie

# Impersonation. REQUIRES SIGN-OFF: the platform logs each request as that user
python3 dv_identity_check.py --base-url https://host/Org --cookie-file s.cookie \
    --test-impersonation --impersonation-attempts 10

# Target one specific user, e.g. a known administrator
python3 dv_identity_check.py --base-url https://host/Org --cookie-file s.cookie \
    --test-impersonation --impersonate-user 11111111-2222-3333-4444-555555555555

# Skip the directory on a large tenant; follow more pages where you want it
python3 dv_identity_check.py --base-url https://host/Org --token "$TOKEN" --skip-users
python3 dv_identity_check.py --base-url https://host/Org --token "$TOKEN" --max-pages 40
```

### `dv_entities_check.py` — tables: export, access, columns, data

```bash
# Default: export + read check + column metadata. No row is read.
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie

# Add stage 4: read every accessible table IN FULL and hunt credentials
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \
    --read-data --html

# Large environment: raise the row cap where it matters, widen the cheap stage
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \
    --read-data --max-rows 5000 --column-limit 0 --threads 2 --delay 0.2

# No cap at all -- reads every accessible table to the end. Slow on a real
# environment, and it copies a lot of the client's data onto your disk.
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \
    --read-data --max-rows 0

# Custom tables only, with the relationship map for dv_bypass_check.py
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \
    --custom-only --lookups

# Narrow to one area by name, and keep every row retrieved
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \
    --include 'config|setting|integration' --read-data --save-records

# Inventory only; or skip the column stage; or suppress high-noise detections
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \
    --no-columns --exclude '^msdyn_'
python3 dv_entities_check.py --base-url https://host/Org --cookie-file s.cookie \
    --read-data --min-confidence name     # drop keyword hits too
```

`--read-data` caps each table at **1000 rows by default**. A real environment
can have several hundred readable tables, so reading all of them to the end is
slow and copies a great deal of the client's data onto your disk. Any table
holding more rows is reported as **partial coverage** with the shortfall listed,
so a capped read is never mistaken for a clean one:

```
[!] PARTIAL COVERAGE: 1 of 2 table(s) hold more rows than were read,
    so credential detection over them is incomplete. Largest shortfalls:
      contoso_customerdossier                      1000 of 2500
```

`--max-rows 0` removes the cap; `--include` narrows to the tables worth reading
whole. The `Coverage` column in `table_read_summary.csv` records how much of
each table was read.

`--min-confidence` takes `pattern`, `keyvalue`, `name` or `keyword` and drops
anything weaker. `--save-records` writes every retrieved row to
`records/<table>.json` — that is the client's data, so treat the directory
accordingly.

### `dv_misconfig_check.py` — platform misconfiguration

```bash
# The sweep: ~26 built-in tables, portal permissions, plug-in config, env vars
python3 dv_misconfig_check.py --base-url https://host/Org --cookie-file s.cookie --html

# More evidence per readable table, plus canvas apps, connectors, solutions
python3 dv_misconfig_check.py --base-url https://host/Org --cookie-file s.cookie \
    --top 10 --extra-tables

# Trim it where a portal is known absent, or those areas are out of scope
python3 dv_misconfig_check.py --base-url https://host/Org --token "$TOKEN" \
    --skip-portal --skip-env-vars --skip-plugin-config
```

### `dv_functions_check.py` — custom Functions

```bash
# Inventory, privilege verdict, implementation trace. Nothing is called.
python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie

# Probe each Function over GET and export the assemblies behind them
python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie \
    --probe --export-dll --skeletons --html

# Bound Functions too (needs a record id from entities.json)
python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie \
    --probe --probe-bound

# Where the publishers table is denied, name the prefixes yourself
python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie \
    --custom-prefix 'contoso_,new_'

# One operation, or the built-in platform Functions as well
python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie \
    --include 'Integration|Settings' --probe
python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie \
    --all-operations --no-trace
```

### `dv_actions_check.py` — custom Actions (never invoked)

```bash
# Verdicts from the privilege model, implementation trace, POST skeletons
python3 dv_actions_check.py --base-url https://host/Org --cookie-file s.cookie --html

# Export assemblies and scan cloud flow definitions for inline credentials
python3 dv_actions_check.py --base-url https://host/Org --cookie-file s.cookie \
    --export-dll --flow-definitions

# Skip skeleton generation entirely
python3 dv_actions_check.py --base-url https://host/Org --token "$TOKEN" --no-skeletons
```

### `dv_bypass_check.py` — access control bypass

```bash
# $expand traversal, count inference, the field-security filter oracle
python3 dv_bypass_check.py --base-url https://host/Org --cookie-file s.cookie

# Everything, including the second enforcement path and the form definitions
python3 dv_bypass_check.py --base-url https://host/Org --cookie-file s.cookie \
    --fetchxml --forms --html

# Work through more denied tables; cap how many forms are pulled
python3 dv_bypass_check.py --base-url https://host/Org --cookie-file s.cookie \
    --fetchxml --limit 50 --forms --form-limit 500

# Traversal only
python3 dv_bypass_check.py --base-url https://host/Org --cookie-file s.cookie \
    --skip-counts --skip-fls
```

Run `dv_entities_check.py` first where you can: this script uses its denied-table
list and reads `columns_secured.csv` for the field-security test.

### `dv_sources_check.py` — recover source code to disk

```bash
# Everything retrievable: assemblies, web resources, RDL, flows, canvas apps, XAML
python3 dv_sources_check.py --base-url https://host/Org --cookie-file s.cookie --html

# Just the compiled code, uncapped
python3 dv_sources_check.py --base-url https://host/Org --cookie-file s.cookie \
    --only assemblies --limit 0

# Client-side and reporting artefacts only
python3 dv_sources_check.py --base-url https://host/Org --cookie-file s.cookie \
    --only webresources,reports

# Skip the bulky kinds
python3 dv_sources_check.py --base-url https://host/Org --token "$TOKEN" \
    --skip assemblies,canvasapps
```

Kinds for `--only` / `--skip`: `assemblies`, `webresources`, `reports`, `flows`,
`canvasapps`, `workflows`.

### `dv_surface_check.py` — alternate and adjacent surface

```bash
# Legacy endpoints plus the anonymous baseline
python3 dv_surface_check.py --base-url https://host/Org --cookie-file s.cookie --html

# The anonymous baseline on its own: about seven requests, no credentials used
python3 dv_surface_check.py --base-url https://host/Org --anon-only

# Compare API versions, and enumerate sibling orgs (ENUMERATE ONLY — sign-off)
python3 dv_surface_check.py --base-url https://host/Org --cookie-file s.cookie \
    --diff-versions --discovery
```

---

## The combined report

`dataverse_recon.py` is unchanged and still produces the single
`assessment_report.html` with the full check catalogue, remediation guidance and
the methodology appendix:

```bash
# Scoping run: ~30 requests, tells you the shape of the environment
python3 dataverse_recon.py --base-url https://host/Org \
    --cookie-file ./session.cookie --html --out-dir ./assessment

# Full assessment through Burp, tuned for production
python3 dataverse_recon.py --base-url https://host/Org \
    --cookie-file ./session.cookie --proxy 127.0.0.1:8080 \
    --allowed-hosts host --delay 0.3 \
    --check-access --access-top 50 --config-top 2000 \
    --deep --attr-limit 0 --expand-pivot --probe-functions \
    --legacy-endpoints --anon-baseline \
    --html --request-skeletons --out-dir ./assessment

# Choose checks interactively; prints the equivalent command line afterwards
python3 dataverse_recon.py --base-url https://host/Org \
    --cookie-file ./session.cookie --wizard --html

# Populate Burp with every custom operation, ready for Repeater
python3 dataverse_recon.py --base-url https://host/Org \
    --cookie-file ./session.cookie --proxy 127.0.0.1:8080 \
    --check-access --warm-proxy --html

python3 dataverse_recon.py --list-checks    # every check id
```

---

## The three checks worth knowing about

**Impersonation** (`dv_identity_check.py --test-impersonation`) is the highest-impact
single test in the methodology and costs one GET. It is gated by
`prvActOnBehalfOfAnotherUser`, intended for a handful of integration accounts.
Where it has leaked into a broadly assigned role, that principal can execute any
request as any user — administrators included. If it succeeds, every other
result understates the reachable surface and the engagement should be re-scoped
around it. **Requires explicit sign-off:** the platform logs each request as the
impersonated user.

**The anonymous baseline** (`dv_surface_check.py`) repeats the core probes with no
credentials at all. Dataverse requires authentication by default, so data
returned anonymously is an *incident*, not a finding — there is no access
control left to bypass. Seven requests, and the cheapest way to turn an
inventory into a finding.

**Function probing** (`dv_functions_check.py --probe`) is the one soft edge in the
read-only guarantee. OData says Functions are side-effect-free and Dataverse
surfaces an operation as a Function only when its author marked it as one — but
nothing stops that author's C# from writing anyway. Safe by convention, not by
enforcement, which is why it is opt-in. Actions are never invoked at all.

---

## Reading the output

**Status words mean distinct things, deliberately.** `DENIED` is a control that
held. `THROTTLED` (429 after retries) and `ERROR` are **inconclusive** — not
denials. `NOT_FOUND` means the table is absent from this environment. A check
that could not run is a coverage gap, not a pass, and the scripts say so.

**Verdicts for operations:** `UNGATED` (no execute privilege — any
authenticated principal can call it), `CALLABLE`, `DENIED`, `UNDETERMINED` (the
privilege model was unreadable, or it is a classic Process Action whose
authorisation comes from what it does internally).

**Credential confidence, strongest first:** `pattern` (matches the shape of a
real credential) → `keyvalue` (a settings row whose key column names a
credential and whose sibling column holds it) → `name` (a credential-named
column with a value) → `keyword` (a credential word inside a serialised blob).

A fifth layer, Shannon entropy over long base64-like tokens, was removed. It
measured character *distribution* rather than predictability, so
`abcdefghijklmnopqrstuvwxyz012345` scored a perfect 5.00 bits/char and ordinary
camel-case identifiers cleared the 4.0 bar — while a real AWS key ID scores only
3.68 and was caught by the pattern layer, not by entropy. It produced noise on
what it fired for and was not what found the credentials that mattered. The
consequence to be aware of: **a bare high-randomness token sitting in a
generically named column, matching no known format, is no longer flagged.** Such
a value is still caught when its column is credential-named, when it sits in a
key/value settings row, or when a credential keyword appears alongside it.

The headline artefact is **`secret_records.csv`**: for every record where
something was detected, the *complete* record as JSON, so the credential can be
read in the context of what carries it.

### Output safety

A completed run writes recovered credentials, the client's user directory and
decoded source code to disk in plaintext. **The output directory is normally the
most sensitive artefact of the engagement.** Encrypt it at rest, keep it out of
version control, and destroy it on the schedule the engagement agreement
specifies. `.gitignore` covers the output paths, including `assemblies/`,
`sources/` and `records/`.

---

## What the tooling cannot do

Everything above produces inventory, access verdicts and leads. These require a
human, and they are where the engagement's value actually comes from:

- **Reading recovered source.** Whether a plug-in calls
  `CreateOrganizationService(null)` (runs as SYSTEM) and then acts on
  caller-supplied input *without re-checking what that caller was permitted to
  do* is a judgement no scanner makes. That confused deputy is the canonical
  Dataverse finding, and the platform, the code and the role model each look
  correct in isolation.
- **Tracing a credential downstream.** The finding is not the string — it is
  what the string opens.
- **Whether a privilege gate matches the operation.** The tooling can say an
  operation is gated by `prvReadFoo`. Whether that is appropriate for what the
  operation does requires reading it.
- **Business impact.** "This identity can read 40,000 customer records
  including national identifiers" is a sentence only a human writes, and it is
  usually the one the client acts on.
- **Whether non-production organisations are in scope.** Always a conversation,
  never an inference.

Two further limits are structural. **Write and modify testing** — whether the
identity can create, update or delete what it should not — is the other half of
an authorisation assessment and needs an agreed change window; it is not covered
here. And the single most consequential scoping decision is the identity you
test as: the same environment assessed as a low-privilege user, a
portal-anonymous visitor and an administrator produces three unrelated reports.
An assessment performed with administrative credentials tells you almost nothing
about authorisation.

---

## Requirements

Python 3.6+ and `requests`. `requests_ntlm` only for `--username/--password`
against on-premises NTLM.

`mock_dataverse.py` is a deliberately misconfigured local Dataverse stand-in for
exercising the tooling offline: readable sensitive tables, a retrievable
plug-in assembly with credentials compiled in, a planted web resource and report
definition, a traversal leak, a cloud flow with an inline credential, and
working impersonation.
