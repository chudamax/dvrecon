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
4. **Data** — `--read-data`: reads every accessible table in full and reports
   the complete record wherever credential material is found. Opt-in, because
   it is the slow stage and it writes the client's data to disk.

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
# 1. Verify the credential detector offline. No target required.
python3 dataverse_recon.py --self-test

# 2. Exercise everything against the bundled mock, in another terminal:
python3 mock_dataverse.py 8099
python3 dv_run.py --base-url http://127.0.0.1:8099/MOCKCRM \
    --out-dir ./demo_output --profile full --impersonation

# 3. A real engagement, through Burp, paced for production:
python3 dv_run.py \
    --base-url https://host/Org \
    --cookie-file ./session.cookie \
    --proxy 127.0.0.1:8080 \
    --allowed-hosts host \
    --delay 0.3 \
    --out-dir ./assessment
# then open ./assessment/index.html
```

`--profile quick` is the cheap pass: identity, table inventory, the
misconfiguration sweep and the anonymous baseline, with no table read in full.
`--profile standard` (default) runs all eight and reads table contents.
`--profile full` adds every opt-in check. `--dry-run` prints each command line
and sends nothing.

Scripts run standalone too, and in any order — each reads what earlier ones
wrote from the shared `--out-dir` and rebuilds what it needs if it is absent:

```bash
python3 dv_entities_check.py  --base-url https://host/Org --cookie-file s.cookie \
    --custom-only --read-data --max-rows 500
python3 dv_functions_check.py --base-url https://host/Org --cookie-file s.cookie \
    --probe --export-dll
python3 dv_bypass_check.py    --base-url https://host/Org --cookie-file s.cookie --fetchxml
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
column with a value) → `keyword` (a credential word inside a serialised blob) →
`entropy` (expect false positives).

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
