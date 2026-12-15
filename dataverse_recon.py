#!/usr/bin/env python3
"""
Dataverse / Dynamics CRM Recon Tool (READ-ONLY)
--------------------------------------------------
For authorized pentest use against a Dynamics CRM / Dataverse instance you
have been given permission to test. Based on the public methodology from
n0blinder's "Pentesting Apps in Dynamics 365" write-up, consolidated into a
single pass:

  1. Service document        GET /api/data/v9.1/
                             -> every EntitySet name, no metadata privilege needed
  2. $metadata (CSDL)        GET /api/data/v9.1/$metadata
                             -> Function/Action definitions, classified custom vs built-in
  3. EntityDefinitions       GET /api/data/v9.1/EntityDefinitions
                             -> every entity, LogicalName/DisplayName/IsCustomEntity/
                                EntitySetName/ObjectTypeCode (the numeric "etc" value seen
                                in classic UI URLs like homepage.aspx?etc=10325 -- this
                                gives you a ready-made etc -> LogicalName lookup table)
  4. WhoAmI                  GET /api/data/v9.1/WhoAmI()
                             -> your own UserId/BusinessUnitId/OrganizationId
  5. roles                   GET /api/data/v9.1/roles
                             -> security role names/ids (per the blog's methodology)
  6. privileges               GET /api/data/v9.1/privileges
                             -> privilege names/ids
  7. systemusers              GET /api/data/v9.1/systemusers
                             -> user enumeration (GUIDs, emails, names) if reachable
  8. environment variables    GET /api/data/v9.1/environmentvariabledefinitions
                              (+ environmentvariablevalues)
                             -> config/secrets sometimes stored here
  9. (optional) entity access check: live GET against every custom entity set
     to see which are actually reachable for this identity (--check-access)

Every request in this tool is a GET. Nothing is created, modified, or
deleted. Each step is independent and failure-tolerant: a 401/403/404/
privilege error on one step is recorded and the tool moves on, it never
aborts the whole run.

Auth modes (pick ONE, or supply nothing):
  - nothing                         -> no Authorization header; relies on an
                                        auto-authenticating proxy (CNTLM/Px/
                                        Burp Platform Auth) completing NTLM
                                        transparently, or anonymous access.
  - --username/--password[/--domain]-> direct NTLM via requests_ntlm
                                        (pip install requests_ntlm)
  - --cookie "..." / --cookie-file   -> replay a captured, already-
                                        authenticated CRM web client session
  - --token "..."                    -> OAuth2 Bearer (AAD / online)

Proxy / TLS:
  - SSL verification is OFF by default. Pass --verify-ssl to re-enable it.
  - --proxy 127.0.0.1:8080 routes every request through a proxy (Burp,
    CNTLM, Px).

Usage:
  python3 dataverse_recon.py \
      --base-url https://your-host/SVSTESTCRM \
      --cookie "ReqClientId=...; orgId=...; userId=..." \
      --proxy 127.0.0.1:8080 \
      --out-dir recon_output

Output:
  A directory (--out-dir, default "recon_output") containing one file per
  step (service_document.json, functions.csv, entities.csv, whoami.json,
  roles.json, privileges.json, users.json, environment_variables.json,
  entity_access_results.csv if --check-access) plus recon_summary.json
  tying it all together.
"""

import argparse
import csv
import html
import json
import re
import sys
import os
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse
from xml.etree import ElementTree as ET

import requests
import urllib3

try:
    from requests_ntlm import HttpNtlmAuth
except ImportError:
    HttpNtlmAuth = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

NS = {"edm": "http://docs.oasis-open.org/odata/ns/edm"}

DEFAULT_CUSTOM_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,14}_")


# ---------------------------------------------------------------------------
# Auth / session / cookie helpers
# ---------------------------------------------------------------------------

def parse_cookie_string(raw):
    """Parses a raw Cookie header into {name: value}, tolerant of a leading
    'Cookie:' prefix, '&'-joined pairs, and extra whitespace."""
    raw = raw.strip()
    if raw.lower().startswith("cookie:"):
        raw = raw.split(":", 1)[1].strip()
    raw = raw.replace("&", ";")
    cookies = {}
    for pair in raw.split(";"):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        cookies[name.strip()] = value.strip()
    return cookies


def build_session(proxy, verify_ssl, username=None, password=None, domain=None, cookie_string=None):
    session = requests.Session()
    session.verify = verify_ssl

    if proxy:
        if "://" not in proxy:
            proxy = f"http://{proxy}"
        session.proxies.update({"http": proxy, "https": proxy})

    if username and password:
        if HttpNtlmAuth is None:
            print("[!] --username/--password given but 'requests_ntlm' is not installed.\n"
                  "    Install with: pip install requests_ntlm", file=sys.stderr)
            sys.exit(1)
        ntlm_user = f"{domain}\\{username}" if domain else username
        session.auth = HttpNtlmAuth(ntlm_user, password)

    if cookie_string:
        for name, value in parse_cookie_string(cookie_string).items():
            session.cookies.set(name, value)

    return session


def build_headers(token, extra_headers, accept="application/json"):
    headers = {"Accept": accept}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    return headers


# ---------------------------------------------------------------------------
# Generic GET-and-record helper -- every recon step uses this so that a
# failure (privilege error, 404, network issue) is captured as data rather
# than crashing the run.
# ---------------------------------------------------------------------------

def safe_get_json(session, url, headers, timeout=60):
    """
    Returns (status_code, json_body_or_None, error_message_or_None).
    Never raises.
    """
    try:
        r = session.get(url, headers=headers, timeout=timeout)
        body = None
        try:
            body = r.json()
        except ValueError:
            pass
        return r.status_code, body, None
    except requests.RequestException as e:
        return None, None, str(e)


def write_json(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=str)


def write_csv(rows, path, columns):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([row.get(c, "") for c in columns])


def display_name_text(display_name_field):
    if not display_name_field:
        return None
    labels = (display_name_field or {}).get("LocalizedLabels") or []
    return labels[0].get("Label") if labels else None


# Heuristic keyword match on FIELD NAMES (not values) to flag likely
# secrets/credentials sitting in retrieved data. This is a cheap, noisy
# signal meant to point a human at records worth reviewing manually --
# it is not a guarantee of a real secret, and it will miss anything
# stored under a non-obvious field name.
# Keywords are listed in canonical, separator-free form (e.g. "apikey" not
# "api_key") because is_secret_field_name() normalizes the candidate name
# first -- see below for why that normalization matters.
SECRET_FIELD_KEYWORDS = (
    "password", "pwd", "passphrase", "secret", "apikey", "token", "accesskey",
    "credential", "privatekey", "clientsecret", "connectionstring", "authkey",
    "encryptionkey", "signingkey", "masterkey", "licensekey", "ssn",
    "bankaccount", "cardnumber", "routingnumber", "taxid", "cvv", "pfx",
)


def is_secret_field_name(name):
    """
    Checks a short identifier (a Dataverse column name, or a short string
    VALUE being used as a key-label -- see find_key_value_pattern_findings)
    against SECRET_FIELD_KEYWORDS.
    Normalizes by stripping every non-alphanumeric character first, so
    'API Key', 'api-key', 'api_key', 'APIKey', and 'Api.Key' all collapse
    to the same 'apikey' and match consistently regardless of which
    separator convention (or none) the field happened to use. This
    normalization is intentionally scoped to field-name-like identifiers
    only (short, structured strings) and NOT used for scanning free-text
    blob content (see scan_string_for_embedded_secrets), where stripping
    separators from prose risks false positives spanning word boundaries
    (e.g. 'scrap i keyword' stripped of spaces contains 'apikey').
    """
    normalized = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    return any(kw in normalized for kw in SECRET_FIELD_KEYWORDS)


def scan_string_for_embedded_secrets(value, context_chars=50):
    """
    Dataverse columns often store a serialized blob (XML config, JSON config,
    connection-string-style text) rather than one secret per column. In that
    case the secret-looking KEYWORD lives inside the string's own content
    (e.g. '<WebService><Password>...') while the outer Dataverse column name
    (e.g. 'sva_configdata') looks completely innocuous and would never match
    a field-name-only check. This scans the string's CONTENT for any secret
    keyword and returns a snippet around each hit so a human can judge it.
    Returns a list of (keyword, snippet) tuples; empty if nothing matches or
    the value is too short to be a meaningful blob (avoids flagging short,
    unrelated strings that merely happen to contain a keyword substring).
    """
    if not isinstance(value, str) or len(value) < 20:
        return []
    lvalue = value.lower()
    hits = []
    for kw in SECRET_FIELD_KEYWORDS:
        idx = lvalue.find(kw)
        if idx == -1:
            continue
        start = max(0, idx - context_chars)
        end = min(len(value), idx + len(kw) + context_chars)
        hits.append((kw, value[start:end]))
    return hits


# Field-name hints suggesting "this column holds the VALUE half of a
# generic key-value config row" -- used by find_key_value_pattern_findings
# below. Deliberately broad since custom config entities invent their own
# column names (adssf_value, sva_configvalue, new_settingvalue, ...).
VALUE_FIELD_NAME_HINTS = ("value", "val", "content", "data", "setting", "config")


def find_key_value_pattern_findings(record, source, name, record_id_hint=None):
    """
    Catches the generic "key-value config table" pattern common in custom
    Dataverse entities (e.g. a 'globalconfiguration' entity with columns
    like adssf_key='SMTP.Password' and adssf_value='<the actual secret>').
    Neither the field-name check nor the embedded-content check (which
    requires a longer string to avoid false positives) catches this: the
    KEY column's own value is short (e.g. 'SMTP.Password', ~13 chars) --
    too short for the blob scan's 20-char floor -- while the key column's
    NAME (e.g. 'adssf_key') and the value column's NAME (e.g.
    'adssf_value') are both generic and match nothing in the keyword list.
    This instead treats any short string VALUE that itself looks like a
    secret-identifying label (contains 'password', 'apikey', etc.) as
    evidence that THIS record is a key-value config row, then flags the
    best-guess sibling "value" column (by name hint, falling back to any
    other non-empty field) as the actual place the secret would live.
    """
    findings = []
    if not isinstance(record, dict):
        return findings

    text_fields = {
        k: v for k, v in record.items()
        if isinstance(v, str) and v
        and not (k.startswith("@") or (k.startswith("_") and k.endswith("_value")))
        and not k.lower().endswith("id")  # exclude GUID primary keys (e.g. '...configurationid'),
                                           # which otherwise false-match hints like 'config'
    }

    already_flagged_value_fields = set()
    for key_field, key_value in text_fields.items():
        if len(key_value) > 60 or not is_secret_field_name(key_value):
            continue  # not a short, secret-looking "key label"

        candidates = [(k, v) for k, v in text_fields.items() if k != key_field and v]
        value_like = [c for c in candidates if any(h in c[0].lower() for h in VALUE_FIELD_NAME_HINTS)]
        chosen = value_like if value_like else candidates[:3]

        for value_field, value_val in chosen:
            if value_field in already_flagged_value_fields:
                continue  # avoid duplicate entries when multiple key-like fields point to the same sibling
            already_flagged_value_fields.add(value_field)
            val_str = str(value_val)
            findings.append({
                "Source": source, "Name": name, "RecordId": record_id_hint or "",
                "Field": f"{value_field} (value for key '{key_value}' found in field '{key_field}')",
                "Value": val_str[:300] + ("..." if len(val_str) > 300 else ""),
            })
    return findings


def scan_record_for_secrets(record, source, name, record_id_hint=None):
    """
    Scans one flat dict (a Dataverse record, or an env var def/value, or a
    Function response body) three ways:
      1. Field NAME match: the Dataverse column itself is named like a
         secret (apikey, password, ...) and has a non-empty value.
      2. Embedded CONTENT match: the column is a generic name (e.g. a
         config blob field) but its string VALUE contains a secret-looking
         keyword inside its own serialized content (XML/JSON/config text).
      3. Key-value PATTERN match: a generic custom "config table" where a
         short key-label column (e.g. 'SMTP.Password') names what's secret
         while a separate, genuinely generically-named column holds the
         actual value -- see find_key_value_pattern_findings for why (1)
         and (2) both miss this shape.
    Returns a list of finding dicts.
    """
    findings = []
    if not isinstance(record, dict):
        return findings

    findings.extend(find_key_value_pattern_findings(record, source, name, record_id_hint))

    for key, value in record.items():
        if key.startswith("@") or key.startswith("_") and key.endswith("_value"):
            continue  # skip OData annotations and lookup GUID columns, noisy
        if value in (None, "", [], {}):
            continue

        if is_secret_field_name(key):
            val_str = str(value)
            findings.append({
                "Source": source, "Name": name, "RecordId": record_id_hint or "",
                "Field": key,
                "Value": val_str[:300] + ("..." if len(val_str) > 300 else ""),
            })

        for keyword, snippet in scan_string_for_embedded_secrets(value):
            findings.append({
                "Source": source, "Name": name, "RecordId": record_id_hint or "",
                "Field": f"{key} (embedded '{keyword}')",
                "Value": f"...{snippet}...",
            })
    return findings


# ---------------------------------------------------------------------------
# HTML report generation -- builds one self-contained, offline HTML file
# from the JSON files already written by the steps above. Loaded from disk
# rather than passed in-memory so a report can be regenerated any time
# (and so a partially-failed run still produces a report for whatever
# steps DID succeed).
# ---------------------------------------------------------------------------

def load_json_if_exists(path):
    if not os.path.isfile(path):
        return None
    with open(path) as f:
        return json.load(f)


def html_table(rows, columns, row_class_fn=None):
    """Builds an HTML <table> from a list of dicts, escaping every value.
    row_class_fn(row) -> optional CSS class string for that <tr>."""
    if not rows:
        return "<p class='empty'>No data.</p>"

    head = "".join(f"<th>{html.escape(str(c))}</th>" for c in columns)
    body_rows = []
    for row in rows:
        cls = f" class='{row_class_fn(row)}'" if row_class_fn else ""
        cells = "".join(f"<td>{html.escape(str(row.get(c, '')))}</td>" for c in columns)
        body_rows.append(f"<tr{cls}>{cells}</tr>")

    return (f"<table><thead><tr>{head}</tr></thead>"
            f"<tbody>{''.join(body_rows)}</tbody></table>")


def section(title, count_label, body_html, open_by_default=False):
    open_attr = " open" if open_by_default else ""
    return (f"<details{open_attr}><summary><h2>{html.escape(title)} "
            f"<span class='count'>{html.escape(count_label)}</span></h2></summary>"
            f"<div class='section-body'>{body_html}</div></details>")


REPORT_CSS = """
:root {
  --bg: #0f1216; --panel: #171b21; --border: #2a2f37; --text: #e6e8eb;
  --muted: #9aa4af; --accent: #4f8cff; --ok: #3fb950; --bad: #f85149; --warn: #d29922;
}
@media (prefers-color-scheme: light) {
  :root { --bg: #f6f8fa; --panel: #ffffff; --border: #d0d7de; --text: #1f2328;
          --muted: #57606a; --accent: #0969da; --ok: #1a7f37; --bad: #cf222e; --warn: #9a6700; }
}
* { box-sizing: border-box; }
body { background: var(--bg); color: var(--text); font-family: -apple-system, Segoe UI, Roboto, sans-serif;
       margin: 0; padding: 24px; line-height: 1.5; }
h1 { margin: 0 0 4px 0; font-size: 1.5rem; }
.meta { color: var(--muted); font-size: 0.85rem; margin-bottom: 24px; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 28px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
        padding: 12px 16px; min-width: 140px; }
.card.card-alert { border-color: var(--bad); }
.card.card-alert .num { color: var(--bad); }
.card .num { font-size: 1.6rem; font-weight: 600; }
.card .label { color: var(--muted); font-size: 0.8rem; }
details { background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
          margin-bottom: 14px; }
summary { cursor: pointer; padding: 12px 16px; list-style: none; }
summary::-webkit-details-marker { display: none; }
summary h2 { display: inline; font-size: 1.05rem; }
.count { color: var(--muted); font-size: 0.8rem; font-weight: normal; }
.section-body { padding: 0 16px 16px 16px; overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 0.85rem; }
th, td { border-bottom: 1px solid var(--border); padding: 6px 10px; text-align: left;
         white-space: nowrap; }
th { color: var(--muted); font-weight: 600; }
.empty { color: var(--muted); font-style: italic; }
.ok-row { color: var(--ok); }
.bad-row { color: var(--bad); }
.status-error { color: var(--bad); }
.status-ok { color: var(--ok); }
.findings-banner { background: var(--panel); border: 2px solid var(--bad); border-radius: 8px;
                    padding: 16px; margin-bottom: 20px; }
.findings-banner.ok { border-color: var(--ok); }
.findings-banner h2 { margin: 0 0 6px 0; font-size: 1.1rem; }
.findings-banner table { margin-top: 10px; }
pre { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px;
      overflow-x: auto; font-size: 0.8rem; }
h3 { font-size: 0.95rem; color: var(--muted); margin: 14px 0 6px 0; }
.badge { display: inline-block; padding: 2px 9px; border-radius: 10px; font-size: 0.75rem;
         font-weight: 600; white-space: nowrap; }
.badge-ok { background: rgba(63, 185, 80, 0.15); color: var(--ok); }
.badge-bad { background: rgba(248, 81, 73, 0.15); color: var(--bad); }
.badge-warn { background: rgba(210, 153, 34, 0.15); color: var(--warn); }
.badge-muted { background: rgba(154, 164, 175, 0.15); color: var(--muted); }
.clickable-row { cursor: pointer; }
.clickable-row:hover { background: rgba(79, 140, 255, 0.08); }
.detail-row td { background: var(--bg); }
"""


def dynamic_columns(records, max_cols=12):
    """
    Builds a column list from the union of keys across a list of dicts,
    preserving first-seen order, skipping OData noise (@odata.etag etc.)
    and lookup-GUID shadow columns (_foo_value), and capping the count so
    a wide table doesn't become unreadable.
    """
    seen = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        for k in rec.keys():
            if k.startswith("@"):
                continue
            if k not in seen:
                seen.append(k)
    return seen[:max_cols]


def render_entities_section(entities_all, access_rows):
    """
    Builds ONE unified, clickable entities table: every entity (built-in
    and custom) in a single table with a Custom badge and a color-coded
    Access badge (200/401/403/etc, or "Not checked" if --check-access
    wasn't run or this particular entity wasn't probed). Clicking a row
    with access-check data expands an inline <pre> showing the raw JSON
    sample records retrieved for it.
    """
    access_by_name = {r["LogicalName"]: r for r in access_rows}
    accessible_count = sum(1 for r in access_rows if r.get("Accessible"))

    thead = ("<tr><th>LogicalName</th><th>DisplayName</th><th>EntitySetName</th>"
              "<th>ObjectTypeCode</th><th>Custom</th><th>Access</th></tr>")

    body_rows = []
    for idx, e in enumerate(entities_all):
        logical_name = e.get("LogicalName", "")
        is_custom = e.get("IsCustomEntity") is True
        custom_badge = (f"<span class='badge badge-ok'>Custom</span>" if is_custom
                         else f"<span class='badge badge-muted'>Built-in</span>")

        access = access_by_name.get(logical_name)
        row_id = f"entity-detail-{idx}"
        if access is None:
            access_badge = "<span class='badge badge-muted'>Not checked</span>"
            clickable_attr = ""
            detail_row = ""
        else:
            status = access.get("StatusCode")
            if access.get("Accessible"):
                access_badge = f"<span class='badge badge-ok'>{html.escape(str(status))} OK</span>"
            elif status in (401, 403):
                access_badge = f"<span class='badge badge-bad'>{html.escape(str(status))} Denied</span>"
            elif status == 404:
                access_badge = "<span class='badge badge-warn'>404</span>"
            elif status is None:
                access_badge = "<span class='badge badge-bad'>ERROR</span>"
            else:
                access_badge = f"<span class='badge badge-warn'>HTTP {html.escape(str(status))}</span>"

            clickable_attr = f" class='clickable-row' onclick=\"toggleDetail('{row_id}')\""
            payload = json.dumps(access.get("Records") or [], indent=2, default=str)
            detail_row = (f"<tr id='{row_id}' class='detail-row' style='display:none'>"
                          f"<td colspan='6'><pre>{html.escape(payload)}</pre></td></tr>")

        body_rows.append(
            f"<tr{clickable_attr}>"
            f"<td>{html.escape(logical_name)}</td>"
            f"<td>{html.escape(e.get('DisplayName') or '')}</td>"
            f"<td>{html.escape(e.get('EntitySetName') or '')}</td>"
            f"<td>{html.escape(str(e.get('ObjectTypeCode') or ''))}</td>"
            f"<td>{custom_badge}</td>"
            f"<td>{access_badge}</td>"
            f"</tr>{detail_row}"
        )

    custom_count = sum(1 for e in entities_all if e.get("IsCustomEntity") is True)
    count_label = f"{len(entities_all)} total, {custom_count} custom"
    if access_rows:
        count_label += f", {accessible_count}/{len(access_rows)} accessible (click a checked row for raw JSON)"

    table_html = f"<table><thead>{thead}</thead><tbody>{''.join(body_rows)}</tbody></table>"
    return section("Entities", count_label, table_html, open_by_default=True)


def render_sensitive_checks_section(rows):
    """
    Renders the curated sensitive-platform-entity check as a clickable,
    color-coded table (Severity + Accessible badges), same click-to-expand
    raw JSON pattern as the entities table.
    """
    if not rows:
        return ""

    severity_class = {"CRITICAL": "badge-bad", "HIGH": "badge-bad",
                       "MEDIUM": "badge-warn", "LOW": "badge-muted"}

    thead = "<tr><th>Entity</th><th>Severity</th><th>Reason</th><th>Access</th></tr>"
    body_rows = []
    flagged = 0
    for idx, row in enumerate(rows):
        sev = row.get("Severity", "")
        sev_badge = f"<span class='badge {severity_class.get(sev, 'badge-muted')}'>{html.escape(sev)}</span>"

        accessible = row.get("Accessible")
        status = row.get("StatusCode")
        row_id = f"sensitive-detail-{idx}"
        if accessible:
            flagged += 1
            access_badge = f"<span class='badge badge-bad'>⚠ {html.escape(str(status))} ACCESSIBLE</span>"
            clickable_attr = f" class='clickable-row' onclick=\"toggleDetail('{row_id}')\""
            payload = json.dumps(row.get("Records") or [], indent=2, default=str)
            detail_row = (f"<tr id='{row_id}' class='detail-row' style='display:none'>"
                          f"<td colspan='4'><pre>{html.escape(payload)}</pre></td></tr>")
        elif status in (401, 403):
            access_badge = "<span class='badge badge-ok'>Denied (expected)</span>"
            clickable_attr = ""
            detail_row = ""
        else:
            access_badge = f"<span class='badge badge-muted'>HTTP {html.escape(str(status))}</span>"
            clickable_attr = ""
            detail_row = ""

        body_rows.append(
            f"<tr{clickable_attr}>"
            f"<td>{html.escape(row.get('Label', ''))} <span class='count'>"
            f"({html.escape(row.get('EntitySet', ''))})</span></td>"
            f"<td>{sev_badge}</td>"
            f"<td>{html.escape(row.get('Reason', ''))}</td>"
            f"<td>{access_badge}</td>"
            f"</tr>{detail_row}"
        )

    table_html = f"<table><thead>{thead}</thead><tbody>{''.join(body_rows)}</tbody></table>"
    label = (f"⚠ {flagged}/{len(rows)} ACCESSIBLE -- review these first" if flagged
              else f"0/{len(rows)} accessible (all correctly denied)")
    return section("Sensitive Platform Entity Checks (low-hanging fruit)", label,
                    table_html, open_by_default=True)


def generate_html_report(out_dir, base_url, summary):
    entities_all = load_json_if_exists(os.path.join(out_dir, "entities_all.json")) or []
    entities_custom = load_json_if_exists(os.path.join(out_dir, "entities_custom.json")) or []
    functions_all = load_json_if_exists(os.path.join(out_dir, "functions_all.json")) or []
    functions_custom = load_json_if_exists(os.path.join(out_dir, "functions_custom.json")) or []
    access_rows = load_json_if_exists(os.path.join(out_dir, "entity_access_results.json")) or []
    function_probe_rows = load_json_if_exists(os.path.join(out_dir, "function_probe_results.json")) or []
    findings = load_json_if_exists(os.path.join(out_dir, "findings.json")) or []
    sensitive_checks = load_json_if_exists(os.path.join(out_dir, "sensitive_entity_checks.json")) or []
    roles_rows = load_json_if_exists(os.path.join(out_dir, "roles.json")) or []
    privileges_rows = load_json_if_exists(os.path.join(out_dir, "privileges.json")) or []
    users_rows = load_json_if_exists(os.path.join(out_dir, "users.json")) or []
    env_defs = load_json_if_exists(os.path.join(out_dir, "environment_variable_definitions.json")) or []
    env_vals = load_json_if_exists(os.path.join(out_dir, "environment_variable_values.json")) or []
    whoami = load_json_if_exists(os.path.join(out_dir, "whoami.json")) or {}
    service_doc = load_json_if_exists(os.path.join(out_dir, "service_document.json")) or []

    example_requests_path = os.path.join(out_dir, "example_requests.txt")
    example_requests_text = None
    if os.path.isfile(example_requests_path):
        with open(example_requests_path) as f:
            example_requests_text = f.read()

    accessible_count = sum(1 for r in access_rows if r.get("Accessible"))

    cards = "".join(f"""
        <div class="card"><div class="num">{len(items)}</div><div class="label">{label}</div></div>
        """ for items, label in [
        (service_doc, "EntitySets (service doc)"),
        (entities_all, "Entities (total)"),
        (entities_custom, "Entities (custom)"),
        (functions_all, "Functions/Actions (total)"),
        (functions_custom, "Functions/Actions (custom)"),
        (roles_rows, "Security roles"),
        (privileges_rows, "Privileges"),
        (users_rows, "System users"),
    ])
    if access_rows:
        cards += (f'<div class="card"><div class="num">{accessible_count}/{len(access_rows)}</div>'
                  f'<div class="label">Custom entities accessible (GET)</div></div>')

    sensitive_flagged = sum(1 for r in sensitive_checks if r.get("Accessible"))
    if sensitive_checks:
        flagged_class = "card-alert" if sensitive_flagged else ""
        cards += (f'<div class="card {flagged_class}"><div class="num">'
                  f'{sensitive_flagged}/{len(sensitive_checks)}</div>'
                  f'<div class="label">Sensitive platform entities accessible</div></div>')

    body = ""

    # --- Findings: the headline section, always first ---
    if findings:
        body += (f"<div class='findings-banner'><h2>⚠ {len(findings)} secret-looking "
                 f"field(s) flagged</h2><p class='meta'>Heuristic keyword match on field "
                 f"names (password, apikey, token, secret, connectionstring, ...) against "
                 f"data actually returned by the GET probes. This is a lead to verify "
                 f"manually, not a confirmed finding.</p>"
                 + html_table(findings, ["Source", "Name", "RecordId", "Field", "Value"])
                 + "</div>")
    elif access_rows or function_probe_rows:
        body += ("<div class='findings-banner ok'><h2>✓ No secret-looking fields flagged</h2>"
                  "<p class='meta'>Heuristic keyword scan found nothing obvious in the data "
                  "retrieved by the GET probes. This does not rule out secrets stored under "
                  "non-obvious field names -- review the raw sample data below manually too.</p>"
                  "</div>")

    body += render_sensitive_checks_section(sensitive_checks)

    if example_requests_text:
        body += section("📋 Example Requests (copy-paste into Burp Repeater)",
                         "GET for entities/Functions, POST skeletons for Actions",
                         f"<pre>{html.escape(example_requests_text)}</pre>",
                         open_by_default=False)

    if whoami:
        body += section("WhoAmI", "", html_table([whoami],
                         ["UserId", "BusinessUnitId", "OrganizationId"]), open_by_default=True)

    body += render_entities_section(entities_all, access_rows)

    if function_probe_rows:
        fn_body = ""
        for row in function_probe_rows:
            resp_json = json.dumps(row.get("Response"), indent=2, default=str)
            fn_body += (f"<h3>{html.escape(row['Name'])}() "
                        f"<span class='count'>HTTP {html.escape(str(row.get('StatusCode')))}"
                        f"{' - ' + html.escape(row['Error']) if row.get('Error') else ''}</span></h3>"
                        f"<pre>{html.escape(resp_json)}</pre>")
        body += section("Function Probe Results (zero-arg custom Functions)",
                         f"{len(function_probe_rows)} probed", fn_body)

    custom_functions_only = [r for r in functions_custom if r["Kind"] == "Function"]
    custom_actions_only = [r for r in functions_custom if r["Kind"] == "Action"]

    body += section("Custom Functions (read-only by convention)", f"{len(custom_functions_only)} found",
                     html_table(custom_functions_only, ["Name", "IsBound", "ReturnType", "ParamCount"]),
                     open_by_default=True)

    body += section("⚠ Custom Actions (CAN HAVE SIDE EFFECTS - never auto-invoked by this tool)",
                     f"{len(custom_actions_only)} found",
                     html_table(custom_actions_only, ["Name", "IsBound", "ReturnType", "ParamCount"]),
                     open_by_default=True)

    all_functions_only = [r for r in functions_all if r["Kind"] == "Function"]
    all_actions_only = [r for r in functions_all if r["Kind"] == "Action"]

    body += section("All Functions (incl. built-in)", f"{len(all_functions_only)} found",
                     html_table(all_functions_only, ["Name", "IsBound", "ReturnType", "IsCustom", "ParamCount"]))

    body += section("All Actions (incl. built-in)", f"{len(all_actions_only)} found",
                     html_table(all_actions_only, ["Name", "IsBound", "ReturnType", "IsCustom", "ParamCount"]))

    body += section("Security Roles", f"{len(roles_rows)} found",
                     html_table(roles_rows, ["name", "roleid", "_businessunitid_value"]))

    body += section("Privileges", f"{len(privileges_rows)} found",
                     html_table(privileges_rows, ["name", "privilegeid"]))

    body += section("System Users", f"{len(users_rows)} found",
                     html_table(users_rows,
                                ["fullname", "domainname", "internalemailaddress",
                                 "systemuserid", "_businessunitid_value"]))

    body += section("Environment Variable Definitions", f"{len(env_defs)} found",
                     html_table(env_defs, ["schemaname", "displayname", "type", "defaultvalue"]))

    body += section("Environment Variable Values", f"{len(env_vals)} found",
                     html_table(env_vals, ["schemaname", "value"]))

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dataverse Recon Report - {html.escape(base_url)}</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<h1>Dataverse / Dynamics CRM Recon Report</h1>
<div class="meta">Target: {html.escape(base_url)} &nbsp;|&nbsp; Generated: {timestamp}</div>
<div class="cards">{cards}</div>
{body}
<script>
function toggleDetail(id) {{
  var el = document.getElementById(id);
  if (!el) return;
  el.style.display = (el.style.display === 'none' || el.style.display === '') ? 'table-row' : 'none';
}}
</script>
</body>
</html>
"""
    out_path = os.path.join(out_dir, "recon_report.html")
    with open(out_path, "w") as f:
        f.write(html_doc)
    return out_path


# ---------------------------------------------------------------------------
# Step 1: service document -- lists every EntitySet, no EntityDefinitions
# privilege required (n0blinder's blog flags this as broadly reachable)
# ---------------------------------------------------------------------------

def step_service_document(session, base_url, token, extra_headers, out_dir):
    print("\n[1/9] Service document (GET /api/data/v9.1/) ...")
    url = f"{base_url}/api/data/v9.1/"
    status, body, err = safe_get_json(session, url, build_headers(token, extra_headers))
    result = {"status_code": status, "error": err, "entity_set_count": None}

    if err:
        print(f"    ERROR: {err}")
    elif status != 200:
        print(f"    HTTP {status} - not reachable")
    else:
        entity_sets = body.get("value", []) if isinstance(body, dict) else []
        result["entity_set_count"] = len(entity_sets)
        print(f"    OK - {len(entity_sets)} EntitySet(s) listed")
        write_json(entity_sets, os.path.join(out_dir, "service_document.json"))

    return result


# ---------------------------------------------------------------------------
# Step 2: $metadata -> Function/Action parsing + custom/built-in classification
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Example-request generation: builds ready-to-paste raw HTTP requests (for
# Burp Repeater/Intruder) straight from the metadata already fetched, with
# no additional API calls. GET examples for entities and Functions; POST
# skeletons with typed placeholder bodies for Actions (never sent by this
# tool -- generated as text only, for a human to review and fire manually).
# ---------------------------------------------------------------------------

PLACEHOLDER_BY_TYPE = {
    "Edm.String": "pentest-string",
    "Edm.Int32": 1,
    "Edm.Int64": 1,
    "Edm.Boolean": True,
    "Edm.Decimal": 1.0,
    "Edm.Double": 1.0,
    "Edm.Guid": str(uuid.uuid4()),
    "Edm.DateTimeOffset": "2026-01-01T00:00:00Z",
    "Edm.Date": "2026-01-01",
    "Edm.Binary": "cGVudGVzdA==",
}


def clean_type(t):
    m = re.match(r"^Collection\((.+)\)$", t or "")
    if m:
        return m.group(1), True
    return t, False


def placeholder_for(type_name):
    base, is_collection = clean_type(type_name)
    if base in PLACEHOLDER_BY_TYPE:
        val = PLACEHOLDER_BY_TYPE[base]
    elif base and base.startswith("mscrm."):
        val = {"@odata.type": f"Microsoft.Dynamics.CRM.{base.split('.')[-1]}"}
    else:
        val = f"<{base}>"
    return [val] if is_collection else val


def host_and_org_path(base_url):
    """Splits a base_url like https://host/SVSTESTCRM into (host, '/SVSTESTCRM')."""
    parsed = urlparse(base_url)
    return parsed.netloc, parsed.path.rstrip("/")


def raw_http_request(method, path_and_query, host, extra_header_lines=None, body=None):
    lines = [f"{method} {path_and_query} HTTP/1.1", f"Host: {host}"]
    lines.append("Accept: application/json")
    if method in ("POST", "PATCH"):
        lines.append("Content-Type: application/json")
    lines.append("OData-MaxVersion: 4.0")
    lines.append("OData-Version: 4.0")
    if extra_header_lines:
        lines.extend(extra_header_lines)
    lines.append("")  # blank line separating headers from body
    body_text = json.dumps(body, indent=2) if body is not None else ""
    return "\n".join(lines) + body_text + "\n"


def entity_example_requests(org_path, host, entity_row):
    logical_name = entity_row["LogicalName"]
    entity_set = entity_row.get("EntitySetName") or f"{logical_name}s"
    base_path = f"{org_path}/api/data/v9.1/{entity_set}"
    sample_guid = str(uuid.uuid4())

    examples = [
        (f"{logical_name}: GET (list)",
         raw_http_request("GET", f"{base_path}?$top=5", host)),
        (f"{logical_name}: GET (single record)",
         raw_http_request("GET", f"{base_path}({sample_guid})", host)),
        (f"{logical_name}: POST (create) - placeholder body, replace with real "
         f"required fields (see entities_custom.csv / EntityDefinitions Attributes)",
         raw_http_request("POST", base_path, host,
                           body={"<fieldname>": "<value>", "_comment": "fill in real required fields"})),
        (f"{logical_name}: PATCH (update) - placeholder body",
         raw_http_request("PATCH", f"{base_path}({sample_guid})", host,
                           body={"<fieldname>": "<new-value>"})),
        (f"{logical_name}: DELETE",
         raw_http_request("DELETE", f"{base_path}({sample_guid})", host)),
    ]
    return examples


def function_example_request(org_path, host, op_row):
    name = op_row["Name"]
    params = op_row.get("Parameters") or []
    is_bound = op_row.get("IsBound")

    non_binding = params[1:] if (is_bound and params) else params
    bound_segment = f"({str(uuid.uuid4())})" if (is_bound and params) else ""

    if non_binding:
        param_sig = ",".join(f"{p['name']}=@{p['name']}" for p in non_binding)
        query = "&".join(f"@{p['name']}={json.dumps(placeholder_for(p['type']))}" for p in non_binding)
        path = f"{org_path}/api/data/v9.1/{name}{bound_segment}({param_sig})?{query}"
    else:
        path = f"{org_path}/api/data/v9.1/{name}{bound_segment}()"

    label = f"{name}(): Function GET" + (" (bound)" if is_bound else "")
    return label, raw_http_request("GET", path, host)


def action_example_request(org_path, host, op_row):
    name = op_row["Name"]
    params = op_row.get("Parameters") or []
    is_bound = op_row.get("IsBound")

    non_binding = params[1:] if (is_bound and params) else params
    bound_segment = f"({str(uuid.uuid4())})" if (is_bound and params) else ""
    path = f"{org_path}/api/data/v9.1/{name}{bound_segment}"

    body = {p["name"]: placeholder_for(p["type"]) for p in non_binding} or None
    label = (f"{name}: Action POST" + (" (bound)" if is_bound else "")
             + " -- REVIEW BEFORE SENDING: Actions can have real side effects")
    return label, raw_http_request("POST", path, host, body=body)


def generate_example_requests(out_dir, base_url, custom_entities, custom_function_rows):
    host, org_path = host_and_org_path(base_url)

    entity_blocks = []
    for e in custom_entities:
        entity_blocks.extend(entity_example_requests(org_path, host, e))

    function_blocks = [function_example_request(org_path, host, r)
                        for r in custom_function_rows if r["Kind"] == "Function"]
    action_blocks = [action_example_request(org_path, host, r)
                      for r in custom_function_rows if r["Kind"] == "Action"]

    def render_section(title, blocks):
        out = [f"{'=' * 70}\n# {title}\n{'=' * 70}\n"]
        for label, text in blocks:
            out.append(f"# --- {label} ---\n{text}")
        return "\n".join(out)

    full_text = "\n\n".join([
        "# Dataverse / Dynamics CRM - Example Requests\n"
        "# Generated from $metadata + EntityDefinitions. Paste directly into Burp\n"
        "# Repeater (Request -> Paste from clipboard, or save as a .txt and\n"
        "# 'Import' in Repeater). Placeholder values (<fieldname>, GUIDs, typed\n"
        "# stand-ins) MUST be reviewed/replaced before sending anything other\n"
        "# than the GET requests. Action requests are POST and can have real\n"
        "# side effects -- read what the Action does before firing it.\n",
        render_section("CUSTOM ENTITIES", entity_blocks),
        render_section("CUSTOM FUNCTIONS (read-only by OData convention)", function_blocks),
        render_section("CUSTOM ACTIONS (CAN HAVE SIDE EFFECTS)", action_blocks),
    ])

    out_path = os.path.join(out_dir, "example_requests.txt")
    with open(out_path, "w") as f:
        f.write(full_text)

    return out_path, entity_blocks, function_blocks, action_blocks


def parse_operations(xml_text):
    root = ET.fromstring(xml_text)
    ops = {}
    for tag in ("Function", "Action"):
        for el in root.iter(f"{{{NS['edm']}}}{tag}"):
            name = el.get("Name")
            is_bound = el.get("IsBound", "false").lower() == "true"
            params = [{"name": p.get("Name"), "type": p.get("Type")}
                      for p in el.findall("edm:Parameter", NS)]
            ret_el = el.find("edm:ReturnType", NS)
            return_type = ret_el.get("Type") if ret_el is not None else None
            ops.setdefault(name, []).append({
                "kind": tag, "is_bound": is_bound,
                "parameters": params, "return_type": return_type,
            })
    return ops


def is_custom_function_name(name, custom_prefixes=None):
    if custom_prefixes:
        lname = name.lower()
        return any(lname.startswith(p.lower()) for p in custom_prefixes)
    return bool(DEFAULT_CUSTOM_PREFIX_RE.match(name))


def fetch_authoritative_custom_names(session, base_url, token, extra_headers):
    """Best-effort: workflows (category=5, classic Actions) + customapis
    (inherently custom). Privilege failures here are expected and silent."""
    authoritative = set()
    headers = build_headers(token, extra_headers)
    for url in (
        f"{base_url}/api/data/v9.1/workflows?$filter=category eq 5&$select=uniquename",
        f"{base_url}/api/data/v9.1/customapis?$select=uniquename",
    ):
        status, body, err = safe_get_json(session, url, headers)
        if status == 200 and body:
            for row in body.get("value", []):
                un = row.get("uniquename")
                if un:
                    authoritative.add(un)
    return authoritative


def step_metadata_functions(session, base_url, token, extra_headers, out_dir, custom_prefixes):
    print("\n[2/9] $metadata -> Function/Action definitions ...")
    url = f"{base_url}/api/data/v9.1/$metadata"
    headers = build_headers(token, extra_headers, accept="application/xml")
    try:
        r = session.get(url, headers=headers, timeout=120)
        r.raise_for_status()
        ops = parse_operations(r.text)
    except Exception as e:
        print(f"    ERROR: {e}")
        return {"status": "error", "error": str(e), "count": 0, "custom_count": 0}, []

    print(f"    OK - {len(ops)} distinct Function/Action name(s)")

    print("    Checking workflows/customapis for authoritative custom names (best effort) ...")
    authoritative = fetch_authoritative_custom_names(session, base_url, token, extra_headers)
    if authoritative:
        print(f"    {len(authoritative)} name(s) confirmed custom via workflows/customapis")

    def is_custom(n):
        return n in authoritative or is_custom_function_name(n, custom_prefixes)

    rows = []
    for name, sigs in ops.items():
        for sig in sigs:
            rows.append({
                "Name": name, "Kind": sig["kind"], "IsBound": sig["is_bound"],
                "ReturnType": sig["return_type"] or "",
                "IsCustom": is_custom(name),
                "ParamCount": len(sig["parameters"]),
                "Parameters": sig["parameters"],  # kept for example-request generation; not a CSV column
            })

    # Combined file: BOTH Functions and Actions together, distinguished only
    # by the 'Kind' column. Kept for backward compatibility / convenience.
    write_json(rows, os.path.join(out_dir, "functions_all.json"))
    write_csv(rows, os.path.join(out_dir, "functions_all.csv"),
              ["Name", "Kind", "IsBound", "ReturnType", "IsCustom", "ParamCount"])

    custom_rows = [r for r in rows if r["IsCustom"]]
    write_json(custom_rows, os.path.join(out_dir, "functions_custom.json"))
    write_csv(custom_rows, os.path.join(out_dir, "functions_custom.csv"),
              ["Name", "Kind", "IsBound", "ReturnType", "IsCustom", "ParamCount"])

    # Split files: Functions and Actions behave very differently (Functions
    # are read-only by OData convention; Actions can have real side effects
    # and are NEVER auto-invoked by this tool), so give each its own clearly
    # named export rather than making the distinction depend on reading the
    # 'Kind' column.
    cols = ["Name", "Kind", "IsBound", "ReturnType", "IsCustom", "ParamCount"]
    true_functions_all = [r for r in rows if r["Kind"] == "Function"]
    true_functions_custom = [r for r in true_functions_all if r["IsCustom"]]
    actions_all = [r for r in rows if r["Kind"] == "Action"]
    actions_custom = [r for r in actions_all if r["IsCustom"]]

    write_json(true_functions_all, os.path.join(out_dir, "functions_only_all.json"))
    write_csv(true_functions_all, os.path.join(out_dir, "functions_only_all.csv"), cols)
    write_json(true_functions_custom, os.path.join(out_dir, "functions_only_custom.json"))
    write_csv(true_functions_custom, os.path.join(out_dir, "functions_only_custom.csv"), cols)

    write_json(actions_all, os.path.join(out_dir, "actions_all.json"))
    write_csv(actions_all, os.path.join(out_dir, "actions_all.csv"), cols)
    write_json(actions_custom, os.path.join(out_dir, "actions_custom.json"))
    write_csv(actions_custom, os.path.join(out_dir, "actions_custom.csv"), cols)

    # Plain name-list text files, one name per line -- feed straight into
    # dataverse_function_prober.py's --names-file.
    with open(os.path.join(out_dir, "functions_custom_names.txt"), "w") as f:
        names = sorted({r["Name"] for r in true_functions_custom})
        f.write("\n".join(names) + ("\n" if names else ""))
    with open(os.path.join(out_dir, "actions_custom_names.txt"), "w") as f:
        names = sorted({r["Name"] for r in actions_custom})
        f.write("\n".join(names) + ("\n" if names else ""))

    print(f"    {len(custom_rows)} look custom "
          f"({len({r['Name'] for r in true_functions_custom})} Functions, "
          f"{len({r['Name'] for r in actions_custom})} Actions), "
          f"{len({r['Name'] for r in rows}) - len({r['Name'] for r in custom_rows})} look built-in")

    return {"status": "ok", "count": len({r['Name'] for r in rows}),
            "custom_count": len({r['Name'] for r in custom_rows}),
            "custom_functions_count": len({r['Name'] for r in true_functions_custom}),
            "custom_actions_count": len({r['Name'] for r in actions_custom})}, custom_rows


# ---------------------------------------------------------------------------
# Step 3: EntityDefinitions -- full entity list
# ---------------------------------------------------------------------------

def step_entity_definitions(session, base_url, token, extra_headers, out_dir):
    print("\n[3/9] EntityDefinitions (LogicalName, DisplayName, IsCustomEntity, "
          "EntitySetName, ObjectTypeCode) ...")
    url = (f"{base_url}/api/data/v9.1/EntityDefinitions"
           f"?$select=LogicalName,DisplayName,IsCustomEntity,EntitySetName,ObjectTypeCode")
    status, body, err = safe_get_json(session, url, build_headers(token, extra_headers), timeout=120)

    if err:
        print(f"    ERROR: {err}")
        return {"status": "error", "error": err}, []
    if status != 200:
        print(f"    HTTP {status} - not reachable (privilege issue?)")
        return {"status": f"http_{status}"}, []

    entities = body.get("value", [])
    print(f"    OK - {len(entities)} entities found")

    rows = [{
        "LogicalName": e.get("LogicalName", ""),
        "DisplayName": display_name_text(e.get("DisplayName")) or "",
        "IsCustomEntity": e.get("IsCustomEntity"),
        "EntitySetName": e.get("EntitySetName", ""),
        "ObjectTypeCode": e.get("ObjectTypeCode"),
    } for e in entities]

    write_json(rows, os.path.join(out_dir, "entities_all.json"))
    write_csv(rows, os.path.join(out_dir, "entities_all.csv"),
              ["LogicalName", "DisplayName", "IsCustomEntity", "EntitySetName", "ObjectTypeCode"])

    custom_rows = [r for r in rows if r["IsCustomEntity"] is True]
    write_json(custom_rows, os.path.join(out_dir, "entities_custom.json"))
    write_csv(custom_rows, os.path.join(out_dir, "entities_custom.csv"),
              ["LogicalName", "DisplayName", "IsCustomEntity", "EntitySetName", "ObjectTypeCode"])

    print(f"    {len(custom_rows)} are custom, {len(rows) - len(custom_rows)} built-in")

    return {"status": "ok", "count": len(rows), "custom_count": len(custom_rows)}, custom_rows


# ---------------------------------------------------------------------------
# Step 4: WhoAmI
# ---------------------------------------------------------------------------

def step_whoami(session, base_url, token, extra_headers, out_dir):
    print("\n[4/9] WhoAmI() ...")
    url = f"{base_url}/api/data/v9.1/WhoAmI()"
    status, body, err = safe_get_json(session, url, build_headers(token, extra_headers))

    if err:
        print(f"    ERROR: {err}")
        return {"status": "error", "error": err}
    if status != 200:
        print(f"    HTTP {status}")
        return {"status": f"http_{status}"}

    print(f"    OK - UserId={body.get('UserId')} "
          f"BusinessUnitId={body.get('BusinessUnitId')} "
          f"OrganizationId={body.get('OrganizationId')}")
    write_json(body, os.path.join(out_dir, "whoami.json"))
    return {"status": "ok", "user_id": body.get("UserId")}


# ---------------------------------------------------------------------------
# Step 5 & 6: roles / privileges (per the blog's methodology)
# ---------------------------------------------------------------------------

def step_simple_collection(session, base_url, token, extra_headers, out_dir,
                            entity_set, select, out_name, step_label):
    url = f"{base_url}/api/data/v9.1/{entity_set}"
    if select:
        url += f"?$select={select}"
    status, body, err = safe_get_json(session, url, build_headers(token, extra_headers), timeout=120)

    if err:
        print(f"    ERROR: {err}")
        return {"status": "error", "error": err, "count": 0}
    if status != 200:
        print(f"    HTTP {status} - not reachable (privilege issue?)")
        return {"status": f"http_{status}", "count": 0}

    rows = body.get("value", []) if isinstance(body, dict) else []
    print(f"    OK - {len(rows)} record(s)")
    write_json(rows, os.path.join(out_dir, out_name))
    return {"status": "ok", "count": len(rows)}


# ---------------------------------------------------------------------------
# Sensitive platform entity check: a curated list of well-known, built-in
# Dataverse entities that a normal, non-admin business user should almost
# never be able to read directly. Finding any of these accessible is a
# classic, low-effort misconfiguration finding -- most commonly caused by
# an over-broad security role (e.g. one that grants organization-level
# read on entities it never needed to). Entirely read-only (GET, small
# $top), and any data returned is also run through the same secret scanner
# used elsewhere, since several of these (secureconfigurations especially)
# are specifically where plugin secrets tend to live.
# ---------------------------------------------------------------------------

SENSITIVE_ENTITY_CHECKS = [
    {"entity_set": "secureconfigurations", "label": "Secure Configurations", "severity": "CRITICAL",
     "reason": "Can hold plaintext credentials/API keys used by registered plugin steps. "
               "Normal users should never have read access to this."},
    {"entity_set": "pluginassemblies", "label": "Plugin Assemblies", "severity": "CRITICAL",
     "reason": "The 'content' field is the base64 compiled plugin DLL -- if readable, the "
               "entire custom business-logic codebase can be extracted and reverse engineered."},
    {"entity_set": "plugintypes", "label": "Plugin Types", "severity": "HIGH",
     "reason": "Reveals internal class/namespace names of custom business logic."},
    {"entity_set": "sdkmessageprocessingsteps", "label": "SDK Message Processing Steps", "severity": "HIGH",
     "reason": "Shows exactly which plugins/Actions fire on which entity events and in what order."},
    {"entity_set": "sdkmessagefilters", "label": "SDK Message Filters", "severity": "MEDIUM",
     "reason": "Internal platform plumbing metadata; mostly useful for mapping attack surface."},
    {"entity_set": "customapiprivileges", "label": "Custom API Privileges", "severity": "MEDIUM",
     "reason": "Maps exactly which privilege gates each Custom API -- a direct authZ map."},
    {"entity_set": "roleprivileges", "label": "Role-Privilege Assignments", "severity": "MEDIUM",
     "reason": "A full map of exactly which privileges every security role grants."},
    {"entity_set": "workflows", "label": "Workflows / Processes (incl. classic Actions)", "severity": "MEDIUM",
     "reason": "Can reveal business logic internals and classic custom Action definitions."},
    {"entity_set": "audits", "label": "Audit Log", "severity": "HIGH",
     "reason": "Historical record of who changed what and when -- typically meant for "
               "admins/compliance only, not general users."},
]


def step_sensitive_entity_checks(session, base_url, token, extra_headers, out_dir, top=3):
    print(f"\n[11] Sensitive platform entity check "
          f"({len(SENSITIVE_ENTITY_CHECKS)} well-known entities, read-only, top={top} each) ...")
    rows = []
    findings = []
    for check in SENSITIVE_ENTITY_CHECKS:
        entity_set = check["entity_set"]
        url = f"{base_url}/api/data/v9.1/{entity_set}?$top={top}"
        status, body, err = safe_get_json(session, url, build_headers(token, extra_headers), timeout=30)

        records = body.get("value", []) if (status == 200 and isinstance(body, dict)) else []
        accessible = status == 200

        if err:
            label = f"ERROR ({err[:60]})"
        elif accessible:
            label = f"⚠ ACCESSIBLE ({len(records)} record(s))"
        elif status in (401, 403):
            label = "OK - denied (expected)"
        else:
            label = f"HTTP {status}"
        print(f"    [{check['severity']}] {check['label']} ({entity_set}): {label}")

        for rec in records:
            findings.extend(scan_record_for_secrets(rec, "sensitive_entity", check["label"]))

        rows.append({
            "EntitySet": entity_set, "Label": check["label"], "Severity": check["severity"],
            "Reason": check["reason"], "StatusCode": status, "Accessible": accessible,
            "SampleCount": len(records), "Error": err, "Records": records,
        })

    write_json(rows, os.path.join(out_dir, "sensitive_entity_checks.json"))
    write_csv(rows, os.path.join(out_dir, "sensitive_entity_checks.csv"),
              ["EntitySet", "Label", "Severity", "Reason", "StatusCode", "Accessible", "SampleCount", "Error"])

    flagged = sum(1 for r in rows if r["Accessible"])
    if flagged:
        print(f"    [!] {flagged}/{len(rows)} sensitive entities ACCESSIBLE -- review these first")
    else:
        print(f"    0/{len(rows)} accessible (all correctly denied)")

    return {"status": "ok", "flagged": flagged, "total": len(rows)}, findings


# ---------------------------------------------------------------------------
# Step 9 (optional): live access check on custom entities
# ---------------------------------------------------------------------------

def check_entity_get_access(session, base_url, token, extra_headers, entity_set_name, top=10):
    url = f"{base_url}/api/data/v9.1/{entity_set_name}?$top={top}"
    status, body, err = safe_get_json(session, url, build_headers(token, extra_headers), timeout=30)
    records = None
    if status == 200 and isinstance(body, dict) and isinstance(body.get("value"), list):
        records = body["value"]
    count = len(records) if records is not None else None
    return {"status_code": status, "count": count, "error": err, "records": records}


def step_entity_access_check(session, base_url, token, extra_headers, out_dir, custom_entities, top):
    print(f"\n[9/9] Live GET access check on {len(custom_entities)} custom entity set(s), "
          f"top={top} each (capturing sample records + scanning for secret-looking fields) ...")
    rows = []
    findings = []
    for e in custom_entities:
        logical_name = e["LogicalName"]
        entity_set = e["EntitySetName"] or f"{logical_name}s"
        result = check_entity_get_access(session, base_url, token, extra_headers, entity_set, top)

        if result["error"]:
            label, accessible = f"ERROR ({result['error'][:80]})", False
        elif result["status_code"] == 200:
            label, accessible = f"200 OK, {result['count']} record(s)", True
        elif result["status_code"] in (401, 403):
            label, accessible = f"{result['status_code']} ACCESS DENIED", False
        elif result["status_code"] == 404:
            label, accessible = "404 NOT FOUND", False
        else:
            label, accessible = f"HTTP {result['status_code']}", False

        print(f"    {logical_name} ({entity_set}): {label}")

        records = result.get("records") or []
        for rec in records:
            record_id = None
            for k, v in rec.items():
                if k.lower().endswith("id") and not k.startswith("_") and isinstance(v, str):
                    record_id = v
                    break
            findings.extend(scan_record_for_secrets(rec, "entity", logical_name, record_id))

        if records:
            print(f"        -> {len(findings)} secret-looking field(s) flagged so far overall"
                  if findings else "")

        rows.append({
            "LogicalName": logical_name, "EntitySetName": entity_set,
            "StatusCode": result["status_code"], "Accessible": accessible,
            "SampleCount": result["count"], "Error": result["error"],
            "Records": records,
        })

    write_json(rows, os.path.join(out_dir, "entity_access_results.json"))
    write_csv(rows, os.path.join(out_dir, "entity_access_results.csv"),
              ["LogicalName", "EntitySetName", "StatusCode", "Accessible", "SampleCount", "Error"])

    accessible_count = sum(1 for r in rows if r["Accessible"])
    print(f"    {accessible_count}/{len(rows)} accessible, {len(findings)} secret-looking field(s) flagged")
    return {"status": "ok", "accessible_count": accessible_count, "total": len(rows)}, findings


# ---------------------------------------------------------------------------
# Step 10 (optional, --probe-functions): safely call zero-argument custom
# Functions. OData Functions are side-effect-free by convention (unlike
# Actions, which this tool NEVER calls), and a zero-argument one needs no
# guessed input -- so this stays within the "read-only" scope of the tool
# while still letting a Function that returns config/lookup data (which is
# where a "helper" function exposing a secret would most likely live) get
# checked.
# ---------------------------------------------------------------------------

def step_probe_zero_arg_functions(session, base_url, token, extra_headers, out_dir, custom_function_rows):
    candidates = [r for r in custom_function_rows
                  if r["Kind"] == "Function" and r.get("ParamCount", 1) == 0]
    print(f"\n[10/10] Probing {len(candidates)} zero-argument custom Function(s) "
          f"(read-only by OData convention; Actions are never called) ...")

    rows = []
    findings = []
    for c in candidates:
        name = c["Name"]
        url = f"{base_url}/api/data/v9.1/{name}()"
        status, body, err = safe_get_json(session, url, build_headers(token, extra_headers), timeout=30)

        if err:
            label = f"ERROR ({err[:80]})"
        elif status == 200:
            label = "200 OK"
        elif status in (401, 403):
            label = f"{status} ACCESS DENIED"
        else:
            label = f"HTTP {status}"
        print(f"    {name}(): {label}")

        if status == 200 and isinstance(body, dict):
            findings.extend(scan_record_for_secrets(body, "function", name))

        rows.append({"Name": name, "StatusCode": status, "Error": err, "Response": body})

    write_json(rows, os.path.join(out_dir, "function_probe_results.json"))
    print(f"    {len(findings)} secret-looking field(s) flagged in function responses")
    return {"status": "ok", "probed": len(candidates)}, findings


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", required=True, help="e.g. https://your-host/OrgName")
    ap.add_argument("--token", help="OAuth2 Bearer token (AAD/online). Omit for NTLM/cookie/auto.")
    ap.add_argument("--username", help="NTLM username (direct auth)")
    ap.add_argument("--password", help="NTLM password")
    ap.add_argument("--domain", help="NTLM domain")
    ap.add_argument("--cookie", help="Raw Cookie header value from an authenticated web client session")
    ap.add_argument("--cookie-file", help="File containing the raw Cookie header value")
    ap.add_argument("--proxy", help="Proxy, e.g. 127.0.0.1:8080")
    ap.add_argument("--verify-ssl", action="store_true", help="Enable SSL verification (off by default)")
    ap.add_argument("--header", action="append", default=[], metavar="'Name: Value'",
                     help="Extra header on every request (repeatable)")
    ap.add_argument("--custom-prefix", metavar="PREFIX1,PREFIX2",
                     help="Known publisher prefix(es), e.g. 'new_,contoso_', overriding the "
                          "built-in-vs-custom heuristic for Functions/Actions")
    ap.add_argument("--out-dir", default="recon_output", help="Output directory (default: recon_output)")
    ap.add_argument("--check-access", action="store_true",
                     help="Also do a live GET access check against every custom entity set "
                          "found in step 3 (can be many requests for a large schema)")
    ap.add_argument("--access-top", type=int, default=10, metavar="N",
                     help="Sample size per entity for --check-access (default: 10)")
    ap.add_argument("--skip-users", action="store_true", help="Skip the systemusers enumeration step")
    ap.add_argument("--skip-env-vars", action="store_true", help="Skip the environment variables step")
    ap.add_argument("--probe-functions", action="store_true",
                     help="Also call every zero-argument custom Function found (never Actions -- "
                          "those can have side effects and are never invoked by this tool) and "
                          "scan the JSON response for secret-looking field names.")
    ap.add_argument("--html", action="store_true",
                     help="Also generate a single self-contained, offline recon_report.html "
                          "in --out-dir, summarizing everything found (collapsible sections, "
                          "color-coded access check results). No external resources needed.")
    ap.add_argument("--example-requests", action="store_true",
                     help="Generate example_requests.txt: ready-to-paste raw HTTP requests "
                          "(GET for entities/Functions, POST skeletons with typed placeholder "
                          "bodies for Actions) built straight from the already-fetched "
                          "metadata -- no additional API calls. Paste into Burp Repeater. "
                          "Placeholder values and Action bodies MUST be reviewed before "
                          "sending; this tool never sends them itself.")
    args = ap.parse_args()

    cookie_string = args.cookie
    if args.cookie_file:
        with open(args.cookie_file) as f:
            cookie_string = f.read().strip()

    if sum(bool(x) for x in (args.token, args.username, cookie_string)) > 1:
        print("[!] Use only ONE auth mode: --token, --username/--password, or --cookie/--cookie-file.",
              file=sys.stderr)
        sys.exit(1)

    session = build_session(args.proxy, args.verify_ssl, args.username, args.password,
                             args.domain, cookie_string)

    extra_headers = {}
    for h in args.header:
        if ":" not in h:
            print(f"[!] Ignoring malformed --header: {h}", file=sys.stderr)
            continue
        name, value = h.split(":", 1)
        extra_headers[name.strip()] = value.strip()

    custom_prefixes = None
    if args.custom_prefix:
        custom_prefixes = [p.strip() for p in args.custom_prefix.split(",") if p.strip()]

    base_url = args.base_url.rstrip("/")
    out_dir = args.out_dir
    os.makedirs(out_dir, exist_ok=True)

    print(f"[*] Target: {base_url}")
    print(f"[*] Output directory: {out_dir}")
    if args.proxy:
        print(f"[*] Proxy: {args.proxy}")
    print(f"[*] SSL verification: {'ON' if args.verify_ssl else 'OFF (default)'}")
    if args.token:
        print("[*] Auth: Bearer token")
    elif args.username:
        print(f"[*] Auth: direct NTLM as {(args.domain + chr(92)) if args.domain else ''}{args.username}")
    elif cookie_string:
        print(f"[*] Auth: cookie session replay ({len(parse_cookie_string(cookie_string))} cookie(s))")
    else:
        print("[*] Auth: none set by this tool (assuming proxy auto-auth or anonymous access)")

    summary = {"base_url": base_url}

    summary["service_document"] = step_service_document(session, base_url, args.token, extra_headers, out_dir)
    summary["functions"], custom_function_rows = step_metadata_functions(session, base_url, args.token, extra_headers, out_dir, custom_prefixes)
    summary["entities"], custom_entities = step_entity_definitions(session, base_url, args.token, extra_headers, out_dir)
    summary["whoami"] = step_whoami(session, base_url, args.token, extra_headers, out_dir)

    print("\n[5/9] roles ...")
    summary["roles"] = step_simple_collection(
        session, base_url, args.token, extra_headers, out_dir,
        "roles", "name,roleid,_businessunitid_value", "roles.json", "roles")

    print("\n[6/9] privileges ...")
    summary["privileges"] = step_simple_collection(
        session, base_url, args.token, extra_headers, out_dir,
        "privileges", "name,privilegeid", "privileges.json", "privileges")

    all_findings = []

    summary["sensitive_entity_checks"], sensitive_findings = step_sensitive_entity_checks(
        session, base_url, args.token, extra_headers, out_dir)
    all_findings.extend(sensitive_findings)

    if args.skip_users:
        print("\n[7/9] systemusers ... SKIPPED (--skip-users)")
        summary["users"] = {"status": "skipped"}
    else:
        print("\n[7/9] systemusers ...")
        summary["users"] = step_simple_collection(
            session, base_url, args.token, extra_headers, out_dir,
            "systemusers", "fullname,domainname,internalemailaddress,systemuserid,_businessunitid_value",
            "users.json", "systemusers")

    if args.skip_env_vars:
        print("\n[8/9] environment variables ... SKIPPED (--skip-env-vars)")
        summary["environment_variables"] = {"status": "skipped"}
    else:
        print("\n[8/9] environment variable definitions ...")
        defs_result = step_simple_collection(
            session, base_url, args.token, extra_headers, out_dir,
            "environmentvariabledefinitions", "schemaname,displayname,type,defaultvalue",
            "environment_variable_definitions.json", "env var definitions")
        print("      environment variable values ...")
        vals_result = step_simple_collection(
            session, base_url, args.token, extra_headers, out_dir,
            "environmentvariablevalues", "schemaname,value",
            "environment_variable_values.json", "env var values")
        summary["environment_variables"] = {"definitions": defs_result, "values": vals_result}

    # Environment variables: the secret usually lives in 'value'/'defaultvalue'
    # while the tell-tale name is in 'schemaname' -- cross-check rather than
    # relying on the generic per-field-name scan, which wouldn't catch this shape.
    env_val_rows = load_json_if_exists(os.path.join(out_dir, "environment_variable_values.json")) or []
    for row in env_val_rows:
        schemaname = row.get("schemaname", "")
        value = row.get("value")
        if is_secret_field_name(schemaname) and value not in (None, "", []):
            all_findings.append({"Source": "env_var", "Name": schemaname, "RecordId": "",
                                  "Field": "value", "Value": str(value)[:300]})

    env_def_rows = load_json_if_exists(os.path.join(out_dir, "environment_variable_definitions.json")) or []
    for row in env_def_rows:
        schemaname = row.get("schemaname", "")
        default_value = row.get("defaultvalue")
        if is_secret_field_name(schemaname) and default_value not in (None, "", []):
            all_findings.append({"Source": "env_var_default", "Name": schemaname, "RecordId": "",
                                  "Field": "defaultvalue", "Value": str(default_value)[:300]})

    if args.check_access:
        if custom_entities:
            summary["entity_access_check"], entity_findings = step_entity_access_check(
                session, base_url, args.token, extra_headers, out_dir, custom_entities, args.access_top)
            all_findings.extend(entity_findings)
        else:
            print("\n[9/9] entity access check ... SKIPPED (no custom entities found in step 3)")
            summary["entity_access_check"] = {"status": "skipped_no_entities"}
    else:
        print("\n[9/9] entity access check ... SKIPPED (pass --check-access to enable)")
        summary["entity_access_check"] = {"status": "skipped_not_requested"}

    if args.probe_functions:
        summary["function_probe"], function_findings = step_probe_zero_arg_functions(
            session, base_url, args.token, extra_headers, out_dir, custom_function_rows)
        all_findings.extend(function_findings)
    else:
        print("\n[10/10] zero-arg Function probe ... SKIPPED (pass --probe-functions to enable)")
        summary["function_probe"] = {"status": "skipped_not_requested"}

    write_json(all_findings, os.path.join(out_dir, "findings.json"))
    if all_findings:
        write_csv(all_findings, os.path.join(out_dir, "findings.csv"),
                  ["Source", "Name", "RecordId", "Field", "Value"])
        print(f"\n[!] {len(all_findings)} secret-looking field(s) flagged across all steps "
              f"-> see {os.path.join(out_dir, 'findings.csv')} (heuristic -- verify manually)")
    summary["findings_count"] = len(all_findings)

    if args.example_requests:
        print("\n[*] Generating example_requests.txt (GET for entities/Functions, "
              "POST skeletons for Actions) ...")
        report_path, _, _, _ = generate_example_requests(
            out_dir, base_url, custom_entities, custom_function_rows)
        print(f"[*] Example requests written to {report_path}")
        summary["example_requests"] = {"status": "ok", "path": report_path}
    else:
        summary["example_requests"] = {"status": "skipped_not_requested"}

    write_json(summary, os.path.join(out_dir, "recon_summary.json"))

    if args.html:
        print("\n[*] Generating HTML report ...")
        report_path = generate_html_report(out_dir, base_url, summary)
        print(f"[*] HTML report written to {report_path}")

    print(f"\n[*] Done. All output written to {out_dir}/")
    print(f"[*] Summary: {os.path.join(out_dir, 'recon_summary.json')}")


if __name__ == "__main__":
    main()
