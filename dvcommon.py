"""
Shared runtime for the Dataverse / Dynamics 365 assessment scripts -- READ-ONLY.

Used by dataverse_recon.py (the all-in-one runner) and by every standalone
dv_*.py script, so all of them share one HTTP client, one authentication model
and one credential detector.

  * Http          GET-only client: evidence log, 429 handling, pagination,
                  scope fence. There is no code path that issues a write.
  * detection     walk_for_secrets / scan_value / detect_key_value_secrets
  * CLI           add_common_args() + setup() give every script the same
                  target / authentication / network options
  * metadata      $metadata parsing, publisher prefixes, identity and the
                  effective privilege set of the tested identity
"""

import argparse
import base64
import csv
import gzip
import hashlib
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse, quote
from xml.etree import ElementTree as ET

import requests
import urllib3

try:
    from requests_ntlm import HttpNtlmAuth
except ImportError:
    HttpNtlmAuth = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

API_VERSION = "v9.1"

NS = {"edm": "http://docs.oasis-open.org/odata/ns/edm"}
DEFAULT_CUSTOM_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,14}_")


# ---------------------------------------------------------------------------
# Secret detection
# ---------------------------------------------------------------------------

SECRET_NAME_KEYWORDS = (
    "password", "passwd", "pwd", "secret", "apikey", "api_key", "token",
    "accesskey", "access_key", "credential", "privatekey", "private_key",
    "clientsecret", "client_secret", "connectionstring", "connection_string",
    "authkey", "auth_key", "sharedkey", "shared_key", "encryptionkey",
    "encryption_key", "signingkey", "signing_key", "secretkey", "secret_key",
    "masterkey", "master_key", "consumerkey", "consumer_key", "ssn", "bankaccount",
    "bank_account", "cardnumber", "card_number", "cvv", "pin_code",
    "certificate", "passphrase",
)

# High-confidence value patterns. A hit here is far stronger evidence than a
# keyword match on a column name, because it matches the shape of a real
# credential rather than a word that happens to appear nearby.
SECRET_VALUE_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("Azure storage connection string",
     re.compile(r"DefaultEndpointsProtocol=.{0,60}?AccountKey=[A-Za-z0-9+/=]{40,}", re.I)),
    ("Azure shared access key", re.compile(r"(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{40,}", re.I)),
    ("JSON Web Token",
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("PEM private key block",
     re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("SQL connection string with password",
     re.compile(r"(?:Server|Data\s*Source|Initial\s*Catalog)\s*=[^;]{1,120};"
                r"(?:[^;]{0,120};){0,6}?\s*(?:Password|Pwd)\s*=\s*[^;\"'<>\s]{3,}", re.I)),
    ("URL with embedded credentials",
     re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@\"'<>]{1,64}:[^/\s:@\"'<>]{1,64}@[^\s\"'<>]{1,120}")),
    ("Basic authorization header", re.compile(r"\bBasic\s+[A-Za-z0-9+/]{16,}={0,2}")),
    ("Bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{24,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Entra ID client secret (shape)", re.compile(r"\b[A-Za-z0-9~._\-]{3}8Q~[A-Za-z0-9~._\-]{30,}")),
    ("Private key in XML/JSON config", re.compile(r"<(?:Password|ApiKey|Secret|Token)>[^<>]{4,}</", re.I)),
]

# Confidence levels, strongest evidence first. Scripts rank and filter by index,
# so the ordering is part of the shared vocabulary rather than per-script taste.
CONFIDENCE_ORDER = ["pattern", "keyvalue", "name", "keyword"]

# There was a fifth layer: Shannon entropy over any long base64-ish run, flagged
# at >= 4.0 bits/char. It was removed because the measure does not do what the
# layer needed. Entropy scores character DISTRIBUTION, not predictability, so
# "abcdefghijklmnopqrstuvwxyz012345" scored a perfect 5.00 despite being the
# most guessable string imaginable, and ordinary camel-case identifiers such as
# "ThisIsTheCustomerFullNameField" cleared the bar at 4.08. Meanwhile a real AWS
# key ID scores only 3.68 and would have been missed had the pattern layer not
# caught it first. It produced noise on the cases it fired for and was not what
# caught the cases that mattered.

def is_secret_field_name(name):
    lname = (name or "").lower()
    return any(kw in lname for kw in SECRET_NAME_KEYWORDS)


def _snippet(text, start, end, context=60):
    a = max(0, start - context)
    b = min(len(text), end + context)
    out = text[a:b].replace("\r", " ").replace("\n", " ")
    return ("..." if a > 0 else "") + out + ("..." if b < len(text) else "")


def scan_value(text, max_hits_per_rule=5):
    """
    Scans one string for credential material. Returns a list of
    (confidence, rule, snippet) tuples.

    Two layers here, in descending order of confidence:
      pattern  - the value matches the shape of a known credential format
      keyword  - a credential keyword appears inside the value's own content,
                 which is how a secret hides inside a serialised config blob
                 stored in a generically-named column

    The remaining layers (keyvalue, name) work on a record rather than a lone
    string, so they live in detect_key_value_secrets and walk_for_secrets.
    """
    hits = []
    if not isinstance(text, str) or len(text) < 8:
        return hits

    for rule, pattern in SECRET_VALUE_PATTERNS:
        for i, m in enumerate(pattern.finditer(text)):
            if i >= max_hits_per_rule:
                break
            hits.append(("pattern", rule, _snippet(text, m.start(), m.end())))

    if len(text) >= 20:
        lower = text.lower()
        for kw in SECRET_NAME_KEYWORDS:
            found = 0
            start = 0
            while found < max_hits_per_rule:
                idx = lower.find(kw, start)
                if idx == -1:
                    break
                hits.append(("keyword", "keyword '%s' in value" % kw,
                             _snippet(text, idx, idx + len(kw))))
                start = idx + len(kw)
                found += 1

    return hits


# Key/value configuration tables are an extremely common pattern in bespoke
# Dynamics implementations: one column holds the setting's NAME, a sibling
# column holds its value. A scanner that only matches column names cannot see
# these, because the columns are called things like "<prefix>_key" and
# "<prefix>_value" -- the telltale word is in the DATA, one column over from
# the secret. Matching the key column's content alone is worse than useless:
# it reports the label as the finding and hides the actual credential.
KEY_COLUMN_HINTS = ("key", "name", "setting", "parameter", "param", "property",
                    "code", "identifier", "label", "configuration", "config")
VALUE_COLUMN_HINTS = ("value", "val", "data", "content", "text", "json", "xml",
                      "payload", "string", "setting", "config")
# Columns that describe rather than carry. Excluded as value carriers so that a
# description reading "the password for the gateway" is not reported as if it
# were the password.
DESCRIPTIVE_COLUMN_HINTS = ("description", "comment", "note", "remark", "summary",
                            "displayname", "friendlyname")


def looks_like_config_key(text):
    """
    Distinguishes a configuration key ('ServiceAccount.Password', 'GATEWAY_API_KEY',
    'Smtp Connection String') from prose that merely contains the same word
    ('users must reset their password every 90 days').
    """
    if not isinstance(text, str):
        return False
    t = text.strip()
    if not t or len(t) > 80:
        return False
    if len(t.split()) > 5:
        return False
    return True


# Columns the platform adds to every row. They are never the secret, and
# counting them was what previously made real configuration rows look "too wide
# to be a configuration table" -- Dataverse returns the full physical row unless
# a $select narrows it.
DATAVERSE_SYSTEM_COLUMNS = frozenset((
    "createdon", "modifiedon", "overriddencreatedon", "importsequencenumber",
    "versionnumber", "timezoneruleversionnumber", "utcconversiontimezonecode",
    "statecode", "statuscode", "exchangerate", "processid", "stageid",
    "traversedpath", "entityimage_timestamp", "entityimage_url", "entityimageid",
))

def detect_key_value_secrets(record, source, context, record_id=""):
    """
    Finds the key/value shape and pairs across it. Returns (findings, consumed),
    where consumed is the set of columns already accounted for so the generic
    content scan does not re-report the label as a finding of its own.

    Row width is deliberately NOT used to reject a record. Precision comes from
    the pairing instead: where the row has a value-shaped column, the credential
    label is paired only with that, however many other columns ride along. Only
    the fallback -- a row with no obviously value-shaped column -- is restricted
    to narrow rows, because that is the branch that would otherwise pair a label
    against every column of a wide business table.
    """
    findings = []
    consumed = set()
    if not isinstance(record, dict):
        return findings, consumed

    plain = {k: v for k, v in record.items()
             if not k.startswith("@") and not (k.startswith("_") and k.endswith("_value"))}
    business = {k: v for k, v in plain.items()
                if k.lower() not in DATAVERSE_SYSTEM_COLUMNS}

    def hinted(col, hints):
        lc = col.lower()
        return any(h in lc for h in hints)

    key_cols = [c for c, v in business.items()
                if isinstance(v, str) and hinted(c, KEY_COLUMN_HINTS)
                and not hinted(c, DESCRIPTIVE_COLUMN_HINTS)]
    value_cols = [c for c in business
                  if hinted(c, VALUE_COLUMN_HINTS)
                  and not hinted(c, DESCRIPTIVE_COLUMN_HINTS)
                  and not c.lower().endswith("id")]

    reported = set()
    for kc in key_cols:
        label = business[kc]
        if not looks_like_config_key(label) or not is_secret_field_name(label):
            continue

        # A key/value table has a value-shaped column by definition. Without one,
        # this is some other record that merely happens to carry a
        # credential-sounding string -- a plug-in class named
        # "...PortalPasswordReset", say -- and pairing it against whatever other
        # columns exist produces noise, not findings.
        carriers = [c for c in value_cols if c != kc]

        for vc in carriers:
            val = business.get(vc)
            if val in (None, "", [], {}):
                continue
            # A row may carry the same label in more than one column (a primary
            # name field alongside the key field); report each value once.
            if vc in reported:
                continue
            reported.add(vc)
            val_str = val if isinstance(val, str) else json.dumps(val, default=str)
            consumed.add(kc)
            consumed.add(vc)
            findings.append({
                "Source": source, "Context": context, "RecordId": record_id,
                "Field": "%s='%s' -> %s" % (kc, label, vc),
                "Confidence": "keyvalue",
                "Rule": "configuration key named like a credential, paired with its value",
                "Evidence": val_str[:400] + ("..." if len(val_str) > 400 else ""),
            })
    return findings, consumed


def walk_for_secrets(obj, source, context, record_id="", path="", out=None, depth=0):
    """
    Recursively walks a decoded payload -- dict, list, or string -- scanning
    both key names and values. Recursion matters: Function responses, Power
    Automate clientdata and plug-in configuration are nested JSON, and a
    top-level-only scan misses everything inside them.
    """
    if out is None:
        out = []
    if depth > 12 or len(out) > 500:
        return out

    if isinstance(obj, dict):
        # Key/value configuration rows are resolved first, so the label column
        # is reported paired with its secret rather than on its own.
        kv_findings, consumed = detect_key_value_secrets(obj, source, context, record_id)
        out.extend(kv_findings)

        for key, value in obj.items():
            if key.startswith("@"):
                continue
            if key.startswith("_") and key.endswith("_value"):
                continue
            if key in consumed:
                continue
            child_path = "%s.%s" % (path, key) if path else key

            if is_secret_field_name(key) and value not in (None, "", [], {}):
                val_str = value if isinstance(value, str) else json.dumps(value, default=str)
                out.append({
                    "Source": source, "Context": context, "RecordId": record_id,
                    "Field": child_path, "Confidence": "name",
                    "Rule": "column name matches credential keyword",
                    "Evidence": val_str[:400] + ("..." if len(val_str) > 400 else ""),
                })
            walk_for_secrets(value, source, context, record_id, child_path, out, depth + 1)

    elif isinstance(obj, list):
        for i, item in enumerate(obj[:200]):
            walk_for_secrets(item, source, context, record_id,
                             "%s[%d]" % (path, i), out, depth + 1)

    elif isinstance(obj, str):
        # A string may itself be serialised JSON or XML; scan it as text, and
        # if it parses as JSON, walk the structure too.
        for confidence, rule, snippet in scan_value(obj):
            out.append({
                "Source": source, "Context": context, "RecordId": record_id,
                "Field": path or "(value)", "Confidence": confidence,
                "Rule": rule, "Evidence": snippet,
            })
        stripped = obj.strip()
        if depth < 6 and stripped[:1] in ("{", "[") and len(stripped) > 20:
            try:
                walk_for_secrets(json.loads(stripped), source, context, record_id,
                                 path + "(json)", out, depth + 1)
            except (ValueError, TypeError):
                pass

    return out


def record_id_of(record):
    if not isinstance(record, dict):
        return ""
    for k, v in record.items():
        if k.lower().endswith("id") and not k.startswith("_") and isinstance(v, str):
            return v
    return ""


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

class Http:
    """
    GET-only HTTP client with an evidence log, service-protection-limit
    handling and OData pagination.

    Every request is recorded so that the report can carry a reproducible
    request log, and so that a throttled request is reported as inconclusive
    rather than as an access denial -- the distinction that keeps the access
    matrix honest.
    """

    def __init__(self, session, token=None, extra_headers=None, allowed_hosts=None,
                 max_retries=3, delay=0.0, verbose=False):
        self.session = session
        self.token = token
        self.extra_headers = extra_headers or {}
        self.allowed_hosts = set(h.lower() for h in (allowed_hosts or []))
        self.max_retries = max_retries
        self.delay = delay
        self.verbose = verbose
        self.log = []
        self.throttled = []
        self.request_count = 0
        # The standalone scripts can issue requests from a thread pool; the log
        # and counters are the only shared mutable state.
        self._lock = threading.Lock()

    def headers(self, accept="application/json", extra=None):
        h = {
            "Accept": accept,
            "OData-MaxVersion": "4.0",
            "OData-Version": "4.0",
            "Prefer": 'odata.include-annotations="OData.Community.Display.V1.FormattedValue"',
        }
        if self.token:
            h["Authorization"] = "Bearer %s" % self.token
        h.update(self.extra_headers)
        if extra:
            h.update(extra)
        return h

    def _record(self, entry):
        with self._lock:
            self.log.append(entry)

    def _scope_ok(self, url):
        if not self.allowed_hosts:
            return True
        host = (urlparse(url).netloc or "").lower().split(":")[0]
        return host in self.allowed_hosts

    def get(self, url, accept="application/json", extra_headers=None, timeout=60,
            parse_json=True):
        """
        Returns a dict: {status, body, text, error, elapsed, throttled}.
        Never raises.
        """
        if not self._scope_ok(url):
            entry = {"url": url, "status": None, "error": "blocked: host outside --allowed-hosts",
                     "ts": datetime.now(timezone.utc).isoformat(), "elapsed": 0.0}
            self._record(entry)
            return {"status": None, "body": None, "text": None,
                    "error": "host outside engagement scope", "throttled": False}

        attempt = 0
        while True:
            with self._lock:
                self.request_count += 1
            started = time.time()
            try:
                if self.delay:
                    time.sleep(self.delay)
                r = self.session.get(url, headers=self.headers(accept, extra_headers),
                                     timeout=timeout)
            except requests.RequestException as e:
                elapsed = time.time() - started
                if attempt < self.max_retries:
                    # A connection-level failure (reset, timeout, "max retries exceeded"
                    # inside urllib3 itself) is not the same thing as a 429 -- there is no
                    # Retry-After to honour -- but it is just as often transient against a
                    # slow or rate-limiting on-prem host, and giving up on the first blip
                    # wastes everything a long-running script had already done. Same
                    # backoff shape as the 429 path below.
                    wait = min(2.0 * (attempt + 1), 60.0)
                    if self.verbose:
                        print("        connection error (%s), retrying in %.0fs ..."
                              % (str(e)[:120], wait))
                    self._record({"url": url, "status": None,
                                     "error": "connection error, retrying after %.0fs: %s"
                                     % (wait, e),
                                     "ts": datetime.now(timezone.utc).isoformat(),
                                     "elapsed": round(elapsed, 3)})
                    time.sleep(wait)
                    attempt += 1
                    continue
                self._record({"url": url, "status": None, "error": str(e),
                                 "ts": datetime.now(timezone.utc).isoformat(),
                                 "elapsed": round(elapsed, 3)})
                return {"status": None, "body": None, "text": None,
                        "error": str(e), "throttled": False}

            elapsed = time.time() - started

            if r.status_code == 429 and attempt < self.max_retries:
                wait = r.headers.get("Retry-After")
                try:
                    wait = float(wait)
                except (TypeError, ValueError):
                    wait = 2.0 * (attempt + 1)
                wait = min(wait, 120.0)
                if self.verbose:
                    print("        throttled (429), waiting %.0fs ..." % wait)
                self._record({"url": url, "status": 429,
                                 "error": "throttled, retrying after %.0fs" % wait,
                                 "ts": datetime.now(timezone.utc).isoformat(),
                                 "elapsed": round(elapsed, 3)})
                time.sleep(wait)
                attempt += 1
                continue

            body = None
            text = None
            if parse_json:
                try:
                    body = r.json()
                except ValueError:
                    text = r.text
            else:
                text = r.text

            self._record({"url": url, "status": r.status_code, "error": None,
                             "ts": datetime.now(timezone.utc).isoformat(),
                             "elapsed": round(elapsed, 3),
                             "bytes": len(r.content or b"")})

            throttled = r.status_code == 429
            if throttled:
                with self._lock:
                    self.throttled.append(url)

            return {"status": r.status_code, "body": body, "text": text,
                    "error": None, "throttled": throttled}

    def iter_pages(self, url, max_pages=None, timeout=90, extra_headers=None):
        """
        Generator over the pages of a collection, following @odata.nextLink.
        Yields (response, rows) per page so a caller can stream a large table to
        disk instead of holding it in memory. The first non-200 response is
        yielded with an empty row list and ends the iteration.
        """
        pages = 0
        next_url = url
        while next_url and (not max_pages or pages < max_pages):
            res = self.get(next_url, timeout=timeout, extra_headers=extra_headers)
            if res["status"] != 200 or not isinstance(res["body"], dict):
                yield res, []
                return
            pages += 1
            next_url = res["body"].get("@odata.nextLink")
            res["has_more"] = bool(next_url)
            yield res, res["body"].get("value", []) or []

    def get_all(self, url, max_pages=10, timeout=60):
        """
        Follows @odata.nextLink. Without this, every collection is silently
        truncated at the server page size (5,000 rows), which understates user
        and privilege enumeration on any real environment.
        """
        rows = []
        pages = 0
        first = None
        next_url = url
        truncated = False

        while next_url and pages < max_pages:
            res = self.get(next_url, timeout=timeout)
            if first is None:
                first = res
            if res["status"] != 200 or not isinstance(res["body"], dict):
                break
            rows.extend(res["body"].get("value", []) or [])
            next_url = res["body"].get("@odata.nextLink")
            pages += 1
            if next_url and pages >= max_pages:
                truncated = True

        if first is None:
            first = {"status": None, "body": None, "text": None,
                     "error": "no response", "throttled": False}
        first["rows"] = rows
        first["pages"] = pages
        first["truncated"] = truncated
        return first


def parse_cookie_string(raw):
    raw = (raw or "").strip()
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


def build_session(proxy, verify_ssl, username=None, password=None, domain=None,
                  cookie_string=None):
    session = requests.Session()
    session.verify = verify_ssl
    if proxy:
        if "://" not in proxy:
            proxy = "http://%s" % proxy
        session.proxies.update({"http": proxy, "https": proxy})
    if username and password:
        if HttpNtlmAuth is None:
            print("[!] --username/--password given but 'requests_ntlm' is not installed.\n"
                  "    Install with: pip install requests_ntlm", file=sys.stderr)
            sys.exit(1)
        session.auth = HttpNtlmAuth("%s\\%s" % (domain, username) if domain else username,
                                    password)
    if cookie_string:
        for name, value in parse_cookie_string(cookie_string).items():
            session.cookies.set(name, value)
    return session


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def write_json(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=str)


def load_json_if_exists(path):
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (ValueError, OSError):
        return None


def write_csv(rows, path, columns):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(columns)
        for row in rows:
            w.writerow([row.get(c, "") for c in columns])


def _raise_csv_field_limit():
    """
    Python's csv module caps a single field at 131072 bytes and raises
    _csv.Error beyond it. This toolkit deliberately writes whole records into one
    field -- secret_records.csv carries the complete JSON of every flagged row,
    which is the entire point of that file -- so a wide Dataverse row exceeds the
    cap and the reader dies on output it produced itself.

    sys.maxsize overflows the C long on some platforms, so step down until one
    is accepted, which is the documented idiom.
    """
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            return limit
        except OverflowError:
            limit //= 10


_raise_csv_field_limit()


def read_csv_rows(path_or_dir, name=None):
    """
    Reads a CSV this toolkit wrote, as a list of dicts. Give a full path, or a
    directory plus a file name. A missing file is not an error -- a step that
    did not run simply wrote nothing -- so it returns no rows.

    Never raises: a caller reading several of these to summarise a run should not
    lose the whole summary because one file is unreadable.
    """
    path = os.path.join(path_or_dir, name) if name else path_or_dir
    if not os.path.isfile(path):
        return []
    try:
        with open(path, newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        print("[!] Could not read %s: %s" % (os.path.basename(path), e), file=sys.stderr)
        return []


def display_name_text(field):
    labels = (field or {}).get("LocalizedLabels") or []
    return labels[0].get("Label") if labels else None


def api(base_url, path):
    return "%s/api/data/%s/%s" % (base_url, API_VERSION, path.lstrip("/"))


def banner(step, total, title):
    print("\n[%s/%s] %s" % (step, total, title))


def status_word(res):
    if res.get("error"):
        return "ERROR: %s" % res["error"][:70]
    if res.get("throttled"):
        return "429 throttled (inconclusive)"
    return "HTTP %s" % res.get("status")


def parse_operations(xml_text):
    root = ET.fromstring(xml_text)
    ops = {}
    for tag in ("Function", "Action"):
        for el in root.iter("{%s}%s" % (NS["edm"], tag)):
            name = el.get("Name")
            params = [{"name": p.get("Name"), "type": p.get("Type")}
                      for p in el.findall("edm:Parameter", NS)]
            ret = el.find("edm:ReturnType", NS)
            ops.setdefault(name, []).append({
                "kind": tag,
                "is_bound": el.get("IsBound", "false").lower() == "true",
                "parameters": params,
                "return_type": ret.get("Type") if ret is not None else None,
            })
    return ops


def fetch_custom_prefixes(http, base_url):
    """
    Derives publisher customisation prefixes from the publishers table, which
    turns the custom-vs-built-in heuristic into ground truth. Failure here is
    expected on restricted identities and is handled silently.
    """
    res = http.get_all(api(base_url, "publishers?$select=uniquename,customizationprefix"))
    prefixes = []
    for row in res.get("rows", []):
        p = row.get("customizationprefix")
        if p:
            prefixes.append("%s_" % p)
    return sorted(set(prefixes)), res.get("rows", [])


def fetch_authoritative_custom_names(http, base_url):
    """
    Classic custom Actions are workflows with category 3 -- NOT category 5,
    which is a modern Power Automate cloud flow. Both are collected: the former
    to classify Actions in $metadata, the latter because its clientdata column
    is a common home for embedded credentials.
    """
    names = set()
    flows = []
    res = http.get_all(api(base_url, "workflows?$select=uniquename,name,category,statecode"))
    for row in res.get("rows", []):
        if row.get("category") == 3 and row.get("uniquename"):
            names.add(row["uniquename"])
        if row.get("category") == 5:
            flows.append(row)
    res2 = http.get_all(api(base_url, "customapis?$select=uniquename,name"))
    for row in res2.get("rows", []):
        if row.get("uniquename"):
            names.add(row["uniquename"])
    return names, flows


def is_custom_name(name, prefixes=None):
    if prefixes:
        lname = (name or "").lower()
        return any(lname.startswith(p.lower()) for p in prefixes)
    return bool(DEFAULT_CUSTOM_PREFIX_RE.match(name or ""))


def _decode_content(blob):
    """Decodes a base64 column, transparently handling gzip."""
    try:
        raw = base64.b64decode(blob)
    except Exception:
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return None


CONFIG_TABLE_NAME_HINTS = (
    "config", "setting", "parameter", "param", "credential", "secret", "integration",
    "connection", "endpoint", "apikey", "token", "auth", "property", "environment",
    "global", "option", "preference", "constant", "lookup", "registry", "vault",
)


def config_table_priority(entity):
    """
    Orders tables so that anything whose NAME suggests configuration is analysed
    first. Where a cap applies it should fall on the least interesting tables,
    not on whichever ones the metadata endpoint happened to return last.
    """
    name = ("%s %s" % (entity.get("LogicalName", ""),
                       entity.get("DisplayName", ""))).lower()
    return 0 if any(h in name for h in CONFIG_TABLE_NAME_HINTS) else 1


def has_key_value_shape(records):
    """
    Decides whether a table is a key/value configuration table, from the records
    already retrieved. Such a table is worth reading in full rather than
    sampling: a ten-row sample of a two-hundred-row settings table will usually
    miss the handful of rows that hold credentials, and those rows are the whole
    reason to look at it.
    """
    for rec in records[:10]:
        if not isinstance(rec, dict):
            continue
        plain = [c for c in rec
                 if not c.startswith("@") and not (c.startswith("_") and c.endswith("_value"))
                 and c.lower() not in DATAVERSE_SYSTEM_COLUMNS]
        has_key = any(any(h in c.lower() for h in KEY_COLUMN_HINTS)
                      and not c.lower().endswith("id")
                      and isinstance(rec.get(c), str) for c in plain)
        has_value = any(any(h in c.lower() for h in VALUE_COLUMN_HINTS)
                        and not c.lower().endswith("id") for c in plain)
        if has_key and has_value:
            return True
    return False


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


def entity_set_for_type(edm_type, entity_index):
    """
    Maps a bound operation's binding parameter type to the entity set it binds
    onto. 'mscrm.account' -> ('accounts', False); 'Collection(mscrm.account)'
    -> ('accounts', True), the latter binding to the set rather than a record.
    """
    base, is_collection = clean_type(edm_type)
    if not base:
        return None, False
    logical = base.split(".")[-1].lower()
    return entity_index.get(logical, "%ss" % logical), is_collection


def build_operation_request(op, entity_index, record_ids, org_path):
    """
    Builds the correct OData request for one operation.

    Bound operations must be invoked on the entity set with the
    namespace-qualified operation name:

        GET  /api/data/v9.1/accounts(<id>)/Microsoft.Dynamics.CRM.FnName(P=@p1)?@p1=1
        POST /api/data/v9.1/accounts(<id>)/Microsoft.Dynamics.CRM.ActionName

    The binding parameter is the first parameter and is NOT passed in the
    signature or body -- it is expressed by the URL path. Unbound operations
    are invoked directly off the service root.

    Non-binding parameters use parameter aliases (@p) with JSON-encoded values
    in the query string, which is the only form that carries complex and
    collection types correctly.
    """
    params = op.get("Parameters") or []
    bound = op.get("IsBound") and params
    name = op["Name"]
    notes = []

    if bound:
        binding = params[0]
        non_binding = params[1:]
        eset, is_collection = entity_set_for_type(binding.get("type"), entity_index)
        qualified = "Microsoft.Dynamics.CRM.%s" % name
        if is_collection:
            prefix = "%s/api/data/%s/%s/%s" % (org_path, API_VERSION, eset, qualified)
            notes.append("bound to the %s collection" % eset)
        else:
            rid = record_ids.get(eset) or PLACEHOLDER_GUID
            if rid == PLACEHOLDER_GUID:
                notes.append("replace the placeholder record id")
            else:
                notes.append("record id taken from the access matrix sample")
            prefix = "%s/api/data/%s/%s(%s)/%s" % (org_path, API_VERSION, eset, rid, qualified)
    else:
        non_binding = params
        prefix = "%s/api/data/%s/%s" % (org_path, API_VERSION, name)

    if op["Kind"] == "Function":
        if non_binding:
            sig = ",".join("%s=@%s" % (p["name"], p["name"]) for p in non_binding)
            query = "&".join("@%s=%s" % (p["name"],
                                         quote(json.dumps(placeholder_for(p["type"])), safe=""))
                             for p in non_binding)
            path = "%s(%s)?%s" % (prefix, sig, query)
            notes.append("placeholder parameter values must be replaced")
        else:
            path = "%s()" % prefix
        return "GET", path, None, notes

    body = {p["name"]: placeholder_for(p["type"]) for p in non_binding} or None
    if body:
        notes.append("placeholder body values must be replaced")
    return "POST", prefix, body, notes


def raw_http_request(method, path_and_query, host, body=None):
    lines = ["%s %s HTTP/1.1" % (method, path_and_query), "Host: %s" % host,
             "Accept: application/json"]
    if method in ("POST", "PATCH"):
        lines.append("Content-Type: application/json")
    lines += ["OData-MaxVersion: 4.0", "OData-Version: 4.0", ""]
    return "\n".join(lines) + (json.dumps(body, indent=2) if body is not None else "") + "\n"


# ===========================================================================
# Shared plumbing for the standalone dv_*.py scripts
# ===========================================================================

DEFAULT_OUT_DIR = "dv_output"

# Dataverse puts the missing privilege in the 403 message, e.g. "Principal user
# (Id=..., type=8, roleCount=1, privilegeCount=...) is missing prvReadcontoso_x
# privilege (Id=...) on OTC=10325". Extracting it tells the tester exactly which
# privilege would open the table, without any extra request.
MISSING_PRIV_RE = re.compile(r"missing\s+(prv\w+)\s+privilege", re.I)
UNKNOWN_PROPERTY_RE = re.compile(r"Could not find a property named '([^']+)'", re.I)
GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

PRIVILEGE_DEPTH_BY_MASK = {1: "Basic", 2: "Local", 4: "Deep", 8: "Global"}
DEPTH_RANK = {"Basic": 1, "User": 1, "Local": 2, "BusinessUnit": 2, "Deep": 3,
              "ParentChildBusinessUnits": 3, "Global": 4, "Organization": 4}


class Ctx(object):
    """Everything a script needs about the run: arguments, client, paths."""

    def __init__(self, args, http, base_url, out_dir, allowed_hosts):
        self.args = args
        self.http = http
        self.base_url = base_url
        self.out_dir = out_dir
        self.allowed_hosts = allowed_hosts
        self.started = datetime.now(timezone.utc)

    def path(self, *parts):
        """Absolute output path; creates intermediate directories."""
        p = os.path.join(self.out_dir, *parts)
        d = os.path.dirname(p)
        if d:
            os.makedirs(d, exist_ok=True)
        return p

    def api(self, path):
        return api(self.base_url, path)


def add_common_args(ap, default_out=DEFAULT_OUT_DIR):
    """Target, authentication and network options, identical in every script."""
    t = ap.add_argument_group("target")
    t.add_argument("--base-url", required=True, help="e.g. https://host/OrgName")
    t.add_argument("--out-dir", default=default_out,
                   help="Output directory, shared by all dv_*.py scripts (default: %s)"
                        % default_out)
    t.add_argument("--allowed-hosts", metavar="HOST1,HOST2",
                   help="Hard-pin the engagement scope; defaults to the --base-url host")

    a = ap.add_argument_group("authentication (choose one)")
    a.add_argument("--token", help="OAuth2 Bearer token (Entra ID / online)")
    a.add_argument("--username", help="NTLM username")
    a.add_argument("--password", help="NTLM password")
    a.add_argument("--domain", help="NTLM domain")
    a.add_argument("--cookie", help="Raw Cookie header from an authenticated web session")
    a.add_argument("--cookie-file", help="File containing the raw Cookie header value")

    n = ap.add_argument_group("network")
    n.add_argument("--proxy", help="Proxy, e.g. 127.0.0.1:8080")
    n.add_argument("--verify-ssl", action="store_true",
                   help="Enable TLS verification (off by default for intercepting proxies)")
    n.add_argument("--header", action="append", default=[], metavar="'Name: Value'",
                   help="Extra header on every request (repeatable)")
    n.add_argument("--delay", type=float, default=0.0, metavar="SECONDS",
                   help="Delay before each request (default: 0)")
    n.add_argument("--max-retries", type=int, default=3, metavar="N",
                   help="Retries for HTTP 429 service protection limits (default: 3)")
    n.add_argument("--verbose", action="store_true", help="Verbose request diagnostics")

    r = ap.add_argument_group("reporting")
    r.add_argument("--html", action="store_true",
                   help="Also write a self-contained HTML report for this module into "
                        "--out-dir, cross-linked with the other modules' pages")
    r.add_argument("--no-index", action="store_true",
                   help="With --html, do not refresh index.html")
    return ap


def setup(args, title):
    """Builds the authenticated GET-only client and prints the run header."""
    cookie_string = args.cookie
    if args.cookie_file:
        with open(args.cookie_file) as f:
            cookie_string = f.read().strip()
    if sum(bool(x) for x in (args.token, args.username, cookie_string)) > 1:
        print("[!] Use only ONE authentication mode: --token, --username/--password, "
              "or --cookie/--cookie-file.", file=sys.stderr)
        sys.exit(1)

    base_url = args.base_url.rstrip("/")
    out_dir = args.out_dir
    os.makedirs(out_dir, exist_ok=True)

    extra_headers = {}
    for h in args.header:
        if ":" not in h:
            print("[!] Ignoring malformed --header: %s" % h, file=sys.stderr)
            continue
        name, value = h.split(":", 1)
        extra_headers[name.strip()] = value.strip()

    if args.allowed_hosts:
        allowed_hosts = [h.strip() for h in args.allowed_hosts.split(",") if h.strip()]
    else:
        allowed_hosts = [urlparse(base_url).netloc.split(":")[0]]

    session = build_session(args.proxy, args.verify_ssl, args.username, args.password,
                            args.domain, cookie_string)
    http = Http(session, token=args.token, extra_headers=extra_headers,
                allowed_hosts=allowed_hosts, max_retries=args.max_retries,
                delay=args.delay, verbose=args.verbose)

    print("=" * 78)
    print("%s  --  READ-ONLY (GET requests only)" % title)
    print("=" * 78)
    print("[*] Target      : %s" % base_url)
    print("[*] Output      : %s/" % out_dir)
    print("[*] Scope fence : %s" % ", ".join(allowed_hosts))
    if args.proxy:
        print("[*] Proxy       : %s" % args.proxy)
    if args.token:
        print("[*] Auth        : Bearer token")
    elif args.username:
        print("[*] Auth        : NTLM as %s%s"
              % ((args.domain + "\\") if args.domain else "", args.username))
    elif cookie_string:
        print("[*] Auth        : cookie replay (%d cookie(s))"
              % len(parse_cookie_string(cookie_string)))
    else:
        print("[*] Auth        : none set (proxy auto-auth or anonymous)")
    return Ctx(args, http, base_url, out_dir, allowed_hosts)


def finish(ctx, script_name):
    """Writes this script's request log and prints the closing line."""
    log = ctx.http.log
    write_json(log, ctx.path("request_log_%s.json" % script_name))
    write_csv([{"ts": e.get("ts"), "status": e.get("status"), "elapsed": e.get("elapsed"),
                "bytes": e.get("bytes"), "url": e.get("url"), "error": e.get("error")}
               for e in log],
              ctx.path("request_log_%s.csv" % script_name),
              ["ts", "status", "elapsed", "bytes", "url", "error"])
    elapsed = (datetime.now(timezone.utc) - ctx.started).total_seconds()
    took = ("%d min %d sec" % (elapsed // 60, elapsed % 60)) if elapsed >= 60 \
        else "%d sec" % elapsed
    if ctx.http.throttled:
        print("[!] %d request(s) stayed throttled (429) after retries -- those results are "
              "INCONCLUSIVE, not denials. Re-run with a larger --delay." % len(ctx.http.throttled))
    print("[*] Done. %d request(s) in %s. Output in %s/"
          % (ctx.http.request_count, took, ctx.out_dir))


# ---------------------------------------------------------------------------
# Response interpretation
# ---------------------------------------------------------------------------

def error_message(res):
    body = res.get("body")
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict) and err.get("message"):
            return str(err["message"])
    if res.get("error"):
        return str(res["error"])
    text = res.get("text")
    return (text or "")[:300]


def missing_privilege(res):
    m = MISSING_PRIV_RE.search(error_message(res) or "")
    return m.group(1) if m else ""


def access_state(res):
    """
    One word for what a GET established. THROTTLED and ERROR are deliberately
    distinct from DENIED: neither is evidence that access is refused.

    UNSUPPORTED is distinct from both. Some tables cannot be queried as a
    collection at all -- the platform answers "The 'RetrieveMultiple' method
    does not support entities of type 'x'", or the set is not valid for a read.
    That is a definitive answer about the table, not a failure to determine
    access, so reporting it as ERROR would inflate the coverage gaps with rows
    that are not gaps. There is nothing to retry and nothing to follow up.
    """
    if res.get("error"):
        return "ERROR"
    if res.get("throttled"):
        return "THROTTLED"
    s = res.get("status")
    if s == 200:
        return "ACCESSIBLE"
    if s in (401, 403):
        return "DENIED"
    if s == 404:
        return "NOT_FOUND"
    if s == 400 and not_queryable(res):
        return "UNSUPPORTED"
    return "ERROR"


# The platform's own wording when a table has no collection-level read. The
# message is matched rather than the status, because a 400 otherwise means a
# malformed request -- which IS worth reporting as an error.
NOT_QUERYABLE_RE = re.compile(
    r"RetrieveMultiple.{0,40}?does not support entities of type"
    r"|does not support entities of type"
    r"|is not valid for (?:read|retrieve)"
    r"|cannot be used in a query"
    r"|no attributes.{0,30}valid for read",
    re.I | re.S)


def not_queryable(res):
    """True when the response says this table has no collection-level read."""
    return bool(NOT_QUERYABLE_RE.search(error_message(res) or ""))


def unsupported_reason(res):
    """
    A short, stable reason for an UNSUPPORTED table, rather than a truncated
    copy of the platform's sentence. The full text stays in the JSON output.
    """
    msg = error_message(res) or ""
    m = re.search(r"does not support entities of type '?([A-Za-z0-9_]+)", msg, re.I)
    if m:
        return "RetrieveMultiple not supported for this table type"
    if re.search(r"is not valid for (?:read|retrieve)", msg, re.I):
        return "table is not valid for read"
    if re.search(r"cannot be used in a query", msg, re.I):
        return "table cannot be used in a query"
    return "no collection-level read for this table"


def get_with_select(http, base_url, path, fields, query="", collection=True,
                    max_pages=10, timeout=90):
    """
    GET with $select, dropping any column the server says does not exist and
    retrying. Columns vary between on-premises versions and online, and one
    unknown name in a $select fails the whole request with a 400 -- which would
    otherwise be indistinguishable from a real error.
    Returns (response, fields_actually_used).
    """
    fields = list(fields)
    res = None
    for _ in range(len(fields) + 1):
        q = "$select=%s" % ",".join(fields)
        if query:
            q += "&" + query
        url = api(base_url, "%s?%s" % (path, q))
        res = http.get_all(url, max_pages=max_pages, timeout=timeout) if collection \
            else http.get(url, timeout=timeout)
        if res["status"] == 400:
            m = UNKNOWN_PROPERTY_RE.search(error_message(res))
            if m and m.group(1) in fields and len(fields) > 1:
                fields.remove(m.group(1))
                continue
        break
    return res, fields


def odata_or(field, values, quoted=True):
    parts = ["%s eq %s" % (field, ("'%s'" % v) if quoted else v) for v in values]
    return quote(" or ".join(parts), safe="'_")


def safe_filename(name, default="unnamed"):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "")).strip("._")
    return (s or default)[:120]


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def cell(value, limit=None):
    """CSV-friendly rendering: structures as JSON, optional length cap."""
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, default=str, ensure_ascii=False)
    value = str(value)
    if limit and len(value) > limit:
        return value[:limit] + "...[truncated %d chars]" % (len(value) - limit)
    return value


# ---------------------------------------------------------------------------
# Entity metadata
# ---------------------------------------------------------------------------

ENTITY_FIELDS = ["LogicalName", "DisplayName", "IsCustomEntity", "EntitySetName",
                 "ObjectTypeCode", "IsAuditEnabled", "PrimaryIdAttribute",
                 "PrimaryNameAttribute"]


def managed_bool(v):
    """IsAuditEnabled and friends come back as {"Value": bool, ...}."""
    if isinstance(v, dict):
        return v.get("Value")
    return v


def fetch_entity_definitions(http, base_url):
    """
    Returns (response, rows). Rows carry the methodology's columns plus the
    primary id/name attributes, which the dump script needs for record ids.
    """
    res, _ = get_with_select(http, base_url, "EntityDefinitions", ENTITY_FIELDS,
                             collection=False, timeout=180)
    rows = []
    if res["status"] == 200 and isinstance(res["body"], dict):
        for e in res["body"].get("value", []) or []:
            rows.append({
                "LogicalName": e.get("LogicalName", ""),
                "DisplayName": display_name_text(e.get("DisplayName")) or "",
                "IsCustomEntity": e.get("IsCustomEntity"),
                "EntitySetName": e.get("EntitySetName") or "",
                "ObjectTypeCode": e.get("ObjectTypeCode"),
                "IsAuditEnabled": managed_bool(e.get("IsAuditEnabled")),
                "PrimaryIdAttribute": e.get("PrimaryIdAttribute") or "",
                "PrimaryNameAttribute": e.get("PrimaryNameAttribute") or "",
            })
    rows.sort(key=lambda r: r["LogicalName"])
    return res, rows


def fetch_service_document_sets(http, base_url):
    """EntitySet names from the service document; needs no metadata privilege."""
    res = http.get(api(base_url, ""))
    if res["status"] == 200 and isinstance(res["body"], dict):
        return [v.get("name") or v.get("url") for v in res["body"].get("value", []) or []
                if v.get("kind", "EntitySet") == "EntitySet"]
    return []


# ---------------------------------------------------------------------------
# Identity and effective privileges
# ---------------------------------------------------------------------------

def resolve_identity(http, base_url, verbose=True):
    """
    WhoAmI, the user record, and every role that applies: directly assigned AND
    inherited through team membership. An assessment that reads only the direct
    assignment understates the identity's reach.
    """
    ident = {"UserId": None, "Roles": [], "Teams": []}
    res = http.get(api(base_url, "WhoAmI()"))
    if res["status"] != 200 or not isinstance(res["body"], dict):
        ident["error"] = "WhoAmI: %s" % status_word(res)
        if verbose:
            print("    WhoAmI: %s" % status_word(res))
        return ident
    body = res["body"]
    ident.update({"UserId": body.get("UserId"), "BusinessUnitId": body.get("BusinessUnitId"),
                  "OrganizationId": body.get("OrganizationId")})
    uid = ident["UserId"]

    u, _ = get_with_select(http, base_url, "systemusers(%s)" % uid,
                           ["fullname", "domainname", "internalemailaddress",
                            "azureactivedirectoryobjectid", "accessmode", "isdisabled"],
                           collection=False)
    if u["status"] == 200 and isinstance(u["body"], dict):
        ident.update({"FullName": u["body"].get("fullname"),
                      "DomainName": u["body"].get("domainname"),
                      "Email": u["body"].get("internalemailaddress"),
                      "AadObjectId": u["body"].get("azureactivedirectoryobjectid"),
                      "AccessMode": u["body"].get("accessmode")})

    r = http.get_all(api(base_url, "systemusers(%s)/systemuserroles_association"
                                   "?$select=name,roleid" % uid))
    ident["DirectRolesReadable"] = r["status"] == 200
    for row in r.get("rows", []):
        if row.get("roleid"):
            ident["Roles"].append({"name": row.get("name"), "roleid": row["roleid"],
                                   "via": "direct"})

    t = http.get_all(api(base_url, "systemusers(%s)/teammembership_association"
                                   "?$select=teamid,name" % uid), max_pages=3)
    ident["TeamsReadable"] = t["status"] == 200
    for team in t.get("rows", []):
        tid = team.get("teamid")
        if not tid:
            continue
        ident["Teams"].append({"teamid": tid, "name": team.get("name")})
        tr = http.get_all(api(base_url, "teams(%s)/teamroles_association?$select=roleid,name"
                              % tid), max_pages=2)
        for row in tr.get("rows", []):
            if row.get("roleid") and row["roleid"] not in [x["roleid"] for x in ident["Roles"]]:
                ident["Roles"].append({"name": row.get("name"), "roleid": row["roleid"],
                                       "via": "team %s" % (team.get("name") or tid)})
    if verbose:
        print("    Identity : %s (%s)  UserId=%s"
              % (ident.get("FullName") or "?", ident.get("DomainName") or ident.get("Email")
                 or "?", uid))
        print("    Roles    : %s" % (", ".join("%s [%s]" % (x["name"], x["via"])
                                               for x in ident["Roles"]) or "(none readable)"))
    return ident


def _merge_priv(out, name, depth):
    if not name:
        return
    if name not in out or DEPTH_RANK.get(depth, 0) > DEPTH_RANK.get(out[name], 0):
        out[name] = depth


def resolve_privileges(http, base_url, identity, verbose=True):
    """
    The privilege set the tested identity actually holds, as {name: depth}.

    Tries the cheapest authoritative source first. RetrieveUserPrivileges and
    RetrieveTeamPrivileges are computed by the platform and are normally
    callable by a user for themselves, so they work even when the roleprivileges
    table -- the source the privilege model would otherwise need -- is denied.

    Returns (privileges or None, method, note). None means UNDETERMINED: callers
    must not read it as "holds nothing".
    """
    uid = (identity or {}).get("UserId")
    if not uid:
        return None, "none", "WhoAmI did not return a UserId"

    privs = {}
    names_missing = []
    method = None

    res = http.get(api(base_url, "systemusers(%s)/Microsoft.Dynamics.CRM.RetrieveUserPrivileges()"
                       % uid), timeout=90)
    if res["status"] == 200 and isinstance(res["body"], dict):
        method = "RetrieveUserPrivileges"
        for rp in res["body"].get("RolePrivileges", []) or []:
            if rp.get("PrivilegeName"):
                _merge_priv(privs, rp["PrivilegeName"], rp.get("Depth"))
            elif rp.get("PrivilegeId"):
                names_missing.append((rp["PrivilegeId"], rp.get("Depth")))
        for team in identity.get("Teams") or []:
            tr = http.get(api(base_url, "teams(%s)/Microsoft.Dynamics.CRM.RetrieveTeamPrivileges()"
                              % team["teamid"]), timeout=60)
            if tr["status"] == 200 and isinstance(tr["body"], dict):
                method = "RetrieveUserPrivileges + RetrieveTeamPrivileges"
                for rp in tr["body"].get("RolePrivileges", []) or []:
                    if rp.get("PrivilegeName"):
                        _merge_priv(privs, rp["PrivilegeName"], rp.get("Depth"))
                    elif rp.get("PrivilegeId"):
                        names_missing.append((rp["PrivilegeId"], rp.get("Depth")))
    else:
        role_ids = [r["roleid"] for r in identity.get("Roles") or []]
        if not role_ids:
            return None, "none", ("RetrieveUserPrivileges returned %s and no roles were readable"
                                  % status_word(res))
        rp = http.get_all(api(base_url, "roleprivileges?$select=_privilegeid_value,"
                                        "privilegedepthmask&$filter=%s"
                              % odata_or("_roleid_value", role_ids[:40], quoted=False)),
                          max_pages=10)
        if rp["status"] != 200:
            return None, "none", ("RetrieveUserPrivileges returned %s and roleprivileges returned "
                                  "%s" % (status_word(res), status_word(rp)))
        method = "roleprivileges"
        for row in rp.get("rows", []):
            names_missing.append((row.get("_privilegeid_value"),
                                  PRIVILEGE_DEPTH_BY_MASK.get(row.get("privilegedepthmask"), "")))

    unresolved = 0
    if names_missing:
        pv = http.get_all(api(base_url, "privileges?$select=name,privilegeid"), max_pages=10)
        by_id = {p.get("privilegeid"): p.get("name") for p in pv.get("rows", [])}
        for pid, depth in names_missing:
            if by_id.get(pid):
                _merge_priv(privs, by_id[pid], depth)
            else:
                unresolved += 1

    note = "%d privilege(s) via %s" % (len(privs), method)
    if unresolved:
        note += "; %d privilege id(s) could not be resolved to a name" % unresolved
    if verbose:
        print("    Privileges: %s" % note)
    return privs, method, note


def holds(privs, name):
    """Case-insensitive membership; privilege names differ in case across versions."""
    if privs is None or not name:
        return None
    lname = name.lower()
    return any(p.lower() == lname for p in privs)


def emit_report(ctx, build):
    """
    Writes this module's HTML page when --html was passed, then refreshes the
    index so it links whatever pages now exist.

    `build` is a callable taking (ctx, Report) that fills the page in. Importing
    dvreport lazily keeps the HTML layer out of a plain CSV run.
    """
    if not getattr(ctx.args, "html", False):
        return None
    try:
        import dvreport
    except ImportError as e:
        print("[!] --html requested but dvreport.py could not be imported: %s" % e)
        return None

    rep = dvreport.Report(ctx, *build.title_args)
    build(ctx, rep)
    path = rep.write()
    print("[*] HTML report: %s" % path)
    if not getattr(ctx.args, "no_index", False):
        identity = None
        data = load_json_if_exists(ctx.path("identity.json")) or {}
        ident = data.get("identity") if isinstance(data, dict) else None
        if isinstance(ident, dict):
            identity = "%s (%s)" % (ident.get("FullName") or "?",
                                    ident.get("DomainName") or ident.get("Email") or "?")
        index = dvreport.write_index(ctx.out_dir, base_url=ctx.base_url, identity=identity,
                                     highlights=getattr(ctx, "highlights", []))
        print("[*] Overview   : %s" % index)
    return path


def report_page(title, script, subtitle=""):
    """
    Marks a function as the page builder for a module, carrying the Report's
    constructor arguments with it so each script declares its page once.
    """
    def decorate(fn):
        fn.title_args = (title, script, subtitle)
        return fn
    return decorate
