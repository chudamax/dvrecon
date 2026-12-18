"""
Shared HTML reporting for the Dataverse assessment toolkit.

Holds the one copy of the report stylesheet and the generic HTML helpers, used
by both dataverse_recon.py (the single all-in-one report) and every dv_*.py
script (one self-contained page each).

A per-module page is built with Report:

    rep = Report(ctx, "Entity inventory", script="entities",
                 subtitle="What exists, and what this identity can read")
    rep.meta("Tables", len(rows))
    rep.kpi("Readable", n, tone="CRITICAL")
    rep.callout("CRITICAL", "3 critical tables are readable", "...")
    rep.section("Access matrix", rep.table(rows, COLUMNS), count="%d tables" % len(rows))
    rep.limits("Column metadata was capped at 60 tables.")
    path = rep.write()

Every page is self-contained: no external CSS, fonts or scripts, so it opens
from disk and survives being e-mailed as a single file. write_index() builds the
landing page that links whichever pages exist in an output directory.
"""

import html
import json
import os
from datetime import datetime, timezone

# Severity vocabulary is shared with the check catalogue so a colour means the
# same thing in a per-module page and in the full report.
from dvchecks import SEVERITY_ORDER, SEVERITY_RANK

REPORT_CSS = r"""
:root{
  --bg:#eef1f5; --surface:#fff; --surface-2:#f7f9fc; --surface-3:#eef2f7;
  --border:#d8dee6; --border-strong:#bcc5d0;
  --text:#11161c; --text-2:#3d4854; --muted:#68727e;
  --accent:#1f4e79; --accent-soft:#e8eff6;
  --crit:#a01212; --crit-bg:#fdeaea; --crit-br:#f0b4b4;
  --high:#b24405; --high-bg:#fef0e7; --high-br:#f3c3a3;
  --med:#8a6100;  --med-bg:#fdf6e3;  --med-br:#ecd79a;
  --low:#1d4ed8;  --low-bg:#edf2ff;  --low-br:#bdccf5;
  --info:#44515f; --info-bg:#f0f3f7; --info-br:#ccd5e0;
  --pass:#15803d; --pass-bg:#ebfaf0; --pass-br:#aee0bf;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#0d1117; --surface:#151b23; --surface-2:#1b222c; --surface-3:#222b36;
    --border:#2b333d; --border-strong:#3a444f;
    --text:#e8ecf1; --text-2:#c2cad4; --muted:#8b96a3;
    --accent:#6ea8da; --accent-soft:#17283a;
    --crit:#ff8080; --crit-bg:#2a1414; --crit-br:#5e2525;
    --high:#ffab70; --high-bg:#2a1b10; --high-br:#5e3a1d;
    --med:#e8c35c;  --med-bg:#262013;  --med-br:#564624;
    --low:#8fb3ff;  --low-bg:#141c2e;  --low-br:#2a3a5e;
    --info:#9aa6b4; --info-bg:#1a202a; --info-br:#333d49;
    --pass:#5fd38a; --pass-bg:#122018; --pass-br:#24472f;
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0; background:var(--bg); color:var(--text); font-family:var(--sans);
  font-size:15px; line-height:1.6; -webkit-font-smoothing:antialiased;
  overflow-x:hidden;
}
.wrap{max-width:1180px; margin:0 auto; padding:0 24px 80px}
section[id]{scroll-margin-top:68px}
.finding{scroll-margin-top:68px}

/* ---------- masthead ---------- */
.masthead{
  background:var(--accent); color:#fff; padding:30px 0 26px; margin-bottom:26px;
  border-bottom:4px solid rgba(0,0,0,.18);
}
@media (prefers-color-scheme:dark){ .masthead{background:#11243a} }
.masthead .wrap{padding-bottom:0}
.masthead .eyebrow{
  text-transform:uppercase; letter-spacing:.14em; font-size:.7rem; font-weight:700;
  opacity:.82; margin-bottom:8px;
}
.masthead h1{margin:0 0 6px; font-size:1.72rem; font-weight:650; letter-spacing:-.01em}
.masthead .sub{opacity:.88; font-size:.93rem}
.masthead .tools{margin-top:18px; display:flex; gap:8px; flex-wrap:wrap}
.btn{
  background:rgba(255,255,255,.14); color:#fff; border:1px solid rgba(255,255,255,.3);
  border-radius:6px; padding:6px 13px; font-size:.8rem; font-family:inherit;
  cursor:pointer; font-weight:550;
}
.btn:hover{background:rgba(255,255,255,.24)}

/* ---------- generic panel ---------- */
.panel{
  background:var(--surface); border:1px solid var(--border); border-radius:10px;
  margin-bottom:20px; overflow:hidden;
}
.panel > h2, .panel-head{
  margin:0; padding:14px 20px; font-size:1.02rem; font-weight:650;
  border-bottom:1px solid var(--border); background:var(--surface-2);
  display:flex; align-items:center; gap:10px; justify-content:space-between;
}
.panel-body{padding:18px 20px}
.panel-body > :first-child{margin-top:0}
.panel-body > :last-child{margin-bottom:0}

/* ---------- metadata grid ---------- */
.metagrid{
  display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:1px;
  background:var(--border);
}
.metagrid div{background:var(--surface); padding:12px 16px}
.metagrid dt{
  font-size:.68rem; text-transform:uppercase; letter-spacing:.09em; color:var(--muted);
  font-weight:700; margin:0 0 3px;
}
.metagrid dd{margin:0; font-size:.9rem; word-break:break-word; font-weight:500}
.metagrid dd.mono{font-family:var(--mono); font-size:.82rem}

/* ---------- risk posture ---------- */
.posture{
  display:flex; gap:20px; align-items:flex-start; padding:20px;
  border-left:6px solid var(--info); background:var(--info-bg);
}
.posture.p-CRITICAL{border-left-color:var(--crit); background:var(--crit-bg)}
.posture.p-HIGH{border-left-color:var(--high); background:var(--high-bg)}
.posture.p-MEDIUM{border-left-color:var(--med); background:var(--med-bg)}
.posture.p-LOW{border-left-color:var(--low); background:var(--low-bg)}
.posture.p-MINIMAL{border-left-color:var(--pass); background:var(--pass-bg)}
.posture-rating{flex:0 0 150px; text-align:center}
.posture-rating .word{font-size:1.5rem; font-weight:750; letter-spacing:-.01em; line-height:1.2}
.posture.p-CRITICAL .word{color:var(--crit)} .posture.p-HIGH .word{color:var(--high)}
.posture.p-MEDIUM .word{color:var(--med)} .posture.p-LOW .word{color:var(--low)}
.posture.p-MINIMAL .word{color:var(--pass)}
.posture-rating .cap{
  font-size:.64rem; text-transform:uppercase; letter-spacing:.11em;
  color:var(--muted); font-weight:700; margin-bottom:4px;
}
.posture-text{flex:1; font-size:.95rem; color:var(--text-2)}
.posture-text p{margin:0 0 10px} .posture-text p:last-child{margin:0}

/* ---------- KPI cards ---------- */
.kpis{display:grid; grid-template-columns:repeat(auto-fit,minmax(118px,1fr)); gap:1px; background:var(--border)}
.kpi{background:var(--surface); padding:14px 16px; text-align:left}
.kpi .n{font-size:1.55rem; font-weight:700; line-height:1.1; letter-spacing:-.02em}
.kpi .l{font-size:.71rem; color:var(--muted); text-transform:uppercase; letter-spacing:.07em;
        font-weight:650; margin-top:3px}
.kpi.k-CRITICAL .n{color:var(--crit)} .kpi.k-HIGH .n{color:var(--high)}
.kpi.k-MEDIUM .n{color:var(--med)} .kpi.k-LOW .n{color:var(--low)}
.kpi.k-INFO .n{color:var(--info)} .kpi.k-PASS .n{color:var(--pass)}
.kpi.zero .n{color:var(--muted); opacity:.45}

/* ---------- severity bar ---------- */
.sevbar{display:flex; height:22px; border-radius:5px; overflow:hidden; margin:4px 0 14px;
        border:1px solid var(--border)}
.sevbar span{display:block; font-size:.68rem; color:#fff; text-align:center; line-height:22px;
             font-weight:650}
.sb-CRITICAL{background:#a01212} .sb-HIGH{background:#c75a10} .sb-MEDIUM{background:#b08400}
.sb-LOW{background:#2f5fd0} .sb-INFO{background:#6b7784} .sb-PASS{background:#1a8445}
.sevlegend{display:flex; flex-wrap:wrap; gap:14px; font-size:.78rem; color:var(--muted)}
.sevlegend i{display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:5px}

/* ---------- nav ---------- */
nav.toc{
  position:sticky; top:0; z-index:20; background:var(--surface);
  border:1px solid var(--border); border-radius:10px; margin-bottom:20px;
  padding:9px 14px; display:flex; gap:4px; flex-wrap:wrap; align-items:center;
  box-shadow:0 1px 3px rgba(0,0,0,.05);
}
nav.toc a{
  color:var(--text-2); text-decoration:none; font-size:.82rem; padding:5px 10px;
  border-radius:5px; font-weight:550;
}
nav.toc a:hover{background:var(--surface-3); color:var(--text)}

/* ---------- controls ---------- */
.controls{display:flex; gap:8px; flex-wrap:wrap; align-items:center; padding:12px 20px;
          border-bottom:1px solid var(--border); background:var(--surface-2)}
.controls input[type=search]{
  flex:1; min-width:190px; padding:7px 11px; border:1px solid var(--border-strong);
  border-radius:6px; background:var(--surface); color:var(--text); font-family:inherit;
  font-size:.85rem;
}
.chip{
  border:1px solid var(--border-strong); background:var(--surface); color:var(--text-2);
  border-radius:20px; padding:5px 13px; font-size:.78rem; cursor:pointer; font-family:inherit;
  font-weight:600;
}
.chip[aria-pressed=true]{background:var(--accent); color:#fff; border-color:var(--accent)}

/* ---------- findings ---------- */
.finding{
  border:1px solid var(--border); border-left:5px solid var(--info);
  border-radius:9px; margin-bottom:14px; background:var(--surface); overflow:hidden;
}
.finding.s-CRITICAL{border-left-color:var(--crit)}
.finding.s-HIGH{border-left-color:var(--high)}
.finding.s-MEDIUM{border-left-color:var(--med)}
.finding.s-LOW{border-left-color:var(--low)}
.finding.s-INFO{border-left-color:var(--info)}
.finding > summary{
  cursor:pointer; padding:14px 18px; list-style:none; display:flex; gap:12px;
  align-items:flex-start; background:var(--surface-2);
}
.finding > summary::-webkit-details-marker{display:none}
.finding > summary:hover{background:var(--surface-3)}
.finding[open] > summary{border-bottom:1px solid var(--border)}
.f-marker{flex:0 0 auto; font-family:var(--mono); font-size:.74rem; color:var(--muted);
          padding-top:3px; min-width:72px; font-weight:600}
.f-title{flex:1; min-width:0; overflow-wrap:anywhere}
.f-title .t{font-weight:650; font-size:.98rem; display:block; margin-bottom:5px}
.f-tags{display:flex; gap:6px; flex-wrap:wrap; align-items:center}
.pill{
  font-size:.67rem; font-weight:750; letter-spacing:.05em; text-transform:uppercase;
  padding:2px 9px; border-radius:11px; border:1px solid transparent; white-space:nowrap;
}
.p-sev-CRITICAL{color:var(--crit); background:var(--crit-bg); border-color:var(--crit-br)}
.p-sev-HIGH{color:var(--high); background:var(--high-bg); border-color:var(--high-br)}
.p-sev-MEDIUM{color:var(--med); background:var(--med-bg); border-color:var(--med-br)}
.p-sev-LOW{color:var(--low); background:var(--low-bg); border-color:var(--low-br)}
.p-sev-INFO{color:var(--info); background:var(--info-bg); border-color:var(--info-br)}
.p-st-PASS{color:var(--pass); background:var(--pass-bg); border-color:var(--pass-br)}
.p-st-OPEN{color:var(--crit); background:var(--crit-bg); border-color:var(--crit-br)}
.p-st-SKIPPED,.p-st-ERROR,.p-st-THROTTLED,.p-st-INFO{
  color:var(--info); background:var(--info-bg); border-color:var(--info-br)}
.tag{font-size:.72rem; color:var(--muted); background:var(--surface-3);
     border:1px solid var(--border); border-radius:4px; padding:1px 7px; font-weight:550}
.f-body{padding:16px 18px 18px}
.lede{font-size:.95rem; color:var(--text); margin:0 0 16px; padding:12px 14px;
      background:var(--accent-soft); border-radius:7px; border:1px solid var(--border)}
.kv{display:grid; grid-template-columns:168px 1fr; gap:0; border-top:1px solid var(--border)}
.kv > dt{
  padding:11px 14px 11px 0; font-size:.72rem; text-transform:uppercase; letter-spacing:.07em;
  color:var(--muted); font-weight:750; border-bottom:1px solid var(--border);
}
.kv > dd{padding:11px 0 11px 4px; margin:0; font-size:.9rem; color:var(--text-2);
         border-bottom:1px solid var(--border); min-width:0; overflow-wrap:anywhere}
.kv > dd:last-child, .kv > dt:last-of-type{border-bottom:none}
@media (max-width:720px){
  .kv{grid-template-columns:1fr}
  .kv > dt{border-bottom:none; padding-bottom:2px}
  .kv > dd{padding-left:0}
}
ul.affected{margin:6px 0 0; padding-left:18px; columns:2; column-gap:26px; font-size:.84rem;
            font-family:var(--mono)}
@media (max-width:720px){ ul.affected{columns:1} }
ul.affected li{margin-bottom:2px; break-inside:avoid; overflow-wrap:anywhere;
               word-break:break-word}
.refs{margin:0; padding-left:18px; font-size:.86rem}
.refs a{color:var(--accent)}

/* ---------- evidence ---------- */
.ev{border:1px solid var(--border); border-radius:7px; margin:9px 0; overflow:hidden;
    background:var(--surface-2)}
.ev-head{padding:7px 12px; font-size:.76rem; color:var(--muted); border-bottom:1px solid var(--border);
         display:flex; gap:9px; align-items:center; flex-wrap:wrap; background:var(--surface-3)}
.ev-head .code{font-family:var(--mono); font-weight:700; color:var(--text-2)}
.ev pre{margin:0; padding:11px 12px; font-family:var(--mono); font-size:.76rem;
        overflow-x:auto; white-space:pre-wrap; word-break:break-word; color:var(--text-2);
        max-height:340px; overflow-y:auto}
.ev pre + pre{border-top:1px dashed var(--border)}

/* ---------- tables ---------- */
.tablewrap{overflow-x:auto; max-height:560px; overflow-y:auto}
.tablewrap.full{max-height:none; overflow-y:visible}
table{border-collapse:collapse; width:100%; font-size:.84rem}
thead th{
  position:sticky; top:0; background:var(--surface-3); color:var(--muted);
  text-align:left; font-size:.71rem; text-transform:uppercase; letter-spacing:.06em;
  padding:9px 12px; border-bottom:1px solid var(--border-strong); font-weight:750; z-index:1;
}
tbody td{padding:7px 12px; border-bottom:1px solid var(--border); white-space:nowrap;
         vertical-align:top}
tbody tr:nth-child(even){background:var(--surface-2)}
tbody tr:hover{background:var(--accent-soft)}
td.mono, .mono{font-family:var(--mono); font-size:.79rem}
td.wrap-cell{white-space:normal; min-width:240px; max-width:460px}
.empty{color:var(--muted); font-style:italic; padding:14px 0}

/* ---------- misc ---------- */
details.sub{border:1px solid var(--border); border-radius:8px; margin-bottom:12px;
            background:var(--surface)}
details.sub > summary{cursor:pointer; padding:11px 16px; font-weight:600; font-size:.92rem;
                      list-style:none; display:flex; justify-content:space-between; gap:10px;
                      background:var(--surface-2)}
details.sub > summary::-webkit-details-marker{display:none}
details.sub > summary::after{content:"▾"; color:var(--muted); font-size:.8rem}
details.sub[open] > summary::after{content:"▴"}
details.sub[open] > summary{border-bottom:1px solid var(--border)}
.count{color:var(--muted); font-size:.78rem; font-weight:500}
.note{font-size:.84rem; color:var(--muted); margin:0 0 12px}
footer.doc{margin-top:34px; padding-top:16px; border-top:1px solid var(--border);
           color:var(--muted); font-size:.8rem}
.scope-box{background:var(--surface-2); border:1px solid var(--border); border-radius:8px;
           padding:14px 16px; font-size:.87rem; color:var(--text-2)}
.scope-box strong{color:var(--text)}

/* ---------- print ---------- */
@media print{
  :root{--bg:#fff; --surface:#fff; --surface-2:#fff; --surface-3:#fff; --border:#999}
  body{font-size:10.5pt; background:#fff; color:#000}
  .masthead{background:#fff!important; color:#000; border-bottom:2px solid #000;
            padding:0 0 12px; margin-bottom:18px}
  .masthead .eyebrow{opacity:1} .masthead .tools, nav.toc, .controls{display:none!important}
  .wrap{max-width:none; padding:0}
  .panel, .finding, details.sub{break-inside:avoid; box-shadow:none}
  details{display:block!important}
  details > summary{list-style:none}
  details:not([open]) > *:not(summary){display:block!important}
  .tablewrap{max-height:none; overflow:visible}
  .ev pre{max-height:none; overflow:visible}
  a{color:#000; text-decoration:none}
  .finding{page-break-inside:avoid}
}
"""


def esc(x):
    return html.escape("" if x is None else str(x))


def html_table(rows, columns, wrap_columns=(), max_rows=500):
    if not rows:
        return "<p class='empty'>No data returned.</p>"
    head = "".join("<th>%s</th>" % esc(c) for c in columns)
    body = []
    for row in rows[:max_rows]:
        cells = []
        for c in columns:
            cls = " class='wrap-cell'" if c in wrap_columns else ""
            cells.append("<td%s>%s</td>" % (cls, esc(row.get(c, ""))))
        body.append("<tr>%s</tr>" % "".join(cells))
    extra = ""
    if len(rows) > max_rows:
        extra = ("<p class='note'>Showing the first %d of %d rows. The complete set is in the "
                 "accompanying CSV/JSON output.</p>" % (max_rows, len(rows)))
    return ("<div class='tablewrap'><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>"
            "</div>%s" % (head, "".join(body), extra))


def format_params(params):
    """Renders an operation's parameter list as 'name: Type' pairs. The parameter
    names and types are what a reviewer needs in order to reason about a custom
    Action's authorisation gate, so they belong in the table, not just a count."""
    if not params:
        return "(none)"
    out = []
    for p in params[:8]:
        t = (p.get("type") or "").replace("Microsoft.Dynamics.CRM.", "mscrm.")
        out.append("%s: %s" % (p.get("name") or "?", t))
    if len(params) > 8:
        out.append("... +%d more" % (len(params) - 8))
    return ", ".join(out)


def sub_section(title, count_label, body, open_by_default=False):
    return ("<details class='sub'%s><summary><span>%s</span>"
            "<span class='count'>%s</span></summary><div class='panel-body'>%s</div></details>"
            % (" open" if open_by_default else "", esc(title), esc(count_label), body))


def render_evidence(items):
    if not items:
        return ""
    out = []
    for ev in items:
        head = "<span class='code'>%s</span>" % esc(ev.get("request", ""))
        if ev.get("status") is not None:
            head += "<span class='tag'>HTTP %s</span>" % esc(ev["status"])
        note = ev.get("note")
        blocks = ""
        if note:
            blocks += "<pre>%s</pre>" % esc(note)
        if ev.get("data") is not None:
            data = ev["data"]
            if not isinstance(data, str):
                data = json.dumps(data, indent=2, default=str)
            if len(data) > 6000:
                data = data[:6000] + "\n... (truncated; full value in the JSON output)"
            blocks += "<pre>%s</pre>" % esc(data)
        out.append("<div class='ev'><div class='ev-head'>%s</div>%s</div>" % (head, blocks))
    return "".join(out)


# ---------------------------------------------------------------------------
# Supplementary styles for the per-module pages
# ---------------------------------------------------------------------------
# Appended to REPORT_CSS rather than merged into it, so the full report's
# stylesheet stays exactly as it was and these additions are easy to find.

MODULE_CSS = r"""
/* cross-links between the per-module pages */
.modnav{display:flex; gap:6px; flex-wrap:wrap; align-items:center; margin-bottom:20px}
.modnav a{
  color:var(--text-2); text-decoration:none; font-size:.8rem; padding:6px 12px;
  border:1px solid var(--border); border-radius:6px; background:var(--surface);
  font-weight:550;
}
.modnav a:hover{background:var(--surface-3); color:var(--text)}
.modnav a.here{background:var(--accent); color:#fff; border-color:var(--accent)}
.modnav a.absent{opacity:.42; pointer-events:none}
.modnav .lbl{
  font-size:.68rem; text-transform:uppercase; letter-spacing:.09em; color:var(--muted);
  font-weight:700; margin-right:4px;
}

/* access-state pills, the per-module equivalent of a check outcome */
.p-ac-ACCESSIBLE{color:var(--crit); background:var(--crit-bg); border-color:var(--crit-br)}
.p-ac-DENIED{color:var(--pass); background:var(--pass-bg); border-color:var(--pass-br)}
.p-ac-NOT_FOUND,.p-ac-NO_ENTITYSET,.p-ac-NOT_CHECKED,.p-ac-UNSUPPORTED{
  color:var(--info); background:var(--info-bg); border-color:var(--info-br)}
.p-ac-THROTTLED,.p-ac-ERROR{color:var(--med); background:var(--med-bg); border-color:var(--med-br)}
.p-ac-UNGATED{color:var(--crit); background:var(--crit-bg); border-color:var(--crit-br)}
.p-ac-CALLABLE{color:var(--high); background:var(--high-bg); border-color:var(--high-br)}
.p-ac-UNDETERMINED{color:var(--med); background:var(--med-bg); border-color:var(--med-br)}
.p-ac-yes{color:var(--crit); background:var(--crit-bg); border-color:var(--crit-br)}
.p-ac-no{color:var(--pass); background:var(--pass-bg); border-color:var(--pass-br)}

/* callouts: the one or two sentences that matter on this page */
.callout{
  border:1px solid var(--border); border-left:5px solid var(--info);
  background:var(--info-bg); border-radius:8px; padding:14px 16px; margin-bottom:14px;
}
.callout.c-CRITICAL{border-left-color:var(--crit); background:var(--crit-bg)}
.callout.c-HIGH{border-left-color:var(--high); background:var(--high-bg)}
.callout.c-MEDIUM{border-left-color:var(--med); background:var(--med-bg)}
.callout.c-LOW{border-left-color:var(--low); background:var(--low-bg)}
.callout.c-PASS{border-left-color:var(--pass); background:var(--pass-bg)}
.callout h3{margin:0 0 6px; font-size:.95rem; font-weight:700}
.callout.c-CRITICAL h3{color:var(--crit)} .callout.c-HIGH h3{color:var(--high)}
.callout.c-MEDIUM h3{color:var(--med)} .callout.c-LOW h3{color:var(--low)}
.callout.c-PASS h3{color:var(--pass)}
.callout p{margin:0 0 8px; font-size:.89rem; color:var(--text-2)}
.callout p:last-child{margin:0}
.callout ul{margin:6px 0 0; padding-left:20px; font-size:.86rem; color:var(--text-2)}
.callout li{margin-bottom:3px; overflow-wrap:anywhere}

/* index landing page */
.cards{display:grid; grid-template-columns:repeat(auto-fit,minmax(265px,1fr)); gap:14px}
.card{
  border:1px solid var(--border); border-radius:10px; background:var(--surface);
  padding:16px 18px; text-decoration:none; color:inherit; display:block;
}
.card:hover{border-color:var(--accent); background:var(--surface-2)}
.card h3{margin:0 0 6px; font-size:1rem; font-weight:650; color:var(--accent)}
.card p{margin:0; font-size:.84rem; color:var(--muted); line-height:1.5}
.card .phase{
  float:right; font-size:.66rem; text-transform:uppercase; letter-spacing:.08em;
  color:var(--muted); font-weight:700;
}
.card.missing{opacity:.5}
.card.missing h3{color:var(--muted)}
"""


# ---------------------------------------------------------------------------
# The per-module pages, in methodology order
# ---------------------------------------------------------------------------
# Each entry: script key -> (file name, nav label, one-line description, phase).
# write_index() and the cross-page nav both read this, so adding a script means
# editing one table.

PAGES = [
    ("identity",  "report_identity.html",  "Identity",
     "Who the tested identity is, every role that applies to it, the privileges "
     "those grant, the user directory, and whether impersonation is possible.", "Phase 2"),
    ("entities",  "report_entities.html",  "Tables",
     "Every table and whether this identity can read it, the privilege that would "
     "open each denied one, which columns look like credential storage, and what "
     "the readable rows actually hold.", "Phases 1 & 5"),
    ("misconfig", "report_misconfig.html", "Misconfiguration",
     "The low-hanging fruit: platform tables a business user should never be able "
     "to read, portal permissions, plug-in configuration and environment variables.",
     "Phase 3"),
    ("functions", "report_functions.html", "Functions",
     "Custom OData Functions: who can call each one, what implements it, and "
     "whether its compiled source was retrievable.", "Phases 2 & 4"),
    ("actions",   "report_actions.html",   "Actions",
     "Custom Actions, which change state and are never invoked. Reachability is "
     "derived from the privilege model alone.", "Phases 2 & 4"),
    ("bypass",    "report_bypass.html",    "Bypass",
     "What a denied read did not actually protect: relationship traversal, "
     "FetchXML, count inference and the field-security filter oracle.", "Phase 6"),
    ("sources",   "report_sources.html",   "Sources",
     "The client's own source code recovered to disk: assemblies, client-side "
     "script, report definitions and flow definitions.", "Phase 4"),
    ("reports",   "report_reports.html",   "Reports",
     "Every readable report: custom or stock, owner, where it is offered, and what "
     "this identity can run, change or delete.", "Phase 4"),
    ("assemblies_map", "report_assemblies_map.html", "Assembly map",
     "What each plug-in assembly implements, and how to run it: Custom API bindings, "
     "automatic triggers, workflow activities.", "Phase 4"),
    ("access",    "report_access.html",    "Table access",
     "Every role, user and team that can reach one table -- the reverse of the identity "
     "check: given a table, who else can touch it.", "Phase 2"),
    ("surface",   "report_surface.html",   "Surface",
     "Legacy endpoints, sibling organisations and the anonymous baseline.",
     "Phase 7"),
]
PAGE_BY_KEY = {key: (fname, label, desc, phase) for key, fname, label, desc, phase in PAGES}
INDEX_FILE = "index.html"


def page_shell(title, subtitle, eyebrow, body, out_dir=None, here=None,
               footer_note=""):
    """
    One self-contained HTML document. No external CSS, fonts or scripts, so the
    file opens from disk and survives being e-mailed on its own.
    """
    nav = module_nav(out_dir, here) if out_dir is not None else ""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>%s</title><style>%s%s</style></head><body>"
        "<header class='masthead'><div class='wrap'>"
        "<div class='eyebrow'>%s</div><h1>%s</h1><div class='sub'>%s</div>"
        "<div class='tools'><button class='btn' onclick='window.print()'>Print / PDF</button>"
        "<button class='btn' onclick=\"document.querySelectorAll('details').forEach("
        "d=>d.open=true)\">Expand all</button>"
        "<button class='btn' onclick=\"document.querySelectorAll('details').forEach("
        "d=>d.open=false)\">Collapse all</button></div>"
        "</div></header><div class='wrap'>%s%s"
        "<footer class='doc'><p>Generated %s by the Dataverse assessment toolkit. "
        "Every request behind this page was an HTTP GET; nothing was created, updated "
        "or deleted.%s</p></footer>"
        "</div>%s</body></html>"
        % (esc(title), REPORT_CSS, MODULE_CSS, esc(eyebrow), esc(title), esc(subtitle),
           nav, body, esc(generated),
           " " + esc(footer_note) if footer_note else "", TABLE_FILTER_JS))


# Filters any table that follows a search box, by substring across the whole row.
TABLE_FILTER_JS = """
<script>
document.querySelectorAll('[data-filter]').forEach(function(box){
  var wrap = document.getElementById(box.getAttribute('data-filter'));
  if(!wrap) return;
  box.addEventListener('input', function(){
    var q = box.value.toLowerCase();
    var shown = 0, total = 0;
    wrap.querySelectorAll('tbody tr').forEach(function(tr){
      total++;
      var hit = tr.textContent.toLowerCase().indexOf(q) !== -1;
      tr.style.display = hit ? '' : 'none';
      if(hit) shown++;
    });
    var out = document.getElementById(box.getAttribute('data-filter') + '-count');
    if(out) out.textContent = (q ? shown + ' of ' + total : total) + ' row(s)';
  });
});
</script>
"""


def module_nav(out_dir, here):
    """
    Links to the sibling pages. A page that was not generated is shown greyed
    out rather than omitted, so a reader can see which steps did not run -- the
    same reason the full report lists skipped checks instead of hiding them.
    """
    items = ["<span class='lbl'>Reports</span>",
             "<a href='%s'%s>Overview</a>"
             % (INDEX_FILE, " class='here'" if here == "index" else "")]
    for key, fname, label, _desc, _phase in PAGES:
        exists = out_dir is not None and os.path.isfile(os.path.join(out_dir, fname))
        cls = "here" if key == here else ("" if exists else "absent")
        title = "" if exists or key == here else " title='not generated in this run'"
        items.append("<a href='%s'%s%s>%s</a>"
                     % (fname, (" class='%s'" % cls) if cls else "", title, esc(label)))
    return "<nav class='modnav'>%s</nav>" % "".join(items)


def pill(value, kind="ac"):
    """A coloured pill for an access state, verdict or severity."""
    key = str(value or "").replace(" ", "_")
    return "<span class='pill p-%s-%s'>%s</span>" % (kind, esc(key), esc(value))


def pill_table(rows, columns, pill_columns=(), wrap_columns=(), max_rows=500,
               table_id=None):
    """
    html_table, with chosen columns rendered as coloured pills. Access state and
    verdict are what a reader scans for, so they should be visible at a glance
    rather than read as text.
    """
    if not rows:
        return "<p class='empty'>No data returned.</p>"
    head = "".join("<th>%s</th>" % esc(c) for c in columns)
    body = []
    for row in rows[:max_rows]:
        cells = []
        for c in columns:
            raw = row.get(c, "")
            if c in pill_columns and raw not in ("", None):
                cells.append("<td>%s</td>" % pill(raw))
            else:
                cls = " class='wrap-cell'" if c in wrap_columns else ""
                cells.append("<td%s>%s</td>" % (cls, esc(raw)))
        body.append("<tr>%s</tr>" % "".join(cells))
    extra = ""
    if len(rows) > max_rows:
        extra = ("<p class='note'>Showing the first %d of %d rows; the complete set is in the "
                 "accompanying CSV/JSON.</p>" % (max_rows, len(rows)))
    idattr = " id='%s'" % esc(table_id) if table_id else ""
    return ("<div class='tablewrap'%s><table><thead><tr>%s</tr></thead><tbody>%s</tbody>"
            "</table></div>%s" % (idattr, head, "".join(body), extra))


class Report(object):
    """
    Builds one module page. Collects metadata, KPI tiles, callouts and sections,
    then writes a self-contained file.
    """

    def __init__(self, ctx, title, script, subtitle="", eyebrow=None):
        self.ctx = ctx
        self.title = title
        self.script = script
        self.subtitle = subtitle
        self.eyebrow = eyebrow or "Dataverse assessment"
        self._meta = []
        self._kpis = []
        self._callouts = []
        self._sections = []
        self._limits = []
        self.table_seq = 0

    # -- collection -------------------------------------------------------
    def meta(self, label, value, mono=False):
        self._meta.append((label, value, mono))
        return self

    def kpi(self, label, value, tone=None):
        self._kpis.append((label, value, tone))
        return self

    def callout(self, tone, heading, body="", items=()):
        self._callouts.append((tone, heading, body, list(items)))
        return self

    def section(self, title, body, count="", open_by_default=True, anchor=None):
        self._sections.append((title, body, count, open_by_default, anchor))
        return self

    def limits(self, text):
        """A coverage gap. Recorded prominently: a gap is not a pass."""
        self._limits.append(text)
        return self

    # -- helpers ----------------------------------------------------------
    def table(self, rows, columns, pill_columns=(), wrap_columns=(), max_rows=500,
              filterable=True):
        """A table, with a search box above it when it is long enough to need one."""
        self.table_seq += 1
        tid = "t%d" % self.table_seq
        html_out = pill_table(rows, columns, pill_columns, wrap_columns, max_rows,
                             table_id=tid)
        if filterable and len(rows) > 12:
            box = ("<div class='controls'>"
                   "<input type='search' placeholder='Filter %d rows...' data-filter='%s'>"
                   "<span class='count' id='%s-count'>%d row(s)</span></div>"
                   % (len(rows), tid, tid, len(rows)))
            return box + html_out
        return html_out

    def note(self, text):
        return "<p class='note'>%s</p>" % esc(text)

    def para(self, text):
        return "<p>%s</p>" % esc(text)

    def bullets(self, items):
        return "<ul class='refs'>%s</ul>" % "".join("<li>%s</li>" % esc(i) for i in items)

    def code_block(self, text):
        return "<div class='ev'><pre>%s</pre></div>" % esc(text)

    # -- rendering --------------------------------------------------------
    def _render_meta(self):
        if not self._meta:
            return ""
        cells = "".join(
            "<div><dt>%s</dt><dd%s>%s</dd></div>"
            % (esc(label), " class='mono'" if mono else "", esc(value))
            for label, value, mono in self._meta)
        return "<section class='panel'><dl class='metagrid'>%s</dl></section>" % cells

    def _render_kpis(self):
        if not self._kpis:
            return ""
        tiles = "".join(
            "<div class='kpi%s%s'><div class='n'>%s</div><div class='l'>%s</div></div>"
            % (" k-%s" % tone if tone else "",
               " zero" if value in (0, "0") else "", esc(value), esc(label))
            for label, value, tone in self._kpis)
        return ("<section class='panel'><div class='panel-head'>At a glance</div>"
                "<div class='kpis'>%s</div></section>" % tiles)

    def _render_callouts(self):
        out = []
        for tone, heading, body, items in self._callouts:
            inner = "<h3>%s</h3>" % esc(heading)
            if body:
                inner += "<p>%s</p>" % esc(body)
            if items:
                shown = items[:60]
                inner += "<ul>%s</ul>" % "".join("<li>%s</li>" % esc(i) for i in shown)
                if len(items) > len(shown):
                    inner += "<p class='note'>+ %d more (see the CSV output).</p>" % (
                        len(items) - len(shown))
            out.append("<div class='callout c-%s'>%s</div>" % (esc(tone), inner))
        return "".join(out)

    def _render_limits(self):
        if not self._limits:
            return ""
        return ("<section class='panel'><div class='panel-head'>Coverage gaps</div>"
                "<div class='panel-body'><p class='note'>A check that could not run is "
                "reported here rather than as a pass. A clean result above must be read "
                "together with this list.</p><ul class='refs'>%s</ul></div></section>"
                % "".join("<li>%s</li>" % esc(t) for t in self._limits))

    def _render_sections(self):
        out = []
        for title, body, count, open_default, anchor in self._sections:
            idattr = " id='%s'" % esc(anchor) if anchor else ""
            out.append(
                "<section class='panel'%s><details class='sub'%s style='border:0;margin:0'>"
                "<summary><span>%s</span><span class='count'>%s</span></summary>"
                "<div class='panel-body'>%s</div></details></section>"
                % (idattr, " open" if open_default else "", esc(title), esc(count), body))
        return "".join(out)

    def write(self, filename=None):
        fname = filename or PAGE_BY_KEY.get(self.script, ("report_%s.html" % self.script,))[0]
        body = (self._render_meta() + self._render_kpis() + self._render_callouts()
                + self._render_sections() + self._render_limits())
        doc = page_shell(self.title, self.subtitle, self.eyebrow, body,
                         out_dir=self.ctx.out_dir, here=self.script,
                         footer_note="Treat this page as engagement material: it quotes "
                                     "data retrieved from the target.")
        path = self.ctx.path(fname)
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc)
        return path


def write_index(out_dir, base_url=None, identity=None, highlights=()):
    """
    The landing page: a card per module page, greyed out where that step did not
    run. highlights is a list of (tone, heading, body) tuples -- the few
    sentences worth reading before opening anything else.
    """
    cards = []
    for key, fname, label, desc, phase in PAGES:
        exists = os.path.isfile(os.path.join(out_dir, fname))
        if exists:
            cards.append("<a class='card' href='%s'><span class='phase'>%s</span>"
                         "<h3>%s</h3><p>%s</p></a>" % (esc(fname), esc(phase), esc(label),
                                                       esc(desc)))
        else:
            cards.append("<div class='card missing'><span class='phase'>%s</span>"
                         "<h3>%s</h3><p>%s</p>"
                         "<p class='note'>Not generated in this run.</p></div>"
                         % (esc(phase), esc(label), esc(desc)))

    body = []
    if base_url or identity:
        meta = []
        if base_url:
            meta.append("<div><dt>Target</dt><dd class='mono'>%s</dd></div>" % esc(base_url))
        if identity:
            meta.append("<div><dt>Tested identity</dt><dd>%s</dd></div>" % esc(identity))
        meta.append("<div><dt>Generated</dt><dd>%s</dd></div>"
                    % esc(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
        body.append("<section class='panel'><dl class='metagrid'>%s</dl></section>"
                    % "".join(meta))

    for tone, heading, text in highlights:
        body.append("<div class='callout c-%s'><h3>%s</h3><p>%s</p></div>"
                    % (esc(tone), esc(heading), esc(text)))

    body.append("<section class='panel'><div class='panel-head'>Reports</div>"
                "<div class='panel-body'><div class='cards'>%s</div></div></section>"
                % "".join(cards))

    body.append(
        "<section class='panel'><div class='panel-head'>Reading these reports</div>"
        "<div class='panel-body'><div class='scope-box'>"
        "<p><strong>Status words are distinct on purpose.</strong> <em>Denied</em> is a "
        "control that held. <em>Throttled</em> and <em>Error</em> are inconclusive, not "
        "denials. <em>Not found</em> means absent from this environment. A check that "
        "could not run is a coverage gap, never a pass.</p>"
        "<p><strong>These pages describe one identity.</strong> The same environment "
        "assessed as a low-privilege user, a portal-anonymous visitor and an administrator "
        "produces three unrelated reports.</p>"
        "<p><strong>What no scanner can do:</strong> read the recovered source and judge "
        "whether a plug-in re-checks its caller, trace a credential to what it opens, "
        "decide whether a privilege gate suits the operation it guards, and state the "
        "business impact of the data reached. That is where the engagement's value is.</p>"
        "</div></div></section>")

    doc = page_shell("Dataverse security assessment", "Per-module reports",
                     "Dataverse assessment", "".join(body), out_dir=out_dir, here="index",
                     footer_note="These pages quote data retrieved from the target; "
                                 "encrypt this directory at rest.")
    path = os.path.join(out_dir, INDEX_FILE)
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path
