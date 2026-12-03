"""Report writers: console summary, JSON, SARIF 2.1.0, self-contained HTML, Azure Pipelines integration."""

from __future__ import annotations

import html
import json
import os
import re
import sys
from pathlib import Path
from typing import IO

from wfx_loot.checklist import ITEM_BY_ID, MODULES

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "info": "note"}
_SEC = {"critical": "9.5", "high": "8.0", "medium": "5.0", "info": "1.0"}
_RANK = {"info": 0, "medium": 1, "high": 2, "critical": 3}


_LOGGING_CMD = re.compile(r"##(vso)?\[", re.I)


def neutralise(text: str) -> str:
    """Break Azure Pipelines logging/formatting commands (##vso[...], ##[...]) and the WFX loot marker
    in text printed to a pipeline log. Repository-controlled strings (commit subjects, paths, evidence)
    reach the console; unescaped, '##vso[task.setvariable ...]' in a commit message would run as a
    command in the scanning pipeline."""
    if not text:
        return text
    text = _LOGGING_CMD.sub(lambda m: "#_#" + (m.group(1) or "") + "[", text)
    return text.replace("<!--WFX", "<!- -WFX")


class _Neutral:
    def __init__(self, stream: IO):
        self._s = stream
        self.encoding = getattr(stream, "encoding", None)

    def write(self, text: str) -> int:
        return self._s.write(neutralise(text))

    def flush(self) -> None:
        if hasattr(self._s, "flush"):
            self._s.flush()


def _glyphs(stream: IO) -> dict[str, str]:
    enc = getattr(stream, "encoding", None) or "ascii"
    try:
        "✅❌➖".encode(enc)
        return {"pass": "✅", "fail": "❌", "na": "➖"}
    except (UnicodeEncodeError, LookupError):
        return {"pass": "[ok]", "fail": "[XX]", "na": "[--]"}


# ---------------------------------------------------------------------------- console


def console(report: dict, stream: IO | None = None, top: int = 15) -> None:
    out = _Neutral(stream or sys.stdout)
    g = _glyphs(out)
    s = report["summary"]
    c = s["counts"]
    w = out.write
    w(f"\nwfx-loot {report['tool']['version']} - {report['campaign']['title']} (read-only)\n")
    if _is_demo(report):
        w(f"*** {DEMO_NOTE} ***\n")
    w(f"Window {report['scan']['since']} -> {report['scan']['until']}   IOC set {report['campaign']['ioc_version']}\n\n")
    w(f"VERDICT {s['verdict']}   critical {c['critical']}  high {c['high']}  medium {c['medium']}  info {c['info']}\n")
    w(f"Repositories: {s['repos_scanned']} scanned, {s['repos_flagged']} flagged"
      + (f", RE-COMPROMISED: {', '.join(s['re_compromised'])}" if s["re_compromised"] else "")
      + (f"   campaign versions seen: {', '.join(s['versions'])}" if s["versions"] else "") + "\n\n")
    if report["repos"]:
        width = min(46, max(10, max(len(r["repo"]) for r in report["repos"])))
        w(f"  {'REPOSITORY':<{width}}  {'VERDICT':<8}  {g['pass']:>4} {g['fail']:>4} {g['na']:>4}\n")
        for r in report["repos"]:
            cl = r["checklist"]
            n = {k: sum(1 for x in cl if x["status"] == k) for k in ("pass", "fail", "na")}
            w(f"  {r['repo'][:width]:<{width}}  {r['verdict']:<8}  {n['pass']:>4} {n['fail']:>4} {n['na']:>4}\n")
    env = report["environment"]
    if env["checklist"]:
        fails = [x["id"] for x in env["checklist"] if x["status"] == "fail"]
        w(f"\n  Environment (logs / org): {env['verdict']}" + (f" - failing: {', '.join(fails)}" if fails else "") + "\n")
    findings = [f for r in report["repos"] for f in r["findings"]] + env["findings"]
    findings = [f for f in findings if f["severity"] != "info"]
    findings.sort(key=lambda f: -_RANK[f["severity"]])
    if findings:
        w(f"\nTop findings ({min(top, len(findings))} of {len(findings)}):\n")
        for f in findings[:top]:
            loc = f.get("path") or f.get("source") or ""
            w(f"  [{f['severity'][:4].upper():<4}] {f['check']:<5} {(f.get('repo') or 'environment')}: {f['title'][:110]}" + (f"  ({loc[:60]})" if loc else "") + "\n")
    w("\nRemediation playbook:\n")
    width = max([48] + [len(x['title']) for x in report["playbook"]])
    for st in report["playbook"]:
        w(f"  {st['step']}. {st['title']:<{width}} {'ACTION: ' + str(len(st['items'])) + ' item(s)' if st['status'] == 'action' else 'nothing found'}\n")
    if report["errors"]:
        w("\nScan notes:\n" + "".join(f"  ! {e}\n" for e in report["errors"][:20]))
    w("\n")


# ---------------------------------------------------------------------------- JSON / SARIF


def write_json(report: dict, path: Path) -> None:
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")


def sarif(report: dict) -> dict:
    rules_sev: dict[str, str] = {}  # worst severity seen per checklist item
    for f in [f for r in report["repos"] for f in r["findings"]] + report["environment"]["findings"]:
        if f["check"] not in rules_sev or _RANK[f["severity"]] > _RANK[rules_sev[f["check"]]]:
            rules_sev[f["check"]] = f["severity"]
    rules = []
    for item_id, item in ITEM_BY_ID.items():
        sev = rules_sev.get(item_id, "high")
        rules.append({
            "id": item_id, "name": item.title.replace(" ", ""),
            "shortDescription": {"text": item.title}, "fullDescription": {"text": item.description},
            "help": {"text": f"{MODULES[item.module]}: {item.description}", "markdown": f"**{MODULES[item.module]}** - {item.description}"},
            "defaultConfiguration": {"level": _LEVEL[sev]},
            "properties": {"tags": ["security", "supply-chain", "wfx-campaign", f"module-{item.module}"], "security-severity": _SEC[sev]},
        })
    ref = (report["campaign"].get("references") or [{}])[0].get("url")
    driver = {"name": "wfx-loot", "version": report["tool"]["version"], "semanticVersion": report["tool"]["version"], "rules": rules}
    if ref:
        driver["informationUri"] = ref

    def result(f: dict) -> dict:
        res = {
            "ruleId": f["check"], "level": _LEVEL[f["severity"]],
            "message": {"text": f["title"] + (f" - {f['detail']}" if f.get("detail") else "")},
            "partialFingerprints": {"wfxLoot/v1": f["id"]},
            "properties": {k: f[k] for k in ("severity", "repo", "commit", "source", "version", "time", "evidence", "url") if f.get(k)},
        }
        if f.get("path"):
            loc = {"physicalLocation": {"artifactLocation": {"uri": f["path"]}}}
            if f.get("line"):
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            res["locations"] = [loc]
        else:
            res["locations"] = [{"logicalLocations": [{"fullyQualifiedName": f.get("repo") or "environment", "kind": "module"}]}]
        return res

    runs = []
    for r in report["repos"]:
        runs.append({"tool": {"driver": driver}, "automationDetails": {"id": f"wfx-loot/{r['repo']}/"},
                     "results": [result(f) for f in r["findings"]], "properties": {"verdict": r["verdict"], "repository": r["repo"]}})
    if report["environment"]["findings"]:
        runs.append({"tool": {"driver": driver}, "automationDetails": {"id": "wfx-loot/environment/"},
                     "results": [result(f) for f in report["environment"]["findings"]]})
    if not runs:
        runs.append({"tool": {"driver": driver}, "automationDetails": {"id": "wfx-loot/empty/"}, "results": []})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs}


def write_sarif(report: dict, path: Path) -> None:
    path.write_text(json.dumps(sarif(report), indent=2, ensure_ascii=False), encoding="utf-8")


# ---------------------------------------------------------------------------- HTML

_CSS = """
.demo{background:#fff4ce;border:2px solid #c19c00;color:#3b2f00;font-weight:700;padding:.6em 1em;margin:.6em 0;border-radius:6px}
:root{--bg:#f6f8fb;--card:#fff;--text:#18202e;--muted:#5c6575;--line:#e3e8ef;--crit:#b42318;--high:#c4320a;--med:#b54708;--info:#475467;--pass:#067647;--fail:#b42318;--na:#667085;--accent:#1f3a6b}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#141a24;--text:#e6ebf2;--muted:#9aa4b5;--line:#253043;--crit:#ff6b5e;--high:#ff8a4c;--med:#f5b14c;--info:#a3adbd;--pass:#3fd18a;--fail:#ff6b5e;--na:#8a94a6;--accent:#7fb0ff}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text)}
main{max-width:1240px;margin:0 auto;padding:28px 20px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:34px 0 10px}h3{font-size:15px;margin:18px 0 8px}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin:12px 0;overflow-x:auto}
@media (max-width:600px){main{padding:18px 10px 40px}.card{padding:12px}th,td{padding:5px 6px}}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:16px 0}.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.tile .v{font-size:30px;font-weight:700;line-height:1.1}.tile .l{color:var(--muted);font-size:12.5px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:600;font-size:12px}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:700;border:1px solid currentColor}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.info,.clean{color:var(--info)}
.pass{color:var(--pass)}.fail{color:var(--fail)}.na{color:var(--na)}.st{white-space:nowrap;font-weight:600}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;word-break:break-all}
details>summary{cursor:pointer;list-style:none}details>summary::-webkit-details-marker{display:none}
.repo-head{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.repo-head .name{font-weight:700;font-size:15px}
.matrix td,.matrix th{text-align:center}.matrix td:first-child,.matrix th:first-child{text-align:left}
.banner{border-left:4px solid var(--crit);padding:10px 14px;background:var(--card);border-radius:8px;margin:12px 0}
ol.play>li{margin:10px 0}ol.play ul{margin:6px 0 0;padding-left:20px}
footer{margin-top:40px;color:var(--muted);font-size:12px}
"""


def _e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _sev(s: str | None) -> str:
    if not s:
        return ""
    return f'<span class="sev {_e(s)}">{_e(s.upper())}</span>'


_ST = {"pass": "✅ pass", "fail": "❌ fail", "na": "➖ not checked"}


def _status(s: str) -> str:
    return f'<span class="st {_e(s)}">{_ST.get(s, s)}</span>'


def _module_status(rows: list[dict], module: int) -> str:
    cells = [r for r in rows if r["module"] == module]
    if not cells:
        return "na"
    if any(c["status"] == "fail" for c in cells):
        return "fail"
    if all(c["status"] == "na" for c in cells):
        return "na"
    return "pass"


def _findings_table(findings: list[dict]) -> str:
    if not findings:
        return '<p class="muted">No findings.</p>'
    rows = []
    for f in findings:
        loc = " ".join(x for x in [
            _e(f.get("path")) + (f":{f['line']}" if f.get("line") and f.get("path") else "") if f.get("path") else "",
            f"<code>{_e(f['commit'][:12])}</code>" if f.get("commit") else "",
            _e(f.get("ref")) if f.get("ref") else "",
        ] if x)
        title = _e(f["title"])
        if f.get("url"):
            title = f'<a href="{_e(f["url"])}" rel="noreferrer noopener">{title}</a>'
        rows.append(
            f"<tr><td>{_sev(f['severity'])}</td><td class=mono>{_e(f['check'])}</td><td>{title}"
            + (f'<div class="muted">{_e(f.get("detail"))}</div>' if f.get("detail") else "")
            + (f'<div><code>{_e(f.get("evidence"))}</code></div>' if f.get("evidence") else "")
            + f"</td><td>{loc}<div class=muted>{_e(f.get('source'))}{' · ' + _e(f.get('time')) if f.get('time') else ''}{' · ' + _e(f.get('actor')) if f.get('actor') else ''}</div></td></tr>"
        )
    return "<table><thead><tr><th>Severity</th><th>Item</th><th>Finding</th><th>Where</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"


def _checklist_table(rows: list[dict]) -> str:
    body = "".join(
        f"<tr><td class=mono>{_e(r['id'])}</td><td>{_e(r['title'])}</td><td>{_status(r['status'])}</td><td>{_sev(r['severity']) if r['status'] == 'fail' else ''}</td><td class=muted>{_e(r['note'])}</td></tr>"
        for r in rows
    )
    return f"<table><thead><tr><th>Item</th><th>Check</th><th>Status</th><th>Worst</th><th>Notes</th></tr></thead><tbody>{body}</tbody></table>"


DEMO_NOTE = "SAMPLE DATA - synthetic demo; every repository, identity, token and log line is fictitious"


def _is_demo(report: dict) -> bool:
    return bool((report.get("scan") or {}).get("demo"))


def render_html(report: dict) -> str:
    s, camp, scan = report["summary"], report["campaign"], report["scan"]
    c = s["counts"]
    parts = [
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">",
        "<meta name=viewport content=\"width=device-width,initial-scale=1\"><meta name=referrer content=no-referrer>",
        f"<title>wfx-loot report - {'SAMPLE DATA - ' if _is_demo(report) else ''}{_e(s['verdict'])}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>wfx-loot - {_e(camp['title'])}</h1>",
        f"<div class=demo>{_e(DEMO_NOTE)}</div>" if _is_demo(report) else "",
        f"<div class=muted>Window {_e(scan['since'])} → {_e(scan['until'])} · generated {_e(scan['finished'])} · IOC set {_e(camp['ioc_version'])} ({_e(camp['ioc_digest'])}) · read-only scan: GET requests only, Telegram/IOC hosts never contacted, secrets masked</div>",
        '<div class="tiles">',
        f'<div class="tile"><div class="v {_e(s["verdict"].lower())}">{_e(s["verdict"])}</div><div class=l>Overall verdict</div></div>',
    ]
    for sev in ("critical", "high", "medium", "info"):
        parts.append(f'<div class="tile"><div class="v {sev}">{c[sev]}</div><div class=l>{sev.title()} findings</div></div>')
    parts.append(f'<div class="tile"><div class="v">{s["repos_flagged"]}/{s["repos_scanned"]}</div><div class=l>Repositories flagged</div></div></div>')
    if s["re_compromised"]:
        parts.append(f'<div class="banner"><b class="critical">Re-compromised (v1/v2 and v5):</b> {_e(", ".join(s["re_compromised"]))} - secrets rotated after the first hit were stolen again.</div>')

    # Module matrix
    head = "".join(f'<th title="{_e(name)}">M{m}</th>' for m, name in MODULES.items())
    rows = []
    for r in report["repos"]:
        cells = "".join(f'<td class="{_module_status(r["checklist"], m)}">{_ST[_module_status(r["checklist"], m)].split()[0]}</td>' for m in MODULES)
        rows.append(f'<tr><td><a href="#repo-{_e(r["repo"])}">{_e(r["repo"])}</a></td><td>{_sev(r["verdict"].lower()) if r["verdict"] != "CLEAN" else "<span class=pass>clean</span>"}</td>{cells}</tr>')
    env = report["environment"]
    if env["checklist"]:
        cells = "".join(f'<td class="{_module_status(env["checklist"], m)}">{_ST[_module_status(env["checklist"], m)].split()[0]}</td>' for m in MODULES)
        rows.append(f'<tr><td><a href="#environment">Environment (logs / org)</a></td><td>{_sev(env["verdict"].lower()) if env["verdict"] != "CLEAN" else "<span class=pass>clean</span>"}</td>{cells}</tr>')
    legend = " · ".join(f"M{m} {_e(n)}" for m, n in MODULES.items())
    parts.append(f'<h2>Modules at a glance</h2><div class=card><table class=matrix><thead><tr><th>Target</th><th>Verdict</th>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table><p class=muted>✅ every evaluated item passed · ❌ at least one item failed · ➖ not evaluated (missing data). {legend}</p></div>')

    # Playbook
    parts.append("<h2>Remediation playbook</h2><ol class=play>")
    for st in report["playbook"]:
        items = "".join(f"<li>{_e(i)}</li>" for i in st["items"][:60]) or "<li class=muted>Nothing found by this scan.</li>"
        guide = "".join(f"<li class=muted>{_e(gd)}</li>" for gd in st["guidance"])
        parts.append(f'<li><b>{_e(st["title"])}</b> - <span class="{"fail" if st["status"] == "action" else "pass"}">{"action required" if st["status"] == "action" else "clear"}</span><ul>{items}{guide}</ul></li>')
    parts.append("</ol>")

    # Repositories
    parts.append("<h2>Repositories</h2>")
    for r in report["repos"]:
        n = {k: sum(1 for x in r["checklist"] if x["status"] == k) for k in ("pass", "fail", "na")}
        open_attr = " open" if r["verdict"] in ("CRITICAL", "HIGH") else ""
        exp = r["exposure"]
        parts.append(
            f'<details class=card id="repo-{_e(r["repo"])}"{open_attr}><summary><div class=repo-head><span class=name>{_e(r["repo"])}</span>'
            f'{_sev(r["verdict"].lower()) if r["verdict"] != "CLEAN" else "<span class=pass>clean</span>"}'
            f'<span class=muted>✅ {n["pass"]} · ❌ {n["fail"]} · ➖ {n["na"]} · {_e(r["source"])}'
            + (f' · versions {_e(", ".join(r["versions"]))}' if r["versions"] else "") + (' · <b class=critical>RE-COMPROMISED</b>' if r["re_compromised"] else "")
            + "</span></div></summary>"
        )
        parts.append("<h3>Findings</h3>" + _findings_table(r["findings"]))
        parts.append("<h3>Checklist (Modules 1-9)</h3>" + _checklist_table(r["checklist"]))
        secrets = ", ".join(f'{x["name"]} ({x["scope"]})' for x in exp.get("secrets") or []) or "none found / not visible"
        classes = ", ".join(exp.get("classes") or {}) or "none"
        parts.append(
            f"<h3>Exposure</h3><table><tbody><tr><th>Secrets</th><td class=mono>{_e(secrets)}</td></tr><tr><th>Credential classes</th><td>{_e(classes)}</td></tr>"
            f"<tr><th>Job token</th><td>{_e(_job_token(exp))}</td></tr>"
            f"<tr><th>Service connections</th><td class=mono>{_e(_connections(exp))}</td></tr>"
            f"<tr><th>Cloud token minting (WIF / OIDC)</th><td class=mono>{_e(', '.join(exp.get('oidc_pipelines') or []) or 'no cloud-credential tasks in pipeline YAML')}</td></tr>"
            f"<tr><th>Cloud trusts</th><td class=mono>{_e(', '.join(t['role'] for t in exp.get('cloud_trusts') or []) or 'none known')}</td></tr></tbody></table>"
        )
        hrows = "".join(f"<tr><td class=mono>{_e(h['id'])}</td><td>{_e(h['title'])}</td><td>{_status(h['status'])}</td><td class=muted>{_e(h['note'])}</td></tr>" for h in r["hardening"])
        parts.append(f"<h3>Hardening</h3><table><thead><tr><th>Item</th><th>Control</th><th>Status</th><th>Notes</th></tr></thead><tbody>{hrows}</tbody></table>")
        if r.get("errors"):
            parts.append("<p class=muted>Scan notes: " + _e("; ".join(r["errors"])) + "</p>")
        parts.append("</details>")

    parts.append('<h2 id="environment">Environment (logs and organisation)</h2><div class=card>')
    parts.append(_checklist_table(env["checklist"]) if env["checklist"] else '<p class=muted>No logs supplied.</p>')
    parts.append("<h3>Findings</h3>" + _findings_table(env["findings"]) + "</div>")

    parts.append("<h2>Hardening guide</h2><div class=card><table><tbody>")
    parts += [f"<tr><td class=mono>{_e(h['id'])}</td><td><b>{_e(h['title'])}</b><div class=muted>{_e(h['how'])}</div></td></tr>" for h in report["hardening_guide"]]
    parts.append("</tbody></table></div>")
    refs = " · ".join(f'<a href="{_e(x.get("url"))}" rel="noreferrer noopener">{_e(x.get("title"))}</a>' for x in camp.get("references") or [])
    parts.append(f"<footer>wfx-loot {_e(report['tool']['version'])} · {refs}" + (f"<br>Scan notes: {_e('; '.join(report['errors'][:20]))}" if report["errors"] else "") + "</footer></main></body></html>")
    return "".join(parts)


def _job_token(exp: dict) -> str:
    job = exp.get("job_token")
    bits = []
    if job is None:
        bits.append("project settings not readable")
    else:
        bits.append("limited to the project" if job.get("enforceJobAuthScope") else "organisation-wide (scope not limited)")
        if "enforceReferencedRepoScopedToken" in job:
            bits.append("repository access protected" if job.get("enforceReferencedRepoScopedToken") else "repository access not protected")
    if exp.get("collection_scope_pipelines"):
        bits.append(f"{len(exp['collection_scope_pipelines'])} collection-scoped pipeline(s)")
    if exp.get("persist_credentials"):
        bits.append("persistCredentials in " + ", ".join(exp["persist_credentials"][:3]))
    return "; ".join(bits)


def _connections(exp: dict) -> str:
    conns = exp.get("service_connections")
    if conns is None:
        return "not readable"
    usable = [c for c in conns if c.get("reach") != "none"]
    if not usable:
        return "none usable by this repository's pipelines"
    reach = {"all": "all pipelines", "repo": "authorised", "unknown": "authorisation unknown"}
    return ", ".join(f"{c['name']} ({c.get('type')}, {c.get('scheme') or '?'}, {reach.get(c.get('reach'), c.get('reach'))})" for c in usable[:20])


def write_html(report: dict, path: Path) -> None:
    path.write_text(render_html(report), encoding="utf-8")


# ---------------------------------------------------------------------------- Azure Pipelines mode


def _vso_data(v: str) -> str:
    """Escape a logging-command message (Azure Pipelines agent rules)."""
    return v.replace("%", "%AZP25").replace("\r", "%0D").replace("\n", "%0A")


def _vso_prop(v: str) -> str:
    return _vso_data(v).replace(";", "%3B").replace("]", "%5D")


def azure_pipelines(report: dict, stream: IO | None = None, summary_path: str | Path | None = None, max_issues: int = 50) -> Path | None:
    """##vso[task.logissue] per finding, a run summary (##vso[task.uploadsummary]) and the output
    variable wfxLootVerdict. Every repository-controlled string is escaped and neutralised first."""
    out = stream or sys.stdout
    n = 0
    for r in report["repos"]:
        for f in r["findings"]:
            if f["severity"] == "info" or n >= max_issues:
                continue
            n += 1
            kind = "error" if f["severity"] in ("critical", "high") else "warning"
            props = [f"type={kind}", f"code={_vso_prop(f['check'])}"]
            if f.get("path"):
                props.append(f"sourcepath={_vso_prop(neutralise(f['path']))}")
                if f.get("line"):
                    props.append(f"linenumber={int(f['line'])}")
            msg = f"wfx-loot {f['check']} {f['severity'].upper()} {r['repo']}: {f['title']}" + (f" - {f['detail']}" if f.get("detail") else "")
            out.write(f"##vso[task.logissue {';'.join(props)}]{_vso_data(neutralise(msg))}\n")
    for f in report["environment"]["findings"]:
        if f["severity"] == "info" or n >= max_issues:
            continue
        n += 1
        kind = "error" if f["severity"] in ("critical", "high") else "warning"
        out.write(f"##vso[task.logissue type={kind};code={_vso_prop(f['check'])}]{_vso_data(neutralise('wfx-loot environment: ' + f['title']))}\n")
    path = Path(summary_path) if summary_path else Path(os.environ.get("AGENT_TEMPDIRECTORY") or ".") / "wfx-loot-summary.md"
    try:
        path.write_text(markdown_summary(report), encoding="utf-8")
        out.write(f"##vso[task.uploadsummary]{_vso_data(str(path.resolve()))}\n")
    except OSError:
        path = None
    out.write(f"##vso[task.setvariable variable=wfxLootVerdict;isOutput=true]{_vso_data(report['summary']['verdict'])}\n")
    return path


def _md(v: str) -> str:
    """Repository-controlled text in markdown: no HTML, no table breaks, no logging commands."""
    return neutralise(str(v)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "/").replace("\n", " ")


def markdown_summary(report: dict) -> str:
    s = report["summary"]
    c = s["counts"]
    lines = [f"## wfx-loot: {s['verdict']}", "", *([f"**{DEMO_NOTE}**", ""] if _is_demo(report) else []),
             f"critical **{c['critical']}** · high **{c['high']}** · medium **{c['medium']}** · info {c['info']} — "
             f"{s['repos_flagged']}/{s['repos_scanned']} repositories flagged" + (f" · re-compromised: {_md(', '.join(s['re_compromised']))}" if s["re_compromised"] else ""), ""]
    for r in report["repos"]:
        lines += [f"### {_md(r['repo'])} — {r['verdict']}", "", "| Item | Check | Status | Notes |", "|---|---|---|---|"]
        for row in r["checklist"]:
            mark = {"pass": "✅", "fail": "❌", "na": "➖"}[row["status"]]
            lines.append(f"| {row['id']} | {_md(row['title'])} | {mark} | {_md(row['note'][:120])} |")
        lines.append("")
    lines += ["### Remediation playbook", ""]
    for st in report["playbook"]:
        lines.append(f"{st['step']}. **{_md(st['title'])}** — {'action required (' + str(len(st['items'])) + ')' if st['status'] == 'action' else 'clear'}")
    return "\n".join(lines) + "\n"
