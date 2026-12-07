"""Readiness score, terminal summary and the self-contained HTML report."""

import datetime as _dt
import html
from collections import Counter, OrderedDict

from . import __version__
from .algorithms import FAMILIES, SEVERITY_ORDER, SEVERITY_WEIGHT


def readiness_score(findings):
    """100 means no quantum-vulnerable cryptography was found.

    score = 100 / (1 + penalty / 40), where the penalty adds 25 per critical,
    8 per high, 4 per medium and 1 per low finding.
    """
    penalty = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return round(100 / (1 + penalty / 40))


def summarize(findings):
    sev = Counter(f.severity for f in findings)
    quantum = Counter(FAMILIES[f.family].quantum for f in findings)
    return {"severity": {k: sev.get(k, 0) for k in SEVERITY_ORDER}, "quantum": dict(quantum),
            "total": len(findings), "score": readiness_score(findings)}


COLORS = {"critical": "#b42318", "high": "#c4320a", "medium": "#b54708", "low": "#4e5ba6", "info": "#067647"}


def terminal_summary(findings, files_scanned, outputs, use_color=True):
    s = summarize(findings)

    def c(text, sev):
        codes = {"critical": "1;31", "high": "31", "medium": "33", "low": "34", "info": "32"}
        return f"\033[{codes[sev]}m{text}\033[0m" if use_color else text

    lines = ["", f"SCEN quantum-readiness scan  |  {files_scanned} files scanned", "",
             f"  Readiness score: {s['score']}/100", ""]
    for sev in SEVERITY_ORDER:
        lines.append(f"  {c(sev.upper().ljust(9), sev)} {s['severity'][sev]}")
    top = [f for f in findings if f.severity in ("critical", "high")][:8]
    if top:
        lines += ["", "  Fix first:"]
        for f in top:
            where = f"{f.location}:{f.line}" if f.line else f.location
            lines.append(f"   - {c(f.severity, f.severity)}  {FAMILIES[f.family].name}  {where}  ({f.detail})")
    if outputs:
        lines += ["", "  Reports written:"] + [f"   {p}" for p in outputs]
    lines.append("")
    return "\n".join(lines)


def _e(x):
    return html.escape(str(x if x is not None else ""))


def render_html(findings, project_name, files_scanned, tls_targets=()):
    s = summarize(findings)
    now = _dt.datetime.now().strftime("%d %b %Y, %H:%M")
    groups = OrderedDict()
    for f in sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.family)):
        groups.setdefault((f.family, f.severity), []).append(f)

    fix_first = [f for f in findings if f.severity in ("critical", "high")][:12]
    score = s["score"]
    score_color = "#067647" if score >= 80 else "#b54708" if score >= 50 else "#b42318"

    def pill(sev):
        return f'<span class="pill" style="background:{COLORS[sev]}1a;color:{COLORS[sev]}">{_e(sev)}</span>'

    rows_fix = "".join(
        f"<tr><td>{pill(f.severity)}</td><td>{_e(FAMILIES[f.family].name)}</td>"
        f"<td class='mono'>{_e(f.location)}{(':' + str(f.line)) if f.line else ''}</td><td>{_e(f.detail)}</td></tr>"
        for f in fix_first) or "<tr><td colspan='4'>Nothing critical or high. Good work.</td></tr>"

    sections = []
    for (family, sev), items in groups.items():
        fam = FAMILIES[family]
        occ = "".join(
            f"<li><span class='mono'>{_e(f.location)}{(':' + str(f.line)) if f.line else ''}</span> "
            f"&middot; {_e(f.detail)}"
            + (f"<div class='ev mono'>{_e(f.evidence)}</div>" if f.evidence else "") + "</li>"
            for f in items[:200])
        more = f"<p class='muted'>and {len(items) - 200} more</p>" if len(items) > 200 else ""
        secret = ("<p><b>Also:</b> private keys must not live in a code project. Remove them, rotate them, "
                  "and load keys from a secrets manager.</p>") if any(f.extra.get("private") for f in items) else ""
        sections.append(
            f"<section class='card'><div class='row'><h3>{_e(fam.name)}</h3>{pill(sev)}"
            f"<span class='muted'>{len(items)} found &middot; {_e(fam.quantum)}</span></div>"
            f"<p><b>Why it matters:</b> {_e(fam.why)}</p><p><b>Fix:</b> {_e(fam.fix)}</p>{secret}"
            f"<details><summary>Where it was found</summary><ul>{occ}</ul>{more}</details></section>")

    cards = "".join(
        f"<div class='stat'><div class='num' style='color:{COLORS[k]}'>{v}</div><div class='muted'>{k}</div></div>"
        for k, v in s["severity"].items())
    targets = ", ".join(_e(t) for t in tls_targets) or "none"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SCEN report: {_e(project_name)}</title>
<style>
:root{{--ink:#101828;--muted:#667085;--line:#eaecf0;--bg:#f9fafb}}
*{{box-sizing:border-box}}body{{margin:0;font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg)}}
.wrap{{max-width:1040px;margin:0 auto;padding:32px 20px 64px}}
header{{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:24px}}
.brand{{font-weight:800;letter-spacing:.08em;font-size:22px}}.brand span{{color:#6941c6}}
h1{{font-size:26px;margin:4px 0}}h2{{font-size:19px;margin:32px 0 12px}}h3{{font-size:16px;margin:0}}
.muted{{color:var(--muted);font-size:13px}}.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}}
.grid{{display:grid;grid-template-columns:240px 1fr;gap:16px}}@media(max-width:720px){{.grid{{grid-template-columns:1fr}}}}
.card{{background:#fff;border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin-bottom:12px}}
.score{{font-size:56px;font-weight:800;line-height:1}}.stats{{display:flex;gap:12px;flex-wrap:wrap}}
.stat{{flex:1;min-width:90px;background:#fff;border:1px solid var(--line);border-radius:10px;padding:12px;text-align:center}}
.num{{font-size:26px;font-weight:700}}table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:12px;overflow:hidden}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}}th{{background:#f2f4f7;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}}
.pill{{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;text-transform:capitalize}}
.row{{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:6px}}
details summary{{cursor:pointer;color:#6941c6;font-weight:600}}ul{{padding-left:18px}}li{{margin:6px 0}}
.ev{{color:var(--muted);background:#f2f4f7;border-radius:6px;padding:4px 8px;margin-top:4px;overflow-x:auto;white-space:pre}}
footer{{margin-top:40px;color:var(--muted);font-size:13px}}
</style></head><body><div class="wrap">
<header><div><div class="brand">SC<span>EN</span></div><h1>Quantum-readiness report</h1>
<div class="muted">Project: <b>{_e(project_name)}</b> &middot; {files_scanned} files scanned &middot; servers checked: {targets} &middot; {now}</div></div></header>
<div class="grid"><div class="card"><div class="muted">Readiness score</div><div class="score" style="color:{score_color}">{score}</div>
<div class="muted">out of 100. 100 means no quantum-vulnerable cryptography was found.</div></div>
<div><div class="stats">{cards}</div>
<p class="muted">Vulnerable: broken by Shor's algorithm on a large quantum computer. Weakened: Grover's algorithm halves the security margin.
Classical: already weak today. Safe: a NIST post-quantum standard.</p></div></div>
<h2>Fix first</h2><table><tr><th>Severity</th><th>Algorithm</th><th>Location</th><th>Detail</th></tr>{rows_fix}</table>
<h2>All findings by algorithm</h2>{''.join(sections) or "<div class='card'>No cryptography found.</div>"}
<footer>Generated by SCEN v{__version__}, an open-source scanner by BuildON Inc. Score = 100 &divide; (1 + penalty &divide; 40);
penalty adds 25 per critical, 8 per high, 4 per medium and 1 per low finding. Standards referenced: NIST FIPS 203 (ML-KEM),
FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA). A machine-readable CycloneDX CBOM is written next to this report.</footer>
</div></body></html>"""
