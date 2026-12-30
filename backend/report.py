"""Hybrid LLM-backed forensic report generator for CyberMind.

Guarantees 100% factual evidence (SHA-256 hashes, [file:line] citations, 5-Pillar Scorecard,
gap alerts, clock skew) computed deterministically by Python, while using the connected
local LLM (cybertrace-ai / Ollama / LM Studio) to synthesize a rich, readable Executive
Summary & detailed attack-story explanation (with automatic offline fallback!).

Exports:
- Structured JSON dict (for the in-app Report Viewer tab)
- Markdown (.md)
- Standalone printable cream & orange HTML (Print to PDF!)
"""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

from .chatbot import LLMManager
from .forensics import _recommended_action, _severity_label


def _build_report_evidence_prompt(report_data: dict[str, Any]) -> str:
    s = report_data["summary"]
    lines = [
        f"Overall Verdict: {report_data['verdict']}",
        f"Files analyzed: {s['files_analyzed']} ({s.get('log_types_covered', 0)}/6 log types)",
        f"Events parsed: {s['total_events']:,} | Noise removed: {s['noise_filtered']:,} ({s.get('noise_pct', 0)}%)",
        f"Suspicious events: {len(report_data['sus_reports'])} (CRITICAL={report_data['counts']['critical']}, HIGH={report_data['counts']['high']}, MEDIUM={report_data['counts']['medium']})",
        f"Missing-record/gap alerts: {len(report_data['gaps'])}",
        f"Clock skew detected: {s['clock_skew_detected']}",
        "",
        "5-Pillar Summary:",
    ]
    for p in report_data["pillars"]:
        lines.append(f"- {p['title']} [{p['status']}]: {p['metric']} — {p['detail']}")

    if report_data["claims"]:
        lines.append("\nClaim Ledger:")
        for cl in report_data["claims"][:8]:
            lines.append(f"- [{cl['id']} {cl['status']}] {cl['title']}: {cl['conclusion']}")

    if report_data["sus_reports"]:
        lines.append("\nTop Suspicious Events:")
        for sr in report_data["sus_reports"][:8]:
            lines.append(
                f"- Sus #{sr['number']} [{sr['severity']} {sr['score']}/100 {sr['stage']}] "
                f"[{sr['file_name']}:{sr['display_line']}] Why: {'; '.join(sr['why'])}"
            )

    if report_data["gaps"]:
        lines.append("\nMissing Records & Tampering:")
        for g in report_data["gaps"][:5]:
            lines.append(f"- [{g['severity']} {g['kind']}] {g['summary']}")

    return "\n".join(lines)


def _offline_narrative(report_data: dict[str, Any]) -> str:
    s = report_data["summary"]
    sus = report_data["sus_reports"]
    gaps = report_data["gaps"]
    skew = [c for c in report_data["clock_skew"] if abs(c.get("offset_sec", 0)) >= 60]
    claims = report_data["claims"]

    if not sus and not gaps:
        return (
            f"Across **{s['files_analyzed']} uploaded log file(s)** ({s['total_events']:,} events, "
            f"{s['noise_filtered']:,} benign noise lines filtered), CyberTrace found **no strong indicators of compromise**. "
            "No silent gaps or log-clearing commands were detected. Continue routine monitoring and verify any isolated warnings in the Logs tab."
        )

    parts: list[str] = [
        f"CyberTrace analyzed **{s['files_analyzed']} log file(s)** covering **{s.get('log_types_covered', 0)}/6 forensic categories** "
        f"and filtered out **{s['noise_filtered']:,} benign noise lines ({s.get('noise_pct', 0)}%)**. "
        f"Out of the remaining activity, **{len(sus)} suspicious event(s)** stood out "
        f"(CRITICAL: {report_data['counts']['critical']}, HIGH: {report_data['counts']['high']}, MEDIUM: {report_data['counts']['medium']})."
    ]
    if claims:
        chain = " → ".join(c["title"] for c in claims if c["stage"] != "TIMELINE")
        if chain:
            parts.append(f"**Correlated Attack Story:** {chain}.")
    if skew:
        skew_desc = ", ".join(f"`{c['file_name']}` ({c['offset_human']})" for c in skew)
        parts.append(f"**Clock Order Fixed:** Detected non-aligned clocks in {skew_desc} and normalized timestamps to UTC without altering original records.")
    if gaps:
        parts.append(
            f"**Evidence Blind Spots:** Detected **{len(gaps)} missing-record/tampering alert(s)** (time gaps, sequence jumps, or log-clear commands). "
            "Treat timelines across those gaps as incomplete until backup/SIEM copies are checked."
        )
    return "\n\n".join(parts)


def build_report_data(
    analysis: dict[str, Any],
    *,
    llm_manager: LLMManager | None = None,
    use_llm: bool = True,
) -> dict[str, Any]:
    """Build structured forensic report JSON with optional local LLM Executive Narrative."""
    s = analysis["summary"]
    raw_sus = sorted(
        [e for e in analysis["timeline"] if e["risk_score"] >= 30],
        key=lambda e: (-e["risk_score"], e["epoch"]),
    )
    crit = sum(1 for e in raw_sus if e["risk_score"] >= 80)
    high = sum(1 for e in raw_sus if 60 <= e["risk_score"] < 80)
    med = sum(1 for e in raw_sus if 30 <= e["risk_score"] < 60)

    if crit > 0 or high >= 2:
        verdict = "HIGH RISK — Likely Security Incident Detected"
        verdict_level = "critical"
    elif raw_sus or analysis["gaps"]:
        verdict = "SUSPICIOUS — Manual Review Recommended"
        verdict_level = "warning"
    else:
        verdict = "LOW RISK — No Major Threat Indicators Found"
        verdict_level = "safe"

    gap_why_map = {
        "TIME_GAP": "A sudden long silence suggests logging may have been paused, crashed, or dropped during an active incident window.",
        "SEQ_JUMP": "Missing sequential event IDs strongly indicate records were deleted or never written.",
        "LOG_TAMPER": "An explicit log-clearing or anti-forensics command was executed to hide tracks.",
        "ORPHAN_SESSION": "Outbound traffic occurred without a matching login record, indicating missing authentication logs.",
    }

    sus_reports: list[dict[str, Any]] = []
    for idx_num, e in enumerate(raw_sus[:80], start=1):
        sus_reports.append(
            {
                "number": idx_num,
                "severity": _severity_label(e["risk_score"]),
                "score": e["risk_score"],
                "stage": e["stage"],
                "file_id": e["file_id"],
                "file_name": e["file_name"],
                "line_no": e["line_no"],
                "display_line": e["line_no"] + 1,
                "evidence_hash": e.get("evidence_hash", ""),
                "time_utc": e.get("time_utc", ""),
                "time_raw": e.get("time_raw", ""),
                "clock_adjusted": abs(e.get("clock_offset_sec") or 0) >= 60,
                "user": e.get("user", ""),
                "ip": e.get("ip", ""),
                "dst_ip": e.get("dst_ip", ""),
                "object_path": e.get("object_path", ""),
                "why": e.get("risk_reasons") or ["Anomalous activity pattern matched forensic scoring rules"],
                "next_step": _recommended_action(e["stage"]),
                "raw_line": e.get("raw_line", "")[:420],
            }
        )

    gaps_enriched = [
        {**g, "why_suspicious": gap_why_map.get(g["kind"], "Gap anomaly detected in the log stream.")}
        for g in analysis.get("gaps", [])
    ]

    report_data: dict[str, Any] = {
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "verdict": verdict,
        "verdict_level": verdict_level,
        "counts": {"total": len(raw_sus), "critical": crit, "high": high, "medium": med},
        "summary": s,
        "pillars": analysis.get("pillars", []),
        "sus_reports": sus_reports,
        "claims": analysis.get("claims", []),
        "gaps": gaps_enriched,
        "clock_skew": analysis.get("clock_skew", []),
        "files": analysis.get("files", []),
        "narrative": "",
        "narrative_engine": "offline",
        "narrative_model": "",
        "llm_used": False,
        "llm_error": "",
    }

    if use_llm and llm_manager is not None:
        evidence_prompt = _build_report_evidence_prompt(report_data)
        q = (
            "Write a clear, detailed, easy-to-understand Executive Summary and Attack Story Explanation "
            "for this 6-log forensic investigation report. Explain: (1) what happened in plain English, "
            "(2) why the top suspicious events are dangerous, (3) what clock-skew or missing-record problems "
            "were solved, and (4) the top 3 immediate containment/next steps. Cite [file:line] for claims."
        )
        report_sys = (
            "You are CyberTrace's digital forensics report writer. Write a clear, plain-English Executive Summary "
            "using ONLY the provided evidence. Cite exact [file:line] references, explain why key events are suspicious, "
            "and list 3 practical next steps."
        )
        llm_text, provider, model, llm_err = llm_manager.generate(
            question=q,
            evidence_context=evidence_prompt,
            max_tokens=450,
            system_prompt=report_sys,
        )
        if llm_text:
            report_data["narrative"] = llm_text
            report_data["narrative_engine"] = provider
            report_data["narrative_model"] = model
            report_data["llm_used"] = True
            return report_data
        report_data["llm_error"] = llm_err

    report_data["narrative"] = _offline_narrative(report_data)
    return report_data


def render_report_markdown(report_data: dict[str, Any]) -> str:
    s = report_data["summary"]
    c = report_data["counts"]
    engine_label = (
        f"Local LLM ({report_data['narrative_engine']} / {report_data['narrative_model']})"
        if report_data["llm_used"]
        else "CyberTrace Built-in Forensic Engine (offline)"
    )
    lines: list[str] = [
        "# CyberTrace — Digital Forensics Investigation Report",
        "",
        f"> **Overall Verdict:** **{report_data['verdict']}**",
        "",
        f"- **Generated (UTC):** {report_data['generated_utc']}",
        f"- **Narrative Engine:** {engine_label}",
        f"- **Files Analyzed:** {s['files_analyzed']} ({s.get('log_types_covered', 0)}/6 log types)",
        f"- **Total Events Parsed:** {s['total_events']:,} (benign noise filtered: {s['noise_filtered']:,} / {s.get('noise_pct', 0)}%)",
        f"- **Suspicious Events (Sus Reports):** **{c['total']}** (CRITICAL: {c['critical']}, HIGH: {c['high']}, MEDIUM: {c['medium']})",
        f"- **Missing Record / Gap Alerts:** {s['missing_record_alerts']}",
        f"- **Incident Window (UTC):** {s['time_start']} → {s['time_end']}",
        "",
        "## Executive Explanation",
        report_data["narrative"],
        "",
        "## 5-Pillar Hackathon Problem Scorecard",
        "| Problem | Status | Metric | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for p in report_data["pillars"]:
        lines.append(f"| **{p['title']}** | `{p['status']}` | {p['metric']} | {p['detail']} |")

    lines.extend(["", "## 1. Suspicious Reports & Explanations (WHY Each Event Is Flagged)"])
    if not report_data["sus_reports"]:
        lines.append("- No events scored ≥ 30 (suspicious threshold).")
    else:
        for sr in report_data["sus_reports"]:
            ents = []
            if sr["user"]:
                ents.append(f"user=`{sr['user']}`")
            if sr["ip"]:
                ents.append(f"src_ip=`{sr['ip']}`")
            if sr["dst_ip"]:
                ents.append(f"dst_ip=`{sr['dst_ip']}`")
            if sr["object_path"]:
                ents.append(f"path=`{sr['object_path']}`")
            skew_note = f" *(clock-skew adjusted from `{sr['time_raw']}`)*" if sr["clock_adjusted"] else ""
            why_md = "\n".join(f"  - {r}" for r in sr["why"])
            lines.extend(
                [
                    f"### Sus Report #{sr['number']} — [{sr['severity']} | Score {sr['score']}/100] `{sr['stage']}`",
                    f"- **Location:** `{sr['file_name']}:{sr['display_line']}` (SHA-256: `{sr['evidence_hash']}`)",
                    f"- **Time (UTC):** `{sr['time_utc']}`{skew_note}",
                    f"- **Entities:** {', '.join(ents) if ents else 'none extracted'}",
                    "- **Why It Is Suspicious:**",
                    why_md,
                    f"- **What To Do Next:** {sr['next_step']}",
                    f"- **Raw Log Evidence:**\n  ```text\n  {sr['raw_line']}\n  ```",
                    "",
                ]
            )

    lines.extend(["## 2. Claim Ledger (Zero Unproven Claims)"])
    for cl in report_data["claims"]:
        lines.append(f"### [{cl['id']}] {cl['title']} — **{cl['status']}**")
        lines.append(cl["conclusion"])
        for cit in cl["citations"]:
            lines.append(f"- `{cit['file_name']}:{cit['display_line']}` (`{cit['evidence_hash']}`) — `{cit['snippet']}`")
        lines.append("")

    lines.extend(["## 3. Missing Records, Gaps & Tampering Alerts"])
    if not report_data["gaps"]:
        lines.append("- No suspicious gaps, sequence jumps, or tampering alerts detected.")
    else:
        for g in report_data["gaps"]:
            lines.append(f"- **[{g['severity']}] {g['kind']}** — {g['summary']}")
            lines.append(f"  - *Why this is suspicious:* {g['why_suspicious']}")

    lines.extend(["", "## 4. Clock-Skew & Timestamp Normalization", "| File | Offset | Confidence | Reason |", "| --- | --- | --- | --- |"])
    for c_row in report_data["clock_skew"]:
        lines.append(f"| `{c_row['file_name']}` | {c_row['offset_human']} | {c_row['confidence']} | {c_row['reason']} |")

    lines.extend(["", "## 5. Evidence Sources & Integrity", "| File | Category | Format | Lines | SHA-256 Prefix |", "| --- | --- | --- | ---: | --- |"])
    for f in report_data["files"]:
        lines.append(f"| `{f['file_name']}` | {f.get('log_type_label', f.get('log_type', ''))} | {f['primary_format']} | {f['total_lines']:,} | `{f['sha256_prefix']}` |")

    return "\n".join(lines) + "\n"


def render_report_html(report_data: dict[str, Any]) -> str:
    """Standalone cream & orange printable HTML report (Save/Print as PDF!)."""
    esc = html.escape
    s = report_data["summary"]
    c = report_data["counts"]
    engine_label = (
        f"Local LLM ({report_data['narrative_engine']} · {report_data['narrative_model']})"
        if report_data["llm_used"]
        else "CyberTrace Built-in Forensic Engine (offline)"
    )

    pillar_cards = "".join(
        f'<div class="card"><div class="pill">{esc(p["status"])}</div>'
        f'<div class="card-title">{esc(p["title"])}</div>'
        f'<div class="metric">{esc(p["metric"])}</div>'
        f'<div class="muted">{esc(p["detail"])}</div></div>'
        for p in report_data["pillars"]
    )

    sus_html = ""
    for sr in report_data["sus_reports"]:
        why_li = "".join(f"<li>{esc(r)}</li>" for r in sr["why"])
        sus_html += (
            f'<div class="sus-card sev-{sr["severity"].lower()}">'
            f'<div class="sus-head"><strong>Sus Report #{sr["number"]}</strong> '
            f'<span class="pill">{esc(sr["severity"])} · {sr["score"]}/100</span> '
            f'<span class="stage">{esc(sr["stage"])}</span> '
            f'<span class="loc">{esc(sr["file_name"])}:{sr["display_line"]} · SHA-256 {esc(sr["evidence_hash"])}</span></div>'
            f'<div class="muted">UTC: {esc(sr["time_utc"])}</div>'
            f'<div><strong>Why it is suspicious:</strong><ul>{why_li}</ul></div>'
            f'<div><strong>What to do next:</strong> {esc(sr["next_step"])}</div>'
            f'<pre>{esc(sr["raw_line"])}</pre></div>'
        )
    if not sus_html:
        sus_html = '<div class="card">No suspicious events scored ≥ 30.</div>'

    gaps_html = "".join(
        f'<div class="gap-card"><strong>[{esc(g["severity"])}] {esc(g["kind"])}</strong> — {esc(g["summary"])}'
        f'<div class="muted"><em>Why suspicious:</em> {esc(g["why_suspicious"])}</div></div>'
        for g in report_data["gaps"]
    ) or '<div class="card">No missing-record or tampering alerts detected.</div>'

    claims_html = "".join(
        f'<div class="card"><strong>[{esc(cl["id"])} · {esc(cl["status"])}] {esc(cl["title"])}</strong>'
        f'<div>{esc(cl["conclusion"])}</div></div>'
        for cl in report_data["claims"]
    )

    skew_rows = "".join(
        f'<tr><td>{esc(r["file_name"])}</td><td><strong>{esc(r["offset_human"])}</strong></td>'
        f'<td>{esc(r["confidence"])}</td><td>{esc(r["reason"])}</td></tr>'
        for r in report_data["clock_skew"]
    )

    file_rows = "".join(
        f'<tr><td>{esc(f["file_name"])}</td><td>{esc(f.get("log_type_label", ""))}</td>'
        f'<td>{esc(f["primary_format"])}</td><td>{f["total_lines"]:,}</td><td>{esc(f["sha256_prefix"])}</td></tr>'
        for f in report_data["files"]
    )

    narrative_html = esc(report_data["narrative"]).replace("\n\n", "</p><p>").replace("\n", "<br>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CyberTrace Forensic Report</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background:#FAF5EC; color:#2B2118; margin:0; padding:28px; line-height:1.5; }}
  .wrap {{ max-width:980px; margin:0 auto; }}
  .hero {{ background:linear-gradient(135deg,#52525B,#71717A); color:#FFFDF8; padding:24px 28px; border-radius:14px; margin-bottom:20px; }}
  .hero h1 {{ margin:0 0 6px 0; font-size:24px; }}
  .verdict {{ display:inline-block; background:#FFFDF8; color:#3F3F46; font-weight:800; padding:5px 12px; border-radius:99px; margin-top:8px; }}
  .meta {{ font-size:12px; opacity:.95; margin-top:10px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:10px; margin-bottom:18px; }}
  .card,.sus-card,.gap-card {{ background:#FFFDF8; border:1px solid #DFD0B8; border-radius:10px; padding:13px 15px; margin-bottom:10px; }}
  .sus-card.sev-critical {{ border-left:5px solid #C1121F; background:#FFF9F8; }}
  .sus-card.sev-high {{ border-left:5px solid #52525B; }}
  .sus-card.sev-medium {{ border-left:5px solid #71717A; }}
  .gap-card {{ border-left:5px solid #C1121F; background:#FFFDF8; }}
  .sus-head {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:5px; }}
  .pill {{ display:inline-block; font-size:10px; font-weight:800; padding:2px 8px; border-radius:99px; background:rgba(82,82,91,.13); color:#3F3F46; }}
  .stage,.loc {{ font-family:Consolas,monospace; font-size:11px; color:#6E5B4B; }}
  .card-title {{ font-weight:800; margin-top:6px; }}
  .metric {{ font-family:Consolas,monospace; font-size:13px; color:#52525B; font-weight:700; margin:3px 0; }}
  .muted {{ color:#6E5B4B; font-size:12px; }}
  h2 {{ border-bottom:2px solid #DFD0B8; padding-bottom:5px; margin-top:24px; color:#2B2118; }}
  pre {{ background:#F3EBDC; padding:9px; border-radius:6px; overflow-x:auto; font-size:11.5px; margin:8px 0 0 0; }}
  table {{ width:100%; border-collapse:collapse; background:#FFFDF8; border:1px solid #DFD0B8; border-radius:8px; overflow:hidden; font-size:12px; }}
  th,td {{ padding:8px 10px; border-bottom:1px solid #EAE0CD; text-align:left; }}
  th {{ background:#F3EBDC; }}
  @media print {{ body {{ background:#fff; padding:10px; }} .hero {{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }} }}
</style>
</head>
<body><div class="wrap">
  <div class="hero">
    <h1>CyberTrace — Digital Forensics Investigation Report</h1>
    <div class="verdict">{esc(report_data["verdict"])}</div>
    <div class="meta">Generated: {esc(report_data["generated_utc"])} · Narrative Engine: {esc(engine_label)} · Files: {s["files_analyzed"]} ({s.get("log_types_covered", 0)}/6 log types) · Sus Events: {c["total"]} (CRITICAL {c["critical"]}, HIGH {c["high"]}, MEDIUM {c["medium"]})</div>
  </div>
  <h2>Executive Explanation</h2>
  <div class="card"><p>{narrative_html}</p></div>
  <h2>5-Pillar Hackathon Problem Scorecard</h2>
  <div class="grid">{pillar_cards}</div>
  <h2>1. Suspicious Reports &amp; Explanations (WHY Each Event Is Flagged)</h2>
  {sus_html}
  <h2>2. Claim Ledger (Zero Unproven Claims)</h2>
  {claims_html}
  <h2>3. Missing Records, Gaps &amp; Tampering Alerts</h2>
  {gaps_html}
  <h2>4. Clock-Skew &amp; Timestamp Normalization</h2>
  <table><thead><tr><th>File</th><th>Offset</th><th>Confidence</th><th>Reason</th></tr></thead><tbody>{skew_rows}</tbody></table>
  <h2>5. Evidence Sources &amp; Integrity</h2>
  <table><thead><tr><th>File</th><th>Category</th><th>Format</th><th>Lines</th><th>SHA-256 Prefix</th></tr></thead><tbody>{file_rows}</tbody></table>
</div></body></html>"""
