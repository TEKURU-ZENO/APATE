"""Canonical JSON, XSS-escaped HTML, and multi-page PDF 1.4 report exporters (P9-11..13)."""
# ruff: noqa: E501

from __future__ import annotations

import html
import textwrap

from backend.reporting.models import AssessmentReport, TechnicalFindingCard
from backend.schemas.domain import FindingStatus


def export_json(report: AssessmentReport) -> str:
    """Export machine-readable canonical JSON report (P9-11)."""
    return report.model_dump_json(indent=2)


def _render_html_finding(f: TechnicalFindingCard) -> str:
    esc = html.escape
    cves = ", ".join(f.classification.get("cve_ids", [])) or "N/A"
    cwe = esc(str(f.classification.get("cwe_id") or "N/A"))
    badge_status = "VERIFIED" if f.status == FindingStatus.VALIDATED else "UNVERIFIED / INCONCLUSIVE"
    return f"""
    <article class="card sev-{esc(f.severity.value)}">
      <div class="card-head">
        <h3>{esc(f.title)}</h3>
        <span class="badge">{esc(f.severity.value.upper())} · {badge_status} · CVSS {f.contextual_cvss_score}</span>
      </div>
      <p><strong>Asset:</strong> {esc(f.asset)} |
         <strong>Status:</strong> {esc(f.status.value)} |
         <strong>Evidence Confidence:</strong> {f.evidence_confidence:.2f} |
         <strong>CWE:</strong> {cwe} | <strong>CVEs:</strong> {esc(cves)}</p>
      <p><strong>Root Cause:</strong> {esc(f.root_cause)}</p>
      <p><strong>Validation:</strong> {esc(f.validation_outcome)}</p>
      <p><strong>Impact:</strong> {esc(f.impact)}</p>
      <p><strong>Remediation:</strong> {esc(f.remediation)}</p>
      <p class="mono"><strong>Evidence Refs:</strong> {esc(', '.join(f.evidence.evidence_refs) or 'none')}</p>
    </article>
    """


def export_html(report: AssessmentReport) -> str:
    """Export self-contained, XSS-escaped interactive HTML separating verified vs unverified findings."""
    esc = html.escape
    es = report.executive_summary

    verified = [f for f in report.technical_findings if f.status == FindingStatus.VALIDATED]
    unverified = [f for f in report.technical_findings if f.status != FindingStatus.VALIDATED]

    verified_html = "".join(_render_html_finding(f) for f in verified) or (
        "<p>No reproducibly validated findings recorded.</p>"
    )
    unverified_html = "".join(_render_html_finding(f) for f in unverified) or (
        "<p>No unverified or inconclusive findings.</p>"
    )

    path_items = "".join(f"<li>{esc(p)}</li>" for p in report.attack_path_narratives) or (
        "<li>No multi-step compromise paths identified.</li>"
    )
    lim_items = "".join(f"<li>{esc(item)}</li>" for item in report.limitations_and_assumptions)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>APATE Assessment Report — {esc(es.assessment_name)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 2rem; }}
    .wrap {{ max-width: 1024px; margin: 0 auto; }}
    h1, h2, h3 {{ color: #f8fafc; }}
    .meta {{ color: #94a3b8; font-size: 0.9rem; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin: 1.5rem 0; }}
    .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem; }}
    .kpi .val {{ font-size: 1.75rem; font-weight: 700; color: #38bdf8; }}
    .card {{ background: #111827; border-left: 4px solid #38bdf8; border-radius: 6px; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
    .sev-critical {{ border-left-color: #ef4444; }}
    .sev-high {{ border-left-color: #f97316; }}
    .sev-medium {{ border-left-color: #eab308; }}
    .card-head {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; }}
    .badge {{ background: #1e293b; padding: 0.25rem 0.6rem; border-radius: 999px; font-size: 0.8rem; }}
    .mono {{ font-family: ui-monospace, monospace; font-size: 0.82rem; color: #94a3b8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>APATE Security Assessment Report</h1>
      <p class="meta">{esc(es.assessment_name)} · Mode: {esc(es.operating_mode)} · Overall Risk: {esc(es.overall_risk_rating.value.upper())} · Generated: {esc(report.generated_at.isoformat())}</p>
    </header>
    <section>
      <h2>Executive Summary</h2>
      <p>{esc(es.narrative)}</p>
      <div class="kpi-grid">
        <div class="kpi"><div>Assets</div><div class="val">{es.total_assets_discovered}</div></div>
        <div class="kpi"><div>Validated Findings</div><div class="val">{es.validated_findings_count}</div></div>
        <div class="kpi"><div>Inconclusive</div><div class="val">{es.inconclusive_findings_count}</div></div>
        <div class="kpi"><div>False Positives Filtered</div><div class="val">{es.rejected_false_positives_count}</div></div>
      </div>
    </section>
    <section>
      <h2>Key Attack Paths</h2>
      <ul>{path_items}</ul>
    </section>
    <section>
      <h2>Verified &amp; Reproducibly Validated Findings ({len(verified)})</h2>
      {verified_html}
    </section>
    <section>
      <h2>Unverified / Inconclusive Findings ({len(unverified)})</h2>
      {unverified_html}
    </section>
    <section>
      <h2>Limitations &amp; Assumptions</h2>
      <ul>{lim_items}</ul>
    </section>
  </div>
</body>
</html>
"""


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_lines(raw_lines: list[str], width: int = 92) -> list[str]:
    wrapped: list[str] = []
    for line in raw_lines:
        if not line:
            wrapped.append("")
        elif len(line) <= width:
            wrapped.append(line)
        else:
            wrapped.extend(textwrap.wrap(line, width=width, subsequent_indent="   "))
    return wrapped


def export_pdf(report: AssessmentReport) -> bytes:
    """Export a valid multi-page PDF 1.4 report separating verified vs unverified findings."""
    es = report.executive_summary
    verified = [f for f in report.technical_findings if f.status == FindingStatus.VALIDATED]
    unverified = [f for f in report.technical_findings if f.status != FindingStatus.VALIDATED]

    raw_lines: list[str] = [
        "APATE - Autonomous Penetration Assessment, Testing & Evaluation",
        f"Assessment: {es.assessment_name} | Mode: {es.operating_mode}",
        f"Overall Risk: {es.overall_risk_rating.value.upper()} | Generated: {report.generated_at.isoformat()}",
        "=" * 88,
        "1. EXECUTIVE SUMMARY",
        es.narrative,
        (
            f"Assets: {es.total_assets_discovered} | Validated: {es.validated_findings_count} | "
            f"Inconclusive: {es.inconclusive_findings_count} | "
            f"Filtered FPs: {es.rejected_false_positives_count}"
        ),
        "",
        f"2. VERIFIED / VALIDATED FINDINGS ({len(verified)})",
        "-" * 88,
    ]
    if not verified:
        raw_lines.append("No reproducibly validated findings recorded.")
    for idx, f in enumerate(verified, start=1):
        raw_lines.extend(
            [
                f"{idx}. [{f.severity.value.upper()}] {f.title} (VERIFIED | Asset: {f.asset} | CVSS {f.contextual_cvss_score} | Conf: {f.evidence_confidence:.2f})",
                f"   Root Cause: {f.root_cause}",
                f"   Validation: {f.validation_outcome}",
                f"   Impact: {f.impact}",
                f"   Remediation: {f.remediation}",
                f"   Evidence Refs: {', '.join(f.evidence.evidence_refs) or 'none'}",
                "",
            ]
        )

    raw_lines.extend(
        [
            f"3. UNVERIFIED / INCONCLUSIVE FINDINGS ({len(unverified)})",
            "-" * 88,
        ]
    )
    if not unverified:
        raw_lines.append("None.")
    for idx, f in enumerate(unverified, start=1):
        raw_lines.extend(
            [
                f"{idx}. [{f.severity.value.upper()}] {f.title} (NOT VERIFIED - {f.status.value} | Asset: {f.asset})",
                f"   Validation Status: {f.validation_outcome}",
                f"   Root Cause: {f.root_cause}",
                "",
            ]
        )

    raw_lines.extend(["4. LIMITATIONS & ASSUMPTIONS", "-" * 88])
    for lim in report.limitations_and_assumptions:
        raw_lines.append(f"- {lim}")

    lines = _wrap_lines(raw_lines, width=92)
    lines_per_page = 46
    pages: list[list[str]] = [
        lines[i : i + lines_per_page] for i in range(0, max(1, len(lines)), lines_per_page)
    ]
    total_pages = len(pages)

    # Object layout: 1=Catalog, 2=Pages, 3=Font, then pairs (Page obj, Stream obj)
    page_obj_ids: list[int] = []
    extra_objects: list[bytes] = []
    next_id = 4
    for page_idx, page_lines in enumerate(pages, start=1):
        page_id = next_id
        stream_id = next_id + 1
        next_id += 2
        page_obj_ids.append(page_id)

        stream_cmds = ["BT", "/F1 9.5 Tf", "48 752 Td", "14 TL"]
        for i, line in enumerate(page_lines):
            prefix = "" if i == 0 else "T* "
            stream_cmds.append(f"{prefix}({_pdf_escape(line)}) Tj")
        stream_cmds.append("ET")
        stream_cmds.append(
            f"BT /F1 8 Tf 260 28 Td (APATE Report - Page {page_idx} of {total_pages}) Tj ET"
        )
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")

        extra_objects.append(
            (
                f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R >> >> /Contents {stream_id} 0 R >>\nendobj\n"
            ).encode("ascii")
        )
        extra_objects.append(
            f"{stream_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    kids_ref = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        f"2 0 obj\n<< /Type /Pages /Kids [{kids_ref}] /Count {total_pages} >>\nendobj\n".encode(
            "ascii"
        ),
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        *extra_objects,
    ]

    output = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj)

    xref_pos = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        output.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)
