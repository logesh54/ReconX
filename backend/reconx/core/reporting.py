"""Report generation for ReconX (Phase 7).

Generates per-scan report bundles under::

    <data>/reports/<target>/scan-<NNN>/
        report.html      self-contained HTML (all 21 sections, print-friendly)
        report.pdf       PDF via WeasyPrint (skipped with a warning if unavailable)
        results.json     structured JSON payload (meta + scan + summary + results)
        report.xlsx      multi-sheet Excel workbook (openpyxl)
        subdomains.csv, dns.csv, findings.csv, ...   per-category CSV exports
        evidence/evidence.jsonl, evidence/index.csv  raw evidence + index
        manifest.json    sizes + SHA-256 for every generated file

Reports only contain stored scan data. Nothing is fabricated: empty sections say
"no data". Regenerating a report overwrites the files for that scan directory.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import PHASE, __version__
from ..api.serialize import (asn_to_dict, cdn_to_dict, dns_record_to_dict, domain_to_dict, email_to_dict,
                             ip_to_dict, iso, open_port_to_dict, related_asset_to_dict, row_to_dict,
                             scan_to_dict, security_header_to_dict, subdomain_to_dict,
                             technology_to_dict, tls_to_dict, waf_to_dict)
from ..db.models import (CdnDetection, DnsRecord, Domain, EmailSecurity, Evidence, Finding, IpAddress,
                         AsnInformation, OpenPort, RelatedAsset, Report, Scan, SecurityHeader, Subdomain,
                         Technology, TlsCertificate, WafDetection, utcnow)
from ..paths import reports_dir
from .storage import client_reports_dir
from .tools import tools_summary

log = logging.getLogger("reconx.reporting")

FORMATS = ("html", "json", "csv", "xlsx", "pdf")

SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy")


class ReportError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def sanitize_target(target: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(target or "unknown"))
    return (safe.strip("._") or "unknown")[:120]


# --------------------------------------------------------------------------- payload
def build_report_data(db: Session, scan: Scan) -> dict[str, Any]:
    sid = scan.id

    def rows(model, order=None):
        stmt = select(model).where(model.scan_id == sid)
        if order is not None:
            stmt = stmt.order_by(order)
        return list(db.scalars(stmt).all())

    domain = db.scalars(select(Domain).where(Domain.scan_id == sid).order_by(Domain.id.desc())).first()
    evidence_objs = list(db.scalars(select(Evidence).where(Evidence.scan_id == sid).order_by(Evidence.id)).all())
    results: dict[str, Any] = {
        "domain": domain_to_dict(domain) if domain else None,
        "dns_records": [dns_record_to_dict(r) for r in rows(DnsRecord, DnsRecord.id)],
        "subdomains": [subdomain_to_dict(x) for x in rows(Subdomain, Subdomain.hostname)],
        "ip_addresses": [ip_to_dict(x) for x in rows(IpAddress, IpAddress.id)],
        "asn_information": [asn_to_dict(x) for x in rows(AsnInformation, AsnInformation.asn)],
        "http_analysis": [],
        "waf_detections": [waf_to_dict(x) for x in rows(WafDetection, WafDetection.id)],
        "cdn_detections": [cdn_to_dict(x) for x in rows(CdnDetection, CdnDetection.hostname)],
        "security_headers": [security_header_to_dict(x) for x in rows(SecurityHeader, SecurityHeader.hostname)],
        "technologies": [technology_to_dict(x) for x in rows(Technology, Technology.name)],
        "tls_certificates": [tls_to_dict(x) for x in rows(TlsCertificate, TlsCertificate.hostname)],
        "email_security": [email_to_dict(x) for x in rows(EmailSecurity, EmailSecurity.domain)],
        "related_assets": [related_asset_to_dict(x) for x in rows(RelatedAsset, RelatedAsset.asset)],
        "open_ports": [open_port_to_dict(x) for x in rows(OpenPort, OpenPort.port)],
        "findings": [row_to_dict(f, drop=()) for f in rows(Finding, Finding.id)],
    }
    for e in evidence_objs:
        if e.kind == "http_probe" and isinstance(e.payload_json, dict):
            results["http_analysis"].append(e.payload_json)
    evidence = [row_to_dict(e, drop=()) for e in evidence_objs]

    scan_dict = scan_to_dict(db, scan, include_modules=True, include_logs=False) if True else {}
    modules = scan_dict.get("modules") or []
    module_rows = [{"name": m.get("name"), "title": m.get("title"), "status": m.get("status"),
                    "summary": m.get("summary"), "duration_ms": m.get("duration_ms")} for m in modules]
    counts = {k: len(v) for k, v in results.items() if isinstance(v, list) and k not in ("evidence",)}
    by_sev: dict[str, int] = {}
    by_class: dict[str, int] = {}
    for f in results["findings"]:
        by_sev[f.get("severity") or "info"] = by_sev.get(f.get("severity") or "info", 0) + 1
        by_class[f.get("classification") or "observation"] = by_class.get(f.get("classification") or "observation", 0) + 1
    sources = sorted({str(e.get("source") or e.get("module") or "") for e in evidence if e.get("source") or e.get("module")})
    return {
        "meta": {"app": "ReconX", "version": __version__, "phase": PHASE,
                 "title": f"Reconnaissance Report — {scan.target_value}",
                 "subtitle": f"Scan #{scan.id} · {scan.profile} · {scan.mode} mode",
                 "generated_at": iso(utcnow()),
                 "disclaimer": "Generated locally from stored ReconX scan data. No findings, evidence or "
                               "screenshots are fabricated. Observations are labelled and are not vulnerability claims."},
        "scan": scan_dict,
        "target": {"value": scan.target_value, "kind": scan.target_kind},
        "module_rows": module_rows,
        "counts": counts,
        "findings_by_severity": dict(sorted(by_sev.items())),
        "findings_by_classification": dict(sorted(by_class.items())),
        "results": results,
        "evidence": evidence,
        "sources": sources,
    }


# --------------------------------------------------------------------------- rendering helpers
def _env() -> Environment:
    env = Environment(autoescape=True)

    def short(value: Any, limit: int = 160) -> str:
        text = "" if value is None else str(value)
        return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"

    env.filters["short"] = short
    return env


def _fmt(value: Any, limit: int | None = None) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, (list, tuple)):
        text = "; ".join(_fmt(v) for v in value) if limit is None else "; ".join(str(v) for v in value)
    elif isinstance(value, dict):
        text = json.dumps(value, ensure_ascii=False)
    elif isinstance(value, bool):
        text = "yes" if value else "no"
    else:
        text = str(value)
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def render_html(data: dict[str, Any]) -> str:
    tpl = _env().from_string(HTML_TEMPLATE)
    return tpl.render(d=data, fmt=_fmt)


def render_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n"


def render_pdf(html: str) -> bytes:
    """Render HTML to PDF bytes with WeasyPrint (imported lazily)."""
    try:
        from weasyprint import HTML  # type: ignore
    except Exception as exc:  # pragma: no cover - dependency is optional at runtime
        raise RuntimeError(f"WeasyPrint unavailable: {exc}") from exc
    return HTML(string=html).write_pdf()


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _csv_safe_text(value: str) -> str:
    """Neutralise spreadsheet formula injection (CWE-1236) for CSV and XLSX cells.

    Untrusted reconnaissance data (HTTP headers, titles, DNS/RDAP strings, banners)
    can begin with '=', '+', '-', '@' or control prefixes, optionally after
    whitespace; prefixing an apostrophe keeps the cell literal in Excel/LibreOffice.
    """
    if value and value.lstrip(" \t\r\n")[:1] in _CSV_FORMULA_PREFIXES:
        return "'" + value
    return value


def _payload_bytes(evidence: dict[str, Any]) -> int:
    """UTF-8 byte length of the evidence payload (matches the serialized JSONL size)."""
    return len(json.dumps(evidence.get("payload_json") or {}, ensure_ascii=False, default=str).encode("utf-8"))


def _row_to_csv_dict(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in row.items():
        if isinstance(v, (dict, list)):
            out[k] = json.dumps(v, ensure_ascii=False)
        elif isinstance(v, bool):
            out[k] = "true" if v else "false"
        elif isinstance(v, str):
            out[k] = _csv_safe_text(v)
        elif v is None:
            out[k] = ""
        else:
            out[k] = v
    return out


def rows_to_csv(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    flat = [_row_to_csv_dict(r) for r in rows]
    keys: list[str] = []
    for r in flat:
        for k in r:
            if k not in keys:
                keys.append(k)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=keys, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for r in flat:
        writer.writerow(r)
    return buf.getvalue()


CSV_EXPORTS: tuple[tuple[str, str], ...] = (
    ("domain", "domain.csv"), ("dns_records", "dns.csv"), ("subdomains", "subdomains.csv"),
    ("ip_addresses", "ips.csv"), ("asn_information", "asn.csv"), ("http_analysis", "http.csv"),
    ("waf_detections", "waf.csv"), ("cdn_detections", "cdn.csv"),
    ("security_headers", "security_headers.csv"), ("technologies", "technologies.csv"),
    ("tls_certificates", "tls.csv"), ("email_security", "email.csv"),
    ("related_assets", "related_assets.csv"), ("open_ports", "open_ports.csv"), ("findings", "findings.csv"),
)


def render_xlsx(data: dict[str, Any]) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    header_fill = PatternFill("solid", fgColor="1D4ED8")
    header_font = Font(bold=True, color="FFFFFF")

    def fill_sheet(sheet, rows: list[dict[str, Any]]) -> None:
        if not rows:
            sheet.append(["(no data for this section)"])
            return
        flat = [_row_to_csv_dict(r) for r in rows]
        keys: list[str] = []
        for r in flat:
            for k in r:
                if k not in keys:
                    keys.append(k)
        sheet.append(keys)
        for cell in sheet[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(vertical="center")
        for r in flat:
            values = []
            for k in keys:
                v = r.get(k, "")
                if isinstance(v, str) and len(v) > 32000:
                    v = v[:32000] + "…"
                if isinstance(v, (dict, list)):
                    v = json.dumps(v, ensure_ascii=False)[:32000]
                values.append(v)
            sheet.append(values)
        sheet.freeze_panes = "A2"
        for idx, k in enumerate(keys[:40], start=1):
            width = min(48, max(10, len(str(k)) + 2))
            if flat:
                sample = str(flat[0].get(k, ""))
                width = min(60, max(width, len(sample[:40]) + 2))
            sheet.column_dimensions[get_column_letter(idx)].width = width

    summary_rows = [
        {"metric": "target", "value": data["target"]["value"]},
        {"metric": "target_kind", "value": data["target"]["kind"]},
        {"metric": "scan_id", "value": data["scan"].get("id")},
        {"metric": "profile", "value": data["scan"].get("profile")},
        {"metric": "mode", "value": data["scan"].get("mode")},
        {"metric": "status", "value": data["scan"].get("status")},
        {"metric": "authorized", "value": str(data["scan"].get("authorized"))},
        {"metric": "duration_ms", "value": data["scan"].get("duration_ms")},
        {"metric": "created_at", "value": data["scan"].get("created_at")},
        {"metric": "generated_at", "value": data["meta"]["generated_at"]},
        {"metric": "reconx_version", "value": data["meta"]["version"]},
        *[{"metric": f"count:{k}", "value": v} for k, v in data["counts"].items()],
        *[{"metric": f"findings_severity:{k}", "value": v} for k, v in data["findings_by_severity"].items()],
        *[{"metric": f"findings_classification:{k}", "value": v} for k, v in data["findings_by_classification"].items()],
    ]
    fill_sheet(ws, summary_rows)
    fill_sheet(wb.create_sheet("Modules"), data["module_rows"])
    fill_sheet(wb.create_sheet("Findings"), data["results"]["findings"])
    sheet_titles = {"domain": "Domain", "dns_records": "DNS Records", "subdomains": "Subdomains",
                    "ip_addresses": "IP Addresses", "asn_information": "ASN", "http_analysis": "HTTP",
                    "waf_detections": "WAF", "cdn_detections": "CDN",
                    "security_headers": "Security Headers", "technologies": "Technologies",
                    "tls_certificates": "TLS", "email_security": "Email Security",
                    "related_assets": "Related Assets", "open_ports": "Open Ports"}
    for key, title in sheet_titles.items():
        val = data["results"].get(key)
        rows = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
        fill_sheet(wb.create_sheet(title[:31]), rows)
    ev_rows = [{"id": e.get("id"), "module": e.get("module"), "kind": e.get("kind"), "source": e.get("source"),
                "source_url": e.get("source_url"), "note": e.get("note"), "collected_at": e.get("collected_at"),
                "payload_bytes": _payload_bytes(e)}
               for e in data["evidence"]]
    fill_sheet(wb.create_sheet("Evidence Index"), ev_rows)
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def _sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


# --------------------------------------------------------------------------- generation
def generate_report(db: Session, scan_id: int, *, formats: list[str] | None = None,
                    client_id: int | None = None, project_id: int | None = None) -> dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ReportError("scan_not_found", f"Scan {scan_id} not found.", 404)
    if client_id is not None and (scan.client_id != int(client_id) or scan.project_id != int(project_id or 0)):
        raise ReportError("scan_not_found", f"Scan {scan_id} not found.", 404)
    if scan.status != "completed":
        raise ReportError("scan_not_completed",
                          f"Scan {scan_id} is {scan.status}; only completed scans can be reported.", 409)
    chosen: list[str] = []
    for f in (formats if formats else list(FORMATS)):
        key = str(f).strip().lower()
        if key not in FORMATS:
            raise ReportError("unknown_format", f"Unsupported report format: {f} (allowed: {', '.join(FORMATS)}).", 422)
        if key not in chosen:
            chosen.append(key)
    if not chosen:
        chosen = list(FORMATS)

    data = build_report_data(db, scan)
    # Client-specific storage: <data>/clients/<client_id>/reports/<target>/scan-NNN
    root = client_reports_dir(scan.client_id)
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    out_dir = root / sanitize_target(scan.target_value) / f"scan-{scan_id:03d}"
    if out_dir.exists():
        # regenerate this scan's directory from a clean state
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    for d in (out_dir.parent, out_dir):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    warnings: list[str] = []
    generated_at = utcnow()
    written: list[Path] = []

    def write_file(name: str, blob: bytes | str) -> Path:
        path = out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        if isinstance(blob, str):
            path.write_text(blob, encoding="utf-8")
        else:
            path.write_bytes(blob)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        written.append(path)
        return path

    html: str | None = None
    if "html" in chosen or "pdf" in chosen:
        html = render_html(data)
    if "html" in chosen and html is not None:
        write_file("report.html", html)
    if "json" in chosen:
        write_file("results.json", render_json(data))
    if "csv" in chosen:
        for key, filename in CSV_EXPORTS:
            val = data["results"].get(key)
            rows = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
            write_file(filename, rows_to_csv(rows))
    if "xlsx" in chosen:
        write_file("report.xlsx", render_xlsx(data))
    pdf_ok = False
    if "pdf" in chosen:
        try:
            pdf_bytes = render_pdf(html or render_html(data))
            if not pdf_bytes:
                raise RuntimeError("renderer returned no data")
            write_file("report.pdf", pdf_bytes)
            pdf_ok = True
        except Exception as exc:  # PDF must never break the rest of the bundle
            log.warning("PDF generation failed for scan %s: %s", scan_id, exc)
            warnings.append(f"PDF report not generated: {exc}")

    # Evidence folder (always part of the bundle)
    ev_rows = data["evidence"]
    write_file("evidence/evidence.jsonl", "\n".join(json.dumps(e, ensure_ascii=False, default=str) for e in ev_rows)
               + ("\n" if ev_rows else ""))
    idx_rows = [{"id": e.get("id"), "module": e.get("module"), "kind": e.get("kind"), "source": e.get("source"),
                 "source_url": e.get("source_url"), "note": e.get("note"), "collected_at": e.get("collected_at"),
                 "payload_bytes": _payload_bytes(e)} for e in ev_rows]
    write_file("evidence/index.csv", rows_to_csv(idx_rows))

    manifest_files = []
    for path in sorted(written):
        blob = path.read_bytes()
        manifest_files.append({"path": path.relative_to(out_dir).as_posix(), "size_bytes": len(blob),
                               "sha256": _sha256(blob)})
    manifest = {"report": "ReconX", "version": __version__, "scan_id": scan_id, "target": scan.target_value,
                "generated_at": iso(generated_at), "formats": chosen, "warnings": warnings,
                "file_count": len(manifest_files), "files": manifest_files}
    write_file("manifest.json", json.dumps(manifest, indent=2) + "\n")

    # DB rows (one per generated file)
    for old in db.scalars(select(Report).where(Report.scan_id == scan_id)).all():
        db.delete(old)
    files_out: list[dict[str, Any]] = []
    for path in sorted(written):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        size = path.stat().st_size
        fmt = path.suffix.lstrip(".").lower() or "file"
        if fmt == "jsonl":
            fmt = "jsonl"
        rrow = Report(client_id=scan.client_id, project_id=scan.project_id,
                      scan_id=scan_id, format=fmt[:16], path=rel, size_bytes=size,
                      status="generated", generated_at=generated_at)
        db.add(rrow)
        db.flush()
        files_out.append({"report_id": rrow.id, "format": fmt, "name": path.name,
                          "rel_path": rel, "size_bytes": size,
                          "sha256": _sha256(path.read_bytes()),
                          "download_url": f"/api/reports/{rrow.id}/download"})
    db.commit()

    return {
        "scan_id": scan_id, "target": scan.target_value, "generated_at": iso(generated_at),
        "directory": out_dir.relative_to(root).as_posix(), "formats": chosen,
        "pdf_generated": pdf_ok, "warnings": warnings, "files": files_out,
        "download_base": "/api/reports/",
    }


# --------------------------------------------------------------------------- HTML template (Jinja2)
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{{ d.meta.title }}</title>
<style>
  @page { size: A4; margin: 16mm 12mm 16mm 12mm; @bottom-center { content: "ReconX report · {{ d.target.value }} · scan #{{ d.scan.id }} · page " counter(page) " of " counter(pages); font-size: 8pt; color: #64748b; } }
  * { box-sizing: border-box; }
  body { font-family: "DejaVu Sans", "Liberation Sans", Arial, sans-serif; font-size: 9.5pt; color: #0f172a; margin: 0; line-height: 1.42; }
  .cover { background: #0b1a3a; color: #e2e8f5; padding: 42mm 18mm 24mm 18mm; margin: -16mm -12mm 10mm -12mm; page-break-after: always; }
  .cover .brand { font-size: 26pt; font-weight: 800; letter-spacing: 1px; color: #ffffff; }
  .cover .tag { font-size: 10pt; color: #93c5fd; text-transform: uppercase; letter-spacing: 2px; margin-top: 2mm; }
  .cover h1 { font-size: 21pt; margin: 22mm 0 4mm 0; color: #ffffff; }
  .cover .sub { font-size: 12pt; color: #bfdbfe; }
  .cover .meta { margin-top: 26mm; font-size: 9pt; color: #cbd5e1; border-top: 1px solid #334155; padding-top: 5mm; }
  .cover .meta span { display: inline-block; margin-right: 10mm; }
  h2 { font-size: 13pt; color: #0b1a3a; border-bottom: 2px solid #1d4ed8; padding-bottom: 1.5mm; margin: 8mm 0 3mm 0; page-break-after: avoid; }
  h3 { font-size: 10.5pt; color: #1e3a8a; margin: 4mm 0 1.5mm 0; page-break-after: avoid; }
  p { margin: 1.5mm 0; }
  .muted { color: #64748b; font-size: 8.5pt; }
  .cards { display: flex; flex-wrap: wrap; gap: 2.5mm; margin: 3mm 0; }
  .card { border: 1px solid #cbd5e1; border-radius: 2mm; padding: 2.5mm 4mm; min-width: 28mm; background: #f8fafc; }
  .card .v { font-size: 15pt; font-weight: 700; color: #1d4ed8; }
  .card .k { font-size: 7.5pt; color: #475569; text-transform: uppercase; letter-spacing: .4px; }
  table { border-collapse: collapse; width: 100%; margin: 2mm 0 4mm 0; font-size: 8pt; page-break-inside: auto; }
  thead { display: table-header-group; }
  tr { page-break-inside: avoid; }
  th { background: #e2e8f0; color: #1e293b; text-align: left; padding: 1.6mm 2mm; border: 1px solid #cbd5e1; font-size: 7.5pt; text-transform: uppercase; letter-spacing: .3px; }
  td { border: 1px solid #cbd5e1; padding: 1.4mm 2mm; vertical-align: top; word-break: break-word; }
  tr:nth-child(even) td { background: #f8fafc; }
  .pill { display: inline-block; border-radius: 2mm; padding: 0.3mm 1.8mm; font-size: 7.5pt; font-weight: 600; border: 1px solid #94a3b8; }
  .sev-info { background: #e0f2fe; border-color: #38bdf8; color: #075985; }
  .sev-low { background: #fef9c3; border-color: #facc15; color: #854d0e; }
  .sev-medium { background: #ffedd5; border-color: #fb923c; color: #9a3412; }
  .sev-high, .sev-critical { background: #fee2e2; border-color: #f87171; color: #991b1b; }
  .empty { color: #64748b; font-style: italic; margin: 1.5mm 0 3mm 0; }
  .note { background: #f1f5f9; border-left: 3px solid #1d4ed8; padding: 2.5mm 3mm; margin: 3mm 0; font-size: 8.5pt; }
  code { font-family: "DejaVu Sans Mono", monospace; font-size: 7.8pt; }
  .nowrap { white-space: nowrap; }
  .footer-note { margin-top: 8mm; padding-top: 3mm; border-top: 1px solid #cbd5e1; font-size: 8pt; color: #64748b; }
  ul { margin: 1mm 0 2mm 5mm; padding: 0; }
  li { margin: 0.6mm 0; }
</style>
</head>
<body>

<!-- 1. COVER PAGE -->
<section class="cover">
  <div class="brand">ReconX</div>
  <div class="tag">Domain &amp; IP Intelligence Platform</div>
  <h1>{{ d.meta.title }}</h1>
  <div class="sub">{{ d.meta.subtitle }}</div>
  <div class="meta">
    <span><strong>Generated:</strong> {{ d.meta.generated_at }}</span><br>
    <span><strong>ReconX {{ d.meta.version }} · Phase {{ d.meta.phase }}</strong></span><br>
    <span><strong>Target:</strong> {{ d.target.value }} ({{ d.target.kind }})</span>
  </div>
</section>

<!-- 2. EXECUTIVE SUMMARY -->
<h2>2. Executive summary</h2>
<p>This report summarises the results of ReconX scan <strong>#{{ d.scan.id }}</strong> against <strong>{{ d.target.value }}</strong>
({{ d.scan.profile }} profile, {{ d.scan.mode }} mode, status <strong>{{ d.scan.status }}</strong>, duration {{ d.scan.duration_ms or "—" }} ms).
Only data stored during the scan is included; empty sections explicitly show “no data”.</p>
<div class="cards">
  {% for k, v in d.counts.items() %}<div class="card"><div class="v">{{ v }}</div><div class="k">{{ k.replace("_", " ") }}</div></div>{% endfor %}
</div>
<h3>Findings overview</h3>
{% if d.results.findings %}
<table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>
{% for k, v in d.findings_by_severity.items() %}<tr><td><span class="pill sev-{{ k }}">{{ k }}</span></td><td>{{ v }}</td></tr>{% endfor %}
</tbody></table>
<p class="muted">Classifications: {% for k, v in d.findings_by_classification.items() %}{{ k }}={{ v }}{% if not loop.last %}, {% endif %}{% endfor %}.
“confirmed” = verified from direct evidence, “observation” = heuristic/informational check, “informational” = inventory/notes. Findings are generally observations, not vulnerability claims.</p>
{% else %}<p class="empty">No findings were recorded for this scan.</p>{% endif %}
<h3>Modules</h3>
<table><thead><tr><th>Module</th><th>Status</th><th>Duration</th><th>Summary</th></tr></thead><tbody>
{% for m in d.module_rows %}<tr><td class="nowrap">{{ m.name }}</td><td>{{ m.status }}</td><td class="nowrap">{{ m.duration_ms if m.duration_ms is not none else "—" }} ms</td><td>{{ m.summary or "—" }}</td></tr>{% endfor %}
</tbody></table>

<!-- 3. TARGET INFORMATION -->
<h2>3. Target information</h2>
<table><tbody>
<tr><th style="width:30%">Target</th><td>{{ d.target.value }}</td></tr>
<tr><th>Kind</th><td>{{ d.target.kind }}</td></tr>
<tr><th>Scan ID</th><td>{{ d.scan.id }}</td></tr>
<tr><th>Profile / mode</th><td>{{ d.scan.profile }} / {{ d.scan.mode }}</td></tr>
<tr><th>Authorized</th><td>{{ "yes" if d.scan.authorized else "no" }}</td></tr>
<tr><th>Requested by</th><td>{{ d.scan.requested_by or "—" }}</td></tr>
<tr><th>Created / finished</th><td>{{ d.scan.created_at or "—" }} → {{ d.scan.finished_at or "—" }}</td></tr>
<tr><th>Scope note</th><td>{{ d.scan.scan_note or d.scan.scope_note or "—" }}</td></tr>
</tbody></table>

<!-- 4. DOMAIN REGISTRATION -->
<h2>4. Domain registration information</h2>
{% if d.results.domain %}
<table><tbody>
<tr><th style="width:30%">Domain</th><td>{{ d.results.domain.name }}</td></tr>
<tr><th>Registrar</th><td>{{ d.results.domain.registrar or "—" }}{% if d.results.domain.registrar_iana_id %} (IANA ID {{ d.results.domain.registrar_iana_id }}){% endif %}</td></tr>
<tr><th>Created / updated / expires</th><td>{{ d.results.domain.created_date or "—" }} · {{ d.results.domain.updated_date or "—" }} · {{ d.results.domain.expiration_date or "—" }}</td></tr>
<tr><th>Statuses</th><td>{{ fmt(d.results.domain.statuses) }}</td></tr>
<tr><th>Nameservers</th><td>{{ fmt(d.results.domain.nameservers) }}</td></tr>
<tr><th>DNSSEC</th><td>{{ "enabled" if d.results.domain.dnssec else ("disabled" if d.results.domain.dnssec is not none else "—") }}{% if d.results.domain.redacted %} · redacted RDAP response{% endif %}</td></tr>
<tr><th>Source</th><td>{{ d.results.domain.source_url or d.results.domain.rdap_source or "RDAP" }}</td></tr>
</tbody></table>
{% else %}<p class="empty">No registration data stored for this scan.</p>{% endif %}

<!-- 5. DNS RECORDS -->
<h2>5. DNS records</h2>
{% if d.results.dns_records %}
<table><thead><tr><th>Type</th><th>Name</th><th>TTL</th><th>Values</th></tr></thead><tbody>
{% for r in d.results.dns_records %}<tr><td class="nowrap">{{ r.record_type }}</td><td><code>{{ r.name }}</code></td><td>{{ r.ttl if r.ttl is not none else "—" }}</td><td>{{ fmt(r.values, 300) }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No DNS records stored for this scan.</p>{% endif %}

<!-- 6. SUBDOMAIN INVENTORY -->
<h2>6. Subdomain inventory</h2>
{% if d.results.subdomains %}
<table><thead><tr><th>Hostname</th><th>DNS status</th><th>IP addresses</th><th>CNAME</th><th>Wildcard</th><th>Sources</th></tr></thead><tbody>
{% for s in d.results.subdomains %}<tr><td><code>{{ s.hostname }}</code></td><td>{{ s.dns_status or "—" }}</td><td>{{ fmt(s.ip_addresses) }}</td><td>{{ fmt(s.cname) }}</td><td>{{ fmt(s.is_wildcard) }}</td><td>{{ fmt(s.discovery_sources) }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No subdomains stored for this scan.</p>{% endif %}

<!-- 7. IP INTELLIGENCE -->
<h2>7. IP intelligence</h2>
{% if d.results.ip_addresses %}
<table><thead><tr><th>IP</th><th>ASN</th><th>AS name</th><th>Prefix</th><th>Country</th><th>PTR</th><th>Cloud provider</th><th>Sources</th></tr></thead><tbody>
{% for ip in d.results.ip_addresses %}<tr><td><code>{{ ip.ip }}</code></td><td class="nowrap">{{ ip.asn or "—" }}</td><td>{{ ip.asn_org or "—" }}</td><td>{{ ip.prefix or "—" }}</td><td>{{ ip.country or "—" }}</td><td>{{ ip.ptr or "—" }}</td><td>{{ ip.cloud_provider or "—" }}</td><td>{{ fmt(ip.sources) }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No IP addresses stored for this scan.</p>{% endif %}

<!-- 8. ASN INFORMATION -->
<h2>8. ASN information</h2>
{% if d.results.asn_information %}
<table><thead><tr><th>ASN</th><th>IP</th><th>Name</th><th>Description</th><th>Country</th><th>Registry</th><th>Prefix</th></tr></thead><tbody>
{% for a in d.results.asn_information %}<tr><td class="nowrap">{{ a.asn }}</td><td><code>{{ a.ip or "—" }}</code></td><td>{{ a.name or "—" }}</td><td>{{ fmt(a.description, 120) }}</td><td>{{ a.country or "—" }}</td><td>{{ a.registry or "—" }}</td><td>{{ a.prefix or "—" }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No ASN information stored for this scan.</p>{% endif %}

<!-- 9. WAF DETECTION -->
<h2>9. WAF detection</h2>
{% if d.results.waf_detections %}
<table><thead><tr><th>URL</th><th>Provider</th><th>Detected</th><th>Confidence</th><th>Method</th><th>Source</th></tr></thead><tbody>
{% for w in d.results.waf_detections %}<tr><td><code>{{ w.url }}</code></td><td>{{ w.provider or "—" }}</td><td>{{ fmt(w.detected) }}</td><td>{{ w.confidence }}</td><td>{{ w.detection_method or "—" }}</td><td>{{ w.source or "—" }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No WAF evaluations stored for this scan.</p>{% endif %}

<!-- 10. CDN DETECTION -->
<h2>10. CDN detection</h2>
{% if d.results.cdn_detections %}
<table><thead><tr><th>Hostname</th><th>Provider</th><th>Detected</th><th>Confidence</th><th>CNAME</th><th>IPs</th></tr></thead><tbody>
{% for c in d.results.cdn_detections %}<tr><td><code>{{ c.hostname }}</code></td><td>{{ c.provider or "—" }}</td><td>{{ fmt(c.detected) }}</td><td>{{ c.confidence }}</td><td>{{ c.cname or "—" }}</td><td>{{ fmt(c.ips) }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No CDN evaluations stored for this scan.</p>{% endif %}

<!-- 11. TECHNOLOGY FINGERPRINTING -->
<h2>11. Technology fingerprinting</h2>
{% if d.results.technologies %}
<table><thead><tr><th>Technology</th><th>Version</th><th>Category</th><th>URL</th><th>Confidence</th><th>Source</th></tr></thead><tbody>
{% for t in d.results.technologies %}<tr><td>{{ t.name }}</td><td>{{ t.version or "—" }}</td><td>{{ t.category or "—" }}</td><td><code>{{ t.url or "—" }}</code></td><td>{{ t.confidence }}</td><td>{{ t.source or "—" }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No technology detections stored for this scan.</p>{% endif %}

<!-- 12. HTTP/HTTPS ANALYSIS -->
<h2>12. HTTP/HTTPS analysis</h2>
{% if d.results.http_analysis %}
<table><thead><tr><th>Host</th><th>HTTPS</th><th>HTTP</th><th>Server</th><th>Redirect to HTTPS</th><th>Missing security headers</th><th>Cookie names</th></tr></thead><tbody>
{% for h in d.results.http_analysis %}<tr><td><code>{{ h.host }}</code></td><td>{{ fmt(h.https_available) }}</td><td>{{ fmt(h.http_available) }}</td><td>{{ h.server or "—" }}</td><td>{{ fmt(h.http_redirects_to_https) }}</td><td>{{ fmt(h.missing_security_headers) }}</td><td>{% for c in (h.security.cookies if h.security else []) %}{{ c.name }}{% if not loop.last %}, {% endif %}{% endfor %}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No HTTP/HTTPS analysis stored for this scan.</p>{% endif %}

<!-- 13. SECURITY HEADERS -->
<h2>13. Security headers assessment</h2>
{% if d.results.security_headers %}
<table><thead><tr><th>Host / URL</th><th>Scheme</th><th>Header</th><th>Assessment</th><th>Severity</th><th>Present</th><th>Observed value</th><th>Technical explanation / remediation</th></tr></thead><tbody>
{% for h in d.results.security_headers %}<tr><td><code>{{ h.hostname }}</code><br><span class="muted">{{ h.url }}</span></td><td>{{ h.scheme }}</td><td>{{ h.header_label }}</td><td>{{ h.assessment.replace("_", " ") }}</td><td><span class="pill sev-{{ h.severity or 'info' }}">{{ h.severity or "info" }}</span></td><td>{{ fmt(h.present) }}</td><td>{% if h.observed_value is not none and h.observed_value != "" %}<code>{{ fmt(h.observed_value, 180) }}</code>{% else %}—{% endif %}</td><td>{{ fmt(h.explanation, 260) }}{% if h.remediation %}<br><strong>Remediation:</strong> {{ fmt(h.remediation, 220) }}{% endif %}</td></tr>{% endfor %}
</tbody></table>
<p class="muted">Assessments distinguish correct, weak, missing, not assessed (for example HSTS on plain HTTP) and assessment errors. Missing or weak headers are context-sensitive hardening observations, not automatically vulnerabilities; limitations are preserved in <code>results.json</code> and the CSV/XLSX exports.</p>
{% else %}<p class="empty">No security headers assessment stored for this scan.</p>{% endif %}

<!-- 14. TLS/SSL ANALYSIS -->
<h2>14. TLS/SSL analysis</h2>
{% if d.results.tls_certificates %}
<table><thead><tr><th>Hostname</th><th>Subject</th><th>Issuer</th><th>Valid until</th><th>Protocols</th><th>HSTS</th><th>Key</th></tr></thead><tbody>
{% for t in d.results.tls_certificates %}<tr><td><code>{{ t.hostname }}</code></td><td>{{ t.subject or "—" }}</td><td>{{ t.issuer or "—" }}</td><td class="nowrap">{{ t.valid_until or "—" }}{% if t.evidence and t.evidence.status and t.evidence.status.expired %} <span class="pill sev-high">expired</span>{% endif %}</td><td>{% for p in t.protocols if p.supported %}{{ p.version }}{% if not loop.last %}, {% endif %}{% endfor %}</td><td>{{ fmt(t.hsts) }}</td><td>{{ t.public_key_type or "—" }} {{ t.key_bits or "" }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No TLS certificates stored for this scan.</p>{% endif %}

<!-- 15. EMAIL SECURITY -->
<h2>15. Email security</h2>
{% if d.results.email_security %}
<table><thead><tr><th>Domain</th><th>MX</th><th>SPF</th><th>DMARC</th><th>DKIM selectors</th><th>DNSSEC</th></tr></thead><tbody>
{% for e in d.results.email_security %}<tr><td><code>{{ e.domain }}</code></td><td>{% for m in e.mx %}{{ m.preference }} {{ m.exchange }}{% if not loop.last %}<br>{% endif %}{% else %}none{% endfor %}</td><td>{% if e.spf %}{{ e.spf.all }} ({{ e.spf.lookups }} lookups){% else %}missing{% endif %}</td><td>{% if e.dmarc %}{{ e.dmarc.policy or "no p=" }}{% if e.dmarc.pct is not none %} · pct {{ e.dmarc.pct }}%{% endif %}{% else %}missing{% endif %}</td><td>{% for x in e.dkim %}{{ x.selector }}{% if not x.key_present %} (no key){% endif %}{% if not loop.last %}, {% endif %}{% else %}none at common selectors{% endfor %}</td><td>{{ fmt(e.dnssec) }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<p class="empty">No email security analysis stored for this scan.</p>{% endif %}

<!-- 16. RELATED ASSETS -->
<h2>16. Related assets</h2>
{% if d.results.related_assets %}
<table><thead><tr><th>Asset</th><th>Type</th><th>Relationship</th><th>Confidence</th><th>Source</th><th>Evidence</th></tr></thead><tbody>
{% for r in d.results.related_assets %}<tr><td><code>{{ r.asset }}</code></td><td>{{ r.asset_type or "—" }}</td><td>{{ r.relationship_type or "—" }}</td><td>{{ r.confidence }}</td><td>{{ r.discovery_source or "—" }}</td><td>{{ fmt(r.evidence, 220) }}</td></tr>{% endfor %}
</tbody></table>
<p class="muted">Derived passively from stored evidence; a relationship does not imply ownership.</p>
{% else %}<p class="empty">No related assets stored for this scan.</p>{% endif %}

<!-- 17. PORT AND SERVICE INVENTORY -->
<h2>17. Port and service inventory (authorized scans)</h2>
{% if d.results.open_ports %}
<table><thead><tr><th>Host IP</th><th>Port</th><th>Proto</th><th>State</th><th>Service</th><th>Product</th><th>Version</th><th>Banner</th><th>Source</th></tr></thead><tbody>
{% for p in d.results.open_ports %}<tr><td><code>{{ p.ip }}</code></td><td>{{ p.port }}</td><td>{{ p.protocol }}</td><td>{{ p.state }}</td><td>{{ p.service or "—" }}</td><td>{{ p.product or "—" }}</td><td>{{ p.version or "—" }}</td><td>{{ fmt(p.banner, 120) }}</td><td>{{ p.source or "—" }}</td></tr>{% endfor %}
</tbody></table>
<p class="muted">Open ports were discovered only in authorized active scans against allowlisted addresses (TCP top-100 ports; naabu + nmap). Inventory only — not a vulnerability assessment.</p>
{% else %}<p class="empty">No open-port inventory stored for this scan (authorized active port scan not run or no open ports found).</p>{% endif %}

<!-- 18. POTENTIAL SECURITY OBSERVATIONS -->
<h2>18. Potential security observations</h2>
{% if d.results.findings %}
<table><thead><tr><th>Finding</th><th>Severity</th><th>Classification</th><th>Confidence</th><th>Module</th><th>Description</th></tr></thead><tbody>
{% for f in d.results.findings %}<tr><td>{{ f.title }}</td><td><span class="pill sev-{{ f.severity or 'info' }}">{{ f.severity or "info" }}</span></td><td>{{ f.classification }}</td><td>{{ f.confidence }}</td><td class="nowrap">{{ f.module or "—" }}</td><td>{{ fmt(f.description, 420) }}</td></tr>{% endfor %}
</tbody></table>
<p class="muted">Classifications: confirmed (direct evidence) · observation (heuristic / informational check) · informational (inventory note).
Items labelled observation or informational are not confirmed vulnerabilities and require human review.</p>
{% else %}<p class="empty">No findings recorded for this scan.</p>{% endif %}

<!-- 19. EVIDENCE -->
<h2>19. Evidence</h2>
{% if d.evidence %}
<table><thead><tr><th>ID</th><th>Module</th><th>Kind</th><th>Source</th><th>Note</th><th>Collected</th></tr></thead><tbody>
{% for e in d.evidence %}<tr><td>{{ e.id }}</td><td class="nowrap">{{ e.module or "—" }}</td><td class="nowrap">{{ e.kind }}</td><td>{{ fmt(e.source, 60) }}</td><td>{{ fmt(e.note, 200) }}</td><td class="nowrap">{{ e.collected_at or "—" }}</td></tr>{% endfor %}
</tbody></table>
<p class="muted">Raw evidence payloads are preserved in <code>evidence/evidence.jsonl</code> and in <code>results.json</code>; the table above is an index ({{ d.evidence|length }} records).</p>
{% else %}<p class="empty">No evidence records stored for this scan.</p>{% endif %}

<!-- 20. DATA SOURCES -->
<h2>20. Data sources</h2>
{% if d.sources %}
<ul>{% for s in d.sources %}<li>{{ s }}</li>{% endfor %}</ul>
{% else %}<p class="empty">No external data sources recorded.</p>{% endif %}
<p class="muted">External tools are optional; missing tools are recorded by their modules and never crash the scan.</p>

<!-- 21. SCAN METHODOLOGY -->
<h2>21. Scan methodology</h2>
<ul>
  <li>Scan profile <strong>{{ d.scan.profile }}</strong> ({{ d.scan.mode }} mode, authorized={{ "yes" if d.scan.authorized else "no" }}) executed by the ReconX orchestrator; each module runs isolated with its own timeouts.</li>
  <li>Passive modules use public registry data (RDAP), DNS lookups (dnspython), certificate transparency (crt.sh), passive subdomain tools when installed, and teams' Cymru whois for ASN data.</li>
  <li>Contact modules (HTTP analysis, security headers assessment, technology fingerprinting, WAF detection, TLS analysis, port scanning) run only in explicit authorized active mode; contacted hosts must resolve to allowlisted public addresses, redirects are scope-checked, and cloud metadata endpoints are never scanned.</li>
  <li>Each module records raw evidence (id, source, timestamp) and findings with classification and confidence; the report is generated only from stored rows.</li>
</ul>

<!-- 22. LIMITATIONS -->
<h2>22. Limitations</h2>
<ul>
  <li>Open ports cover TCP top-100 ports only; UDP is not scanned. Service banners are self-reported by the services.</li>
  <li>TLS handshakes use verification disabled by design for certificate analysis; legacy protocol support depends on local OpenSSL policy; testssl.sh runs only against the apex when installed.</li>
  <li>Subdomain enumeration depends on third-party sources (crt.sh / subfinder / amass / assetfinder) and may be incomplete; results are capped and truncation is reported in module counts.</li>
  <li>CDN/WAF matches are signatures/heuristics (confirmed vs probable); cloud/hosting labels and email-spoofing exposure are heuristics, not confirmed vulnerabilities.</li>
  <li>Security header assessments are context-sensitive observations based on response headers observed during the scan (values bounded to 500 characters); missing HSTS on plain HTTP is not assessed, probe failures are assessment errors, and browser/application policy requires human review.</li>
  <li>Findings describe observations at scan time; infrastructure and certificates change. No exploitation, credential attacks or fuzzing is performed.</li>
  <li>Report content is limited to data stored for this scan; empty sections are shown as “no data”.</li>
</ul>

<div class="footer-note">{{ d.meta.disclaimer }} · Report generated {{ d.meta.generated_at }} · ReconX {{ d.meta.version }}</div>
</body>
</html>
"""
