"""Phase 7: Report generation - HTML/PDF/JSON/CSV/XLSX, evidence folder, API, errors."""

from __future__ import annotations

import hashlib
import io
import json
import time
from pathlib import Path

from openpyxl import load_workbook

from conftest import REAL_REPORT_RENDER_PDF

from reconx import PHASE, __version__
from reconx.core import reporting
from reconx.core.storage import client_reports_dir


def wait_scan(client, scan_id: int, timeout: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        r = client.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200
        last = r.json()
        if last["status"] in ("completed", "failed", "cancelled"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} did not finish: {last}")


def run_passive_chain(client, target: str = "example.com") -> dict:
    r = client.post("/api/scans", json={
        "target": target, "profile": "custom",
        "modules": ["domain_intel", "dns_intel", "subdomain_discovery", "ip_intel",
                    "cdn_detection", "email_security", "related_assets"],
    })
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def _reports_root(client) -> Path:
    return client_reports_dir(client._reconx_auth["client_id"])


def download(client, rel_path: str):
    listing = client.get("/api/reports").json()
    for group in listing.get("items", []):
        for f in group["files"]:
            if f["rel_path"] == rel_path:
                return client.get(f"/api/reports/{f['id']}/download")
    return client.get("/api/reports/999999/download")


def test_generate_full_bundle(client):
    scan = run_passive_chain(client)
    sid = scan["id"]
    r = client.post(f"/api/scans/{sid}/reports")
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["scan_id"] == sid and out["target"] == "example.com"
    assert out["formats"] == ["html", "json", "csv", "xlsx", "pdf"]
    assert out["pdf_generated"] is True and out["warnings"] == []
    assert out["directory"] == f"example.com/scan-{sid:03d}"
    names = {f["name"] for f in out["files"]}
    assert {"report.html", "report.pdf", "results.json", "report.xlsx", "subdomains.csv", "dns.csv",
            "findings.csv", "open_ports.csv", "evidence.jsonl", "index.csv", "manifest.json"} <= names
    for f in out["files"]:
        path = _reports_root(client) / f["rel_path"]
        assert path.is_file(), f["rel_path"]
        assert path.stat().st_size == f["size_bytes"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == f["sha256"]

    root = _reports_root(client) / "example.com" / f"scan-{sid:03d}"
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["scan_id"] == sid and manifest["target"] == "example.com"
    assert manifest["version"] == __version__ and manifest["warnings"] == []
    assert set(manifest["formats"]) == {"html", "json", "csv", "xlsx", "pdf"}
    mfiles = {f["path"]: f for f in manifest["files"]}
    assert "report.html" in mfiles and "evidence/evidence.jsonl" in mfiles
    for p, meta in mfiles.items():
        data = (root / p).read_bytes()
        assert len(data) == meta["size_bytes"]
        assert hashlib.sha256(data).hexdigest() == meta["sha256"]

    res = client.get(f"/api/scans/{sid}/results").json()
    html = download(client, f"example.com/scan-{sid:03d}/report.html")
    assert html.status_code == 200
    text = html.text
    assert "<title>Reconnaissance Report — example.com</title>" in text
    assert f"ReconX {__version__}" in text and f"Phase {PHASE}" in text
    for heading in ("2. Executive summary", "3. Target information", "4. Domain registration information",
                    "5. DNS records", "6. Subdomain inventory", "7. IP intelligence", "8. ASN information",
                    "9. WAF detection", "10. CDN detection", "11. Technology fingerprinting",
                    "12. HTTP/HTTPS analysis", "13. Security headers assessment",
                    "14. TLS/SSL analysis", "15. Email security",
                    "16. Related assets", "17. Port and service inventory", "18. Potential security observations",
                    "19. Evidence", "20. Data sources", "21. Scan methodology", "22. Limitations"):
        assert heading in text, heading
    assert "example-dns.net" in text
    assert "No open-port inventory stored for this scan" in text
    assert f"Scan #{sid}" in text
    assert "No findings, evidence or" in text or "No findings, evidence" in text

    payload = download(client, f"example.com/scan-{sid:03d}/results.json")
    data = json.loads(payload.text)
    assert data["meta"]["version"] == __version__ and data["meta"]["phase"] == PHASE
    assert data["scan"]["id"] == sid and data["target"]["value"] == "example.com"
    assert data["counts"]["subdomains"] == len(res["subdomains"]) > 0
    assert len(data["evidence"]) == len(res["evidence"])
    assert data["results"]["domain"]["name"] == "example.com"
    assert any(r["asset"] == "example-dns.net" for r in data["results"]["related_assets"])

    ev_lines = (root / "evidence" / "evidence.jsonl").read_text().strip().splitlines()
    assert len(ev_lines) == len(res["evidence"])
    first = json.loads(ev_lines[0])
    assert {"id", "module", "kind", "payload_json", "collected_at"} <= set(first)
    idx_text = (root / "evidence" / "index.csv").read_text().splitlines()
    assert len(idx_text) == len(res["evidence"]) + 1
    assert idx_text[0].startswith("id,module,kind,source,")

    csv_text = download(client, f"example.com/scan-{sid:03d}/subdomains.csv").text
    assert len(csv_text.strip().splitlines()) == len(res["subdomains"]) + 1
    assert "hostname" in csv_text.splitlines()[0]
    assert "dns_status" in csv_text.splitlines()[0]
    dns_csv = download(client, f"example.com/scan-{sid:03d}/dns.csv").text
    assert len(dns_csv.strip().splitlines()) == len(res["dns_records"]) + 1

    xlsx = download(client, f"example.com/scan-{sid:03d}/report.xlsx")
    wb = load_workbook(io.BytesIO(xlsx.content))
    for sheet in ("Summary", "Modules", "Findings", "Domain", "DNS Records", "Subdomains",
                  "IP Addresses", "ASN", "CDN", "Security Headers", "Email Security", "Related Assets",
                  "Open Ports", "Evidence Index"):
        assert sheet in wb.sheetnames, sheet
    sub_sheet = wb["Subdomains"]
    assert sub_sheet.max_row == len(res["subdomains"]) + 1
    sub_headers = [c.value for c in sub_sheet[1]]
    assert "hostname" in sub_headers and "dns_status" in sub_headers
    summary_vals = {row[0].value: row[1].value for row in wb["Summary"].iter_rows(min_row=2)}
    assert str(summary_vals["target"]) == "example.com" and int(summary_vals["scan_id"]) == sid

    pdf = download(client, f"example.com/scan-{sid:03d}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")

    listing = client.get("/api/reports").json()
    group = next(g for g in listing["items"] if g["target"] == "example.com" and g["scan_id"] == sid)
    rels = {f["rel_path"] for f in group["files"]}
    assert f"example.com/scan-{sid:03d}/report.html" in rels
    assert f"example.com/scan-{sid:03d}/evidence/evidence.jsonl" in rels

    audit = client.get("/api/audit").json()["items"]
    act = next(a for a in audit if a["action"] == "report.generate")
    assert act["object_id"] == str(sid) and act["detail"]["pdf_generated"] is True


def test_generate_formats_subset(client):
    scan = run_passive_chain(client)
    sid = scan["id"]
    r = client.post(f"/api/scans/{sid}/reports", json={"formats": ["json", "csv"]})
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["formats"] == ["json", "csv"] and out["pdf_generated"] is False
    names = {f["name"] for f in out["files"]}
    assert {"results.json", "subdomains.csv", "dns.csv", "evidence.jsonl", "index.csv", "manifest.json"} <= names
    assert "report.html" not in names and "report.pdf" not in names and "report.xlsx" not in names
    root = _reports_root(client) / "example.com" / f"scan-{sid:03d}"
    assert not (root / "report.html").exists() and (root / "results.json").is_file()


def test_generate_pdf_failure_warns_but_keeps_bundle(client, monkeypatch):
    scan = run_passive_chain(client)
    sid = scan["id"]

    def boom(html: str) -> bytes:
        raise RuntimeError("WeasyPrint unavailable: no libpango")

    monkeypatch.setattr(reporting, "render_pdf", boom)
    r = client.post(f"/api/scans/{sid}/reports", json={"formats": ["html", "pdf", "json"]})
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["pdf_generated"] is False
    assert out["warnings"] == ["PDF report not generated: WeasyPrint unavailable: no libpango"]
    names = {f["name"] for f in out["files"]}
    assert "report.html" in names and "results.json" in names and "report.pdf" not in names
    root = _reports_root(client) / "example.com" / f"scan-{sid:03d}"
    assert not (root / "report.pdf").exists() and (root / "report.html").is_file()
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["warnings"] == out["warnings"]


def test_regenerate_replaces_previous_files(client):
    scan = run_passive_chain(client)
    sid = scan["id"]
    client.post(f"/api/scans/{sid}/reports", json={"formats": ["html"]})
    root = _reports_root(client) / "example.com" / f"scan-{sid:03d}"
    assert (root / "report.html").is_file()
    r = client.post(f"/api/scans/{sid}/reports", json={"formats": ["json"]})
    assert r.status_code == 201
    assert not (root / "report.html").exists()
    assert (root / "results.json").is_file()
    names = {f["name"] for f in r.json()["files"]}
    assert "report.html" not in names and "results.json" in names


def test_report_validation_errors(client):
    scan = run_passive_chain(client)
    sid = scan["id"]
    r = client.post(f"/api/scans/{sid}/reports", json={"formats": ["docx"]})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "unknown_format"
    r2 = client.post("/api/scans/999999/reports")
    assert r2.status_code == 404 and r2.json()["detail"]["code"] == "not_found"
    # path traversal / missing file are refused
    assert download(client, "../reconx.db").status_code == 404
    assert download(client, "example.com/does-not-exist.html").status_code == 404


def test_report_only_for_completed_scans(client):
    from reconx.db.models import Scan

    done = run_passive_chain(client)
    with client.app.state.session_factory() as db:
        base = db.get(Scan, done["id"])
        running = Scan(target_id=base.target_id, target_value="pending.test", target_kind="domain",
                       profile="quick_recon", mode="passive", status="running",
                       requested_by="web", authorized=False,
                       client_id=base.client_id, project_id=base.project_id,
                       created_by_user_id=base.created_by_user_id)
        db.add(running)
        db.commit()
        rid = running.id
    r = client.post(f"/api/scans/{rid}/reports")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "scan_not_completed"
    assert "running" in r.json()["detail"]["message"]


def test_real_render_pdf_produces_pdf_bytes():
    html = "<html><body><h1>ReconX PDF render test</h1><p>Evidence-backed report.</p></body></html>"
    pdf = REAL_REPORT_RENDER_PDF(html)
    assert isinstance(pdf, bytes) and pdf.startswith(b"%PDF")
    assert len(pdf) > 400


def test_report_helpers_sanitize_and_csv():
    assert reporting.sanitize_target("../../etc/passwd") == "etc_passwd"
    assert reporting.sanitize_target("exa mple.com") == "exa_mple.com"
    assert reporting.sanitize_target("") == "unknown"
    csv_text = reporting.rows_to_csv([{"a": 1, "b": {"x": [1, 2]}, "c": None, "d": True}])
    assert csv_text.splitlines()[0] == "a,b,c,d"
    assert '{""x"": [1, 2]}' in csv_text
    assert ",," in csv_text and "true" in csv_text
    assert reporting.rows_to_csv([]) == ""
    assert reporting.rows_to_csv([{"hostname": "a.example", "ips": ["1.1.1.1", "2.2.2.2"]}]).count("a.example") == 1
