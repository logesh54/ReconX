"""Tenant-scoped report listing, generation and DB-ID-based downloads."""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core.auth import AuthError, WRITE_ROLES, record_access_denied, record_audit, resolve_workspace
from ...core.compare import CompareError, compare_scans
from ...core.reporting import ReportError, generate_report
from ...core.storage import safe_client_path
from ...db.models import Report, Scan, ScanComparison
from ..deps import get_auth, get_db, get_workspace, peer_of, require_workspace_role
from ..schemas import ReportGenerate
from ..serialize import iso

log = logging.getLogger("reconx.api.reports")
router = APIRouter(tags=["reports"])


def _fail(status: int, code: str, message: str) -> None:
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _workspace_scan(db: Session, workspace, scan_id: int, request: Request) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.client_id != workspace.client_id or scan.project_id != workspace.project_id:
        if scan is not None:
            record_access_denied(db, workspace.user, "access.scan_denied", "scan", scan_id,
                                 attempted_client_id=scan.client_id,
                                 attempted_project_id=scan.project_id, peer=peer_of(request))
            db.commit()
        _fail(404, "not_found", f"Scan {scan_id} not found.")
    return scan


@router.get("/reports")
def list_reports(limit: int = Query(100, ge=1, le=500), workspace=Depends(get_workspace),
                 db: Session = Depends(get_db)) -> dict:
    """List generated report files from DB ownership only (never arbitrary FS paths)."""
    rows = db.scalars(
        select(Report).join(Scan, Scan.id == Report.scan_id)
        .where(Report.client_id == workspace.client_id, Report.project_id == workspace.project_id,
               Scan.client_id == workspace.client_id, Scan.project_id == workspace.project_id)
        .order_by(Report.scan_id.desc(), Report.id).limit(limit * 30)
    ).all()
    grouped: dict[int, dict] = {}
    for r in rows:
        g = grouped.get(r.scan_id)
        if g is None:
            scan = db.get(Scan, r.scan_id)
            if scan is None or len(grouped) >= limit:
                continue
            g = {"scan_id": r.scan_id, "target": scan.target_value, "files": []}
            grouped[r.scan_id] = g
        g["files"].append({
            "id": r.id, "format": r.format, "name": Path(r.path).name,
            "rel_path": r.path, "size_bytes": r.size_bytes,
            "generated_at": iso(r.generated_at), "status": r.status,
            "download_url": f"/api/reports/{r.id}/download",
        })
    return {"items": list(grouped.values())}


@router.get("/reports/{report_id}/download")
def report_file(report_id: int, request: Request, auth=Depends(get_auth),
                db: Session = Depends(get_db)) -> FileResponse:
    row = db.get(Report, report_id)
    if row is None:
        _fail(404, "not_found", "Report file not found.")
    try:
        workspace = resolve_workspace(db, auth, row.client_id, row.project_id)
    except AuthError:
        record_access_denied(db, auth, "access.report_denied", "report", report_id,
                             attempted_client_id=row.client_id,
                             attempted_project_id=row.project_id, peer=peer_of(request))
        db.commit()
        _fail(404, "not_found", "Report file not found.")
    # DB paths are relative to reports root (`example.com/scan-020/report.html`);
    # resolve under clients/<id>/reports and require canonical containment.
    rel = (row.path or "").lstrip("/")
    if not rel or rel.startswith("exports/") or ".." in Path(rel).parts:
        _fail(404, "not_found", "Report file not found.")
    try:
        path = safe_client_path(row.client_id, f"reports/{rel}", must_exist=True)
    except (ValueError, FileNotFoundError):
        _fail(404, "not_found", "Report file not found.")
    from ...core.storage import client_reports_dir
    root = client_reports_dir(row.client_id).resolve()
    try:
        path.relative_to(root)
    except ValueError:
        _fail(404, "not_found", "Report file not found.")
    if path.is_symlink() or not path.is_file():
        _fail(404, "not_found", "Report file not found.")
    return FileResponse(path, filename=path.name)


@router.post("/scans/{scan_id}/reports", status_code=201)
def create_scan_report(scan_id: int, request: Request, payload: ReportGenerate | None = None,
                       workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    """Generate (or regenerate) the report bundle for a completed scan in the active workspace."""
    scan = _workspace_scan(db, workspace, scan_id, request)
    require_workspace_role(workspace, WRITE_ROLES, db=db, action="generate reports",
                           object_type="scan", object_id=scan.id, request=request)
    formats = payload.formats if payload is not None else None
    try:
        result = generate_report(db, scan_id, formats=formats)
    except ReportError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status_code,
                            detail={"code": exc.code, "message": exc.message}) from None
    record_audit(db, "report.generate", actor=workspace.user.username, user_id=workspace.user.id,
                 object_type="scan", object_id=scan_id,
                 detail={"directory": result["directory"], "pdf_generated": result["pdf_generated"],
                         "warnings": result["warnings"], "files": len(result["files"])},
                 peer=peer_of(request), client_id=workspace.client_id, project_id=workspace.project_id)
    db.commit()
    log.info("Report generated for scan %s in %s", scan_id, result["directory"])
    return result


@router.get("/scans/{base_id}/compare/{other_id}")
def compare_two_scans(base_id: int, other_id: int, request: Request,
                      workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    """Compare two completed scans of the same target inside the active workspace."""
    base = _workspace_scan(db, workspace, base_id, request)
    other = _workspace_scan(db, workspace, other_id, request)
    if base.id == other.id:
        pass
    try:
        result = compare_scans(db, base_id, other_id)
    except CompareError as exc:
        raise HTTPException(status_code=exc.status_code,
                            detail={"code": exc.code, "message": exc.message}) from None
    counts = result.get("summary", {}).get("totals") or {}
    row = ScanComparison(
        client_id=workspace.client_id, project_id=workspace.project_id,
        base_scan_id=base.id, other_scan_id=other.id,
        created_by_user_id=workspace.user.id, counts_json=counts,
    )
    db.add(row)
    record_audit(db, "scan.compare", actor=workspace.user.username, user_id=workspace.user.id,
                 object_type="scan", object_id=f"{base.id}:{other.id}",
                 detail={"base_scan_id": base.id, "other_scan_id": other.id, "totals": counts},
                 peer=peer_of(request), client_id=workspace.client_id, project_id=workspace.project_id)
    db.commit()
    result["comparison_id"] = row.id
    return result
