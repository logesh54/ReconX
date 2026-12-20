"""Reports listing / download (generation arrives in Phase 7).

Report layout on disk:
  <data>/reports/<target>/scan-<NNN>/report.pdf|html|json|*.csv|*.xlsx|evidence/
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.compare import CompareError, compare_scans
from ...core.reporting import ReportError, generate_report
from ...paths import reports_dir
from ..deps import get_db
from ..schemas import ReportGenerate
from ..serialize import iso

log = logging.getLogger("reconx.api.reports")
router = APIRouter(tags=["reports"])


@router.get("/reports")
def list_reports() -> dict:
    root = reports_dir()
    items: list[dict] = []
    if root.is_dir():
        for target_dir in sorted((p for p in root.iterdir() if p.is_dir()), key=lambda p: p.name):
            for scan_dir in sorted((p for p in target_dir.iterdir() if p.is_dir()), key=lambda p: p.name):
                files = []
                for f in sorted(scan_dir.rglob("*")):
                    if f.is_file():
                        st = f.stat()
                        files.append({
                            "name": f.name,
                            "rel_path": str(f.relative_to(root)),
                            "size_bytes": st.st_size,
                            "modified_at": iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)),
                        })
                if files:
                    items.append({"target": target_dir.name, "scan": scan_dir.name, "files": files})
    return {"items": items, "reports_dir": str(root)}


@router.get("/reports/file")
def report_file(path: str = Query(..., min_length=1, max_length=500)) -> FileResponse:
    root = reports_dir().resolve()
    candidate = (root / path).resolve()
    if root not in candidate.parents or not candidate.is_file():
        raise HTTPException(status_code=404, detail={"code": "not_found", "message": "Report file not found."})
    return FileResponse(candidate)


@router.post("/scans/{scan_id}/reports", status_code=201)
def create_scan_report(scan_id: int, request: Request, payload: ReportGenerate | None = None,
                       db: Session = Depends(get_db)) -> dict:
    """Generate (or regenerate) the full report bundle for a completed scan."""
    formats = payload.formats if payload is not None else None
    try:
        result = generate_report(db, scan_id, formats=formats)
    except ReportError as exc:
        raise HTTPException(status_code=exc.status_code,
                            detail={"code": exc.code, "message": exc.message}) from None
    audit(db, "report.generate", actor="web", object_type="scan", object_id=scan_id,
          detail={"directory": result["directory"], "pdf_generated": result["pdf_generated"],
                  "warnings": result["warnings"], "files": len(result["files"])},
          client=request.client.host if request.client else None)
    db.commit()
    log.info("Report generated for scan %s in %s", scan_id, result["directory"])
    return result


@router.get("/scans/{base_id}/compare/{other_id}")
def compare_two_scans(base_id: int, other_id: int, db: Session = Depends(get_db)) -> dict:
    """Compare two completed scans of the same target (base = older, other = newer)."""
    try:
        return compare_scans(db, base_id, other_id)
    except CompareError as exc:
        raise HTTPException(status_code=exc.status_code,
                            detail={"code": exc.code, "message": exc.message}) from None
