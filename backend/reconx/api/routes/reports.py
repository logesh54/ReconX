"""Reports listing / download (generation arrives in Phase 7).

Report layout on disk:
  <data>/reports/<target>/scan-<NNN>/report.pdf|html|json|*.csv|*.xlsx|evidence/
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse

from ...paths import reports_dir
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
