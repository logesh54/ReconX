"""Authenticated project export/import endpoints."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core.auth import (
    ADMIN_ROLES,
    WRITE_ROLES,
    AuthError,
    record_access_denied,
    record_audit,
    resolve_workspace,
)
from ...core.storage import safe_client_path, sha256_file
from ...core.transfer import (
    MAX_ARCHIVE_COMPRESSED,
    Export,
    TransferError,
    build_export,
    import_bundle,
    store_export,
)
from ...db.models import Client, Project, Scan
from ..deps import get_auth, get_db, get_workspace, peer_of, require_workspace_role
from ..schemas import ExportCreate
from ..serialize import iso

router = APIRouter(tags=["transfers"])
log = logging.getLogger("reconx.api.transfers")


def _fail(status: int, code: str, message: str) -> None:
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _export_item(row: Export) -> dict:
    scope = row.scope_json if isinstance(row.scope_json, dict) else {}
    return {
        "id": row.id, "client_id": row.client_id, "project_id": row.project_id,
        "scan_ids": scope.get("scan_ids") or ([row.scan_id] if row.scan_id else []),
        "filename": row.filename, "format": row.format, "size_bytes": row.size_bytes,
        "sha256": row.sha256, "created_at": iso(row.created_at),
        "download_url": f"/api/exports/{row.id}/download",
    }


def _audit_import_failure(db: Session, workspace, request: Request, *, category: str,
                          status_code: int) -> None:
    """Best-effort safe rejection audit: category/status only, never payload bytes."""
    try:
        record_audit(
            db, "import.failed", actor=workspace.user.username, user_id=workspace.user.id,
            object_type="project", object_id=workspace.project_id,
            detail={"failure_category": str(category)[:64], "status_code": int(status_code)},
            peer=peer_of(request), client_id=workspace.client_id,
            project_id=workspace.project_id, outcome="failure",
        )
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        log.exception("Failed to audit rejected import category=%s", category)


@router.get("/exports")
def list_exports(workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    rows = db.scalars(select(Export).where(
        Export.client_id == workspace.client_id, Export.project_id == workspace.project_id
    ).order_by(Export.id.desc()).limit(100)).all()
    return {"items": [_export_item(r) for r in rows]}


@router.post("/exports", status_code=201)
def create_export(payload: ExportCreate, request: Request,
                  workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    require_workspace_role(workspace, WRITE_ROLES, db=db, action="export project data",
                           object_type="project", object_id=workspace.project_id,
                           request=request)
    client = db.get(Client, workspace.client_id)
    project = db.get(Project, workspace.project_id)
    if client is None or project is None:
        _fail(404, "not_found", "Workspace not found.")
    if payload.scan_ids:
        scans: list[Scan] = []
        seen: set[int] = set()
        for sid in payload.scan_ids:
            if sid in seen:
                continue
            seen.add(sid)
            scan = db.get(Scan, sid)
            if scan is None or scan.client_id != workspace.client_id or scan.project_id != workspace.project_id:
                _fail(404, "not_found", "Scan not found.")
            scans.append(scan)
    else:
        scans = list(db.scalars(select(Scan).where(
            Scan.client_id == workspace.client_id, Scan.project_id == workspace.project_id
        ).order_by(Scan.id).limit(100)).all())
    if not scans:
        _fail(422, "no_scans", "No scans are available in this project to export.")
    try:
        archive, meta = build_export(db, client=client, project=project, scans=scans,
                                     actor_id=workspace.user.id,
                                     actor_username=workspace.user.username)
        row = store_export(db, client_id=client.id, project_id=project.id,
                           scan_id=(scans[0].id if len(scans) == 1 else None),
                           actor_id=workspace.user.id, archive=archive, meta=meta,
                           client_name=client.name, client_slug=client.slug,
                           client_is_legacy=bool(client.is_legacy))
    except TransferError as exc:
        db.rollback()
        _fail(exc.status_code, exc.code, exc.message)
    record_audit(db, "export.create", actor=workspace.user.username, user_id=workspace.user.id,
                 object_type="export", object_id=row.id,
                 detail={"scan_ids": meta["scan_ids"], "counts": meta["counts"],
                         "size_bytes": len(archive), "sha256": meta["sha256"]},
                 peer=peer_of(request), client_id=client.id, project_id=project.id)
    db.commit()
    return _export_item(row)


@router.get("/exports/{export_id}/download")
def download_export(export_id: int, request: Request, auth=Depends(get_auth),
                    db: Session = Depends(get_db)) -> FileResponse:
    row = db.get(Export, export_id)
    if row is None:
        _fail(404, "not_found", "Export not found.")
    try:
        workspace = resolve_workspace(db, auth, row.client_id, row.project_id)
    except AuthError:
        record_access_denied(db, auth, "access.export_denied", "export", export_id,
                             attempted_client_id=row.client_id,
                             attempted_project_id=row.project_id, peer=peer_of(request))
        db.commit()
        _fail(404, "not_found", "Export not found.")
    require_workspace_role(workspace, WRITE_ROLES, db=db, action="download exported data",
                           object_type="export", object_id=export_id, request=request)
    rel = row.path or ""
    if not rel.startswith("exports/"):
        _fail(404, "not_found", "Export file not found.")
    try:
        path = safe_client_path(row.client_id, rel, must_exist=True)
    except (ValueError, FileNotFoundError):
        _fail(404, "not_found", "Export file not found.")
    if sha256_file(path) != row.sha256 or path.stat().st_size != row.size_bytes:
        _fail(409, "integrity_error", "Stored export failed integrity verification.")
    return FileResponse(path, filename=row.filename, media_type="application/zip")


@router.post("/imports", status_code=201)
async def import_project(request: Request, workspace=Depends(get_workspace),
                         db: Session = Depends(get_db)) -> dict:
    try:
        require_workspace_role(workspace, ADMIN_ROLES, db=db, action="import project data",
                               object_type="project", object_id=workspace.project_id,
                               request=request)
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {}
        _audit_import_failure(db, workspace, request,
                              category=str(detail.get("code") or "forbidden"),
                              status_code=exc.status_code)
        raise
    cl = request.headers.get("content-length")
    if cl:
        try:
            if int(cl) > MAX_ARCHIVE_COMPRESSED:
                _audit_import_failure(db, workspace, request, category="archive_too_large",
                                      status_code=413)
                _fail(413, "archive_too_large", "Archive exceeds compressed size limit.")
        except ValueError:
            _audit_import_failure(db, workspace, request, category="invalid_request",
                                  status_code=400)
            _fail(400, "invalid_request", "Invalid Content-Length header.")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > MAX_ARCHIVE_COMPRESSED:
            _audit_import_failure(db, workspace, request, category="archive_too_large",
                                  status_code=413)
            _fail(413, "archive_too_large", "Archive exceeds compressed size limit.")
        chunks.append(chunk)
    blob = b"".join(chunks)
    client = db.get(Client, workspace.client_id)
    project = db.get(Project, workspace.project_id)
    if client is None or project is None:
        _audit_import_failure(db, workspace, request, category="not_found", status_code=404)
        _fail(404, "not_found", "Workspace not found.")
    try:
        result = import_bundle(db, blob=blob, target_client=client, target_project=project,
                               actor=workspace.user, actor_username=workspace.user.username)
    except TransferError as exc:
        db.rollback()
        _audit_import_failure(db, workspace, request, category=exc.code,
                              status_code=exc.status_code)
        _fail(exc.status_code, exc.code, exc.message)
    except Exception:
        db.rollback()
        _audit_import_failure(db, workspace, request, category="internal_error",
                              status_code=500)
        raise
    return result
