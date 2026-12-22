"""Secure authenticated project export/import bundles.

Bundle format is a fixed-name ZIP archive containing exactly:
  manifest.json  - schema version, bundle SHA-256/size, file list
  bundle.json    - export timestamp, source ownership metadata, scan rows

Security properties:
  * no raw SQLite, settings, users, sessions, secrets or other clients
  * in-memory ZIP inspection; never extract()/extractall() to disk
  * fixed allowlisted entry names; traversal/symlink/duplicate/encrypted entries rejected
  * compressed/uncompressed/per-entry/ratio limits (zip-bomb protection)
  * every manifest SHA-256/size verified before JSON parsing
  * imports allocate new internal IDs and never overwrite existing records
  * exports/imports are audited and stored under client-specific storage
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..api.serialize import iso
from ..db.models import (
    Client,
    AsnInformation,
    CdnDetection,
    DnsRecord,
    Domain,
    EmailSecurity,
    Evidence,
    Export,
    Finding,
    IpAddress,
    OpenPort,
    RelatedAsset,
    Report,
    Scan,
    ScanModule,
    SecurityHeader,
    Subdomain,
    Target,
    Technology,
    TlsCertificate,
    WafDetection,
    utcnow,
)
from .auth import record_audit
from .storage import (
    client_exports_dir,
    client_relative_path,
    ensure_client_storage,
    safe_client_path,
    sha256_file,
)

BUNDLE_SCHEMA = "reconx-project-bundle"
BUNDLE_VERSION = 1
MANIFEST_SCHEMA = "reconx-export-manifest"
MAX_ARCHIVE_COMPRESSED = 20 * 1024 * 1024       # 20 MiB uploaded ZIP
MAX_ARCHIVE_UNCOMPRESSED = 100 * 1024 * 1024    # 100 MiB declared/read total
MAX_ENTRY_UNCOMPRESSED = 50 * 1024 * 1024       # 50 MiB per entry
MAX_COMPRESSION_RATIO = 200.0                   # uncompressed / compressed ratio
MAX_ENTRIES = 4
ALLOWED_ENTRIES = {"manifest.json", "bundle.json"}

# Tables exported per scan, in dependency-safe order for import.
EXPORT_MODELS = [
    ("domains", Domain), ("dns_records", DnsRecord), ("subdomains", Subdomain),
    ("ip_addresses", IpAddress), ("asn_information", AsnInformation),
    ("waf_detections", WafDetection), ("cdn_detections", CdnDetection),
    ("security_headers", SecurityHeader), ("technologies", Technology),
    ("tls_certificates", TlsCertificate), ("email_security", EmailSecurity),
    ("related_assets", RelatedAsset), ("open_ports", OpenPort),
    ("findings", Finding), ("evidence", Evidence),
]
IMPORT_MODELS = {key: cls for key, cls in EXPORT_MODELS}
SKIP_FIELDS = {"id", "client_id", "project_id", "scan_id", "target_id"}


class TransferError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def _row_for_export(obj) -> dict[str, Any]:
    out: dict[str, Any] = {"original_id": obj.id}
    for col in obj.__table__.columns:
        name = col.name
        if name in SKIP_FIELDS:
            continue
        val = getattr(obj, name)
        if isinstance(val, datetime):
            out[name] = iso(val)
        else:
            out[name] = val
    return out


def _parse_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    try:
        text = str(value)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _row_from_import(model, data: dict[str, Any]) -> Any:
    if not isinstance(data, dict):
        raise TransferError(422, "invalid_bundle", "Bundle row is not an object.")
    kwargs: dict[str, Any] = {}
    for col in model.__table__.columns:
        name = col.name
        if name in SKIP_FIELDS:
            continue
        if name not in data:
            continue
        val = data[name]
        try:
            pytype = col.type.python_type
        except Exception:
            pytype = object
        if pytype is datetime:
            kwargs[name] = _parse_dt(val)
        elif pytype is bool:
            kwargs[name] = bool(val)
        elif pytype is int:
            try:
                kwargs[name] = None if val is None else int(val)
            except (TypeError, ValueError):
                raise TransferError(422, "invalid_bundle", f"Invalid integer for {name}.") from None
        else:
            kwargs[name] = val
    return model(**kwargs)


def build_export(db: Session, *, client: Any, project: Any, scans: list[Scan],
                 actor_id: int, actor_username: str, exported_at: datetime | None = None) -> tuple[bytes, dict[str, Any]]:
    if not scans:
        raise TransferError(422, "no_scans", "Select at least one scan in this project to export.")
    exported_at = exported_at or utcnow()
    bundle_scans: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for scan in scans:
        if scan.client_id != client.id or scan.project_id != project.id:
            raise TransferError(404, "not_found", "Scan not found.")
        entry: dict[str, Any] = {
            "original_scan_id": scan.id,
            "source_client_id": client.id,
            "source_project_id": project.id,
            "target_value": scan.target_value,
            "target_kind": scan.target_kind,
            "profile": scan.profile,
            "mode": scan.mode,
            "status": scan.status,
            "authorized": bool(scan.authorized),
            "scope_note": scan.scope_note,
            "requested_by": scan.requested_by,
            "options_json": scan.options_json or {},
            "created_at": iso(scan.created_at),
            "started_at": iso(scan.started_at),
            "finished_at": iso(scan.finished_at),
            "modules": [],
            "rows": {},
        }
        for mod in db.scalars(select(ScanModule).where(ScanModule.scan_id == scan.id).order_by(ScanModule.order_index, ScanModule.id)).all():
            entry["modules"].append({
                "name": mod.name, "title": mod.title, "activity": mod.activity,
                "order_index": mod.order_index, "status": mod.status,
                "started_at": iso(mod.started_at), "finished_at": iso(mod.finished_at),
                "duration_ms": mod.duration_ms, "summary": mod.summary,
                "error": mod.error, "details_json": mod.details_json,
            })
        counts["scans"] = counts.get("scans", 0) + 1
        for key, model in EXPORT_MODELS:
            rows = db.scalars(select(model).where(model.scan_id == scan.id).order_by(model.id)).all()
            entry["rows"][key] = [_row_for_export(r) for r in rows]
            counts[key] = counts.get(key, 0) + len(rows)
        bundle_scans.append(entry)

    bundle = {
        "schema": BUNDLE_SCHEMA,
        "schema_version": BUNDLE_VERSION,
        "exported_at": iso(exported_at),
        "source": {
            "client_id": client.id, "client_name": client.name,
            "project_id": project.id, "project_name": project.name,
        },
        "scans": bundle_scans,
        "counts": counts,
    }
    bundle_bytes = json.dumps(bundle, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "schema_version": BUNDLE_VERSION,
        "exported_at": iso(exported_at),
        "file_count": 1,
        "files": [{"path": "bundle.json", "size_bytes": len(bundle_bytes), "sha256": _sha256(bundle_bytes)}],
        "bundle_sha256": _sha256(bundle_bytes),
    }
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zi = zipfile.ZipInfo("manifest.json", date_time=(exported_at.year, exported_at.month, exported_at.day,
                                                         exported_at.hour, exported_at.minute, exported_at.second))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(zi, manifest_bytes)
        bi = zipfile.ZipInfo("bundle.json", date_time=zi.date_time)
        bi.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(bi, bundle_bytes)
    archive = out.getvalue()
    meta = {
        "exported_at": iso(exported_at), "counts": counts,
        "scan_ids": [s.id for s in scans], "sha256": _sha256(archive),
        "size_bytes": len(archive), "filename": f"reconx-export-c{client.id}-p{project.id}-{exported_at.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}.zip",
    }
    return archive, meta


def store_export(db: Session, *, client_id: int, project_id: int, scan_id: int | None,
                 actor_id: int, archive: bytes, meta: dict[str, Any],
                 client_name: str, client_slug: str, client_is_legacy: bool = False) -> Export:
    ensure_client_storage(client_id, name=client_name, slug=client_slug,
                          is_legacy=client_is_legacy)
    exports_dir = client_exports_dir(client_id)
    if exports_dir.is_symlink():
        raise TransferError(500, "storage_error", "Client export directory is invalid.")
    filename = meta["filename"]
    if "/" in filename or "\\" in filename or filename.startswith(".") or "\x00" in filename:
        raise TransferError(500, "storage_error", "Invalid generated export filename.")
    target = exports_dir / filename
    if target.exists() or target.is_symlink():
        raise TransferError(500, "storage_error", "Export filename collision.")
    tmp = exports_dir / (filename + ".tmp")
    with tmp.open("wb") as f:
        f.write(archive)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    rel = client_relative_path(client_id, target)
    row = Export(
        client_id=client_id, project_id=project_id, scan_id=scan_id,
        created_by_user_id=actor_id, filename=filename, path=rel,
        format="zip", size_bytes=len(archive), sha256=meta["sha256"],
        scope_json={"scan_ids": meta["scan_ids"], "counts": meta["counts"],
                    "source_exported_at": meta["exported_at"]},
    )
    db.add(row)
    db.flush()
    return row


def _read_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, remaining: list[int]) -> bytes:
    if info.flag_bits & 0x1:
        raise TransferError(422, "encrypted_archive", "Encrypted ZIP entries are not allowed.")
    mode = (info.external_attr >> 16) & 0o170000
    if mode == stat.S_IFLNK:
        raise TransferError(422, "symlink_entry", "Symlink archive entries are rejected.")
    # Never trust metadata: enforce both declared and actual streaming limits.
    if info.file_size > MAX_ENTRY_UNCOMPRESSED:
        raise TransferError(413, "archive_too_large", "Archive entry exceeds uncompressed size limit.")
    ratio = (info.file_size / max(1, info.compress_size)) if info.compress_size else 0.0
    if ratio > MAX_COMPRESSION_RATIO and info.file_size > 4096:
        raise TransferError(422, "compression_ratio", "Archive compression ratio exceeds the allowed limit.")
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info, "r") as f:
            while True:
                chunk = f.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                remaining[0] -= len(chunk)
                if remaining[0] < 0:
                    raise TransferError(413, "archive_too_large", "Archive exceeds uncompressed size limit.")
                if total > MAX_ENTRY_UNCOMPRESSED:
                    raise TransferError(413, "archive_too_large", "Archive entry exceeds uncompressed size limit.")
                chunks.append(chunk)
    except TransferError:
        raise
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
        raise TransferError(422, "malformed_archive", f"Malformed ZIP archive: {type(exc).__name__}") from None
    if total != info.file_size:
        raise TransferError(422, "malformed_archive", "ZIP entry size does not match its header.")
    return b"".join(chunks)


def parse_archive(blob: bytes) -> dict[str, Any]:
    if not blob or len(blob) > MAX_ARCHIVE_COMPRESSED:
        raise TransferError(413, "archive_too_large", "Archive exceeds compressed size limit.")
    if not zipfile.is_zipfile(io.BytesIO(blob)):
        raise TransferError(422, "invalid_archive", "Import requires a ReconX ZIP export bundle (raw databases are rejected).")
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob), "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise TransferError(422, "malformed_archive", f"Malformed ZIP archive: {type(exc).__name__}") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise TransferError(413, "archive_too_many_entries", "Archive contains too many entries.")
        names = [i.filename for i in infos]
        if len(names) != len(set(names)):
            raise TransferError(422, "duplicate_entry", "Archive contains duplicate entries.")
        for info in infos:
            name = info.filename
            if (not name or name.startswith("/") or "\\" in name or "\x00" in name
                    or ".." in name.split("/") or info.is_dir() or name not in ALLOWED_ENTRIES):
                raise TransferError(422, "unexpected_entry", "Archive contains an unexpected entry.")
            if (info.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                raise TransferError(422, "symlink_entry", "Symlink archive entries are rejected.")
            if info.file_size > MAX_ENTRY_UNCOMPRESSED:
                raise TransferError(413, "archive_too_large", "Archive entry exceeds uncompressed size limit.")
            ratio = (info.file_size / max(1, info.compress_size)) if info.compress_size else 0.0
            if ratio > MAX_COMPRESSION_RATIO and info.file_size > 4096:
                raise TransferError(422, "compression_ratio", "Archive compression ratio exceeds the allowed limit.")
        declared_total = sum(i.file_size for i in infos)
        if declared_total > MAX_ARCHIVE_UNCOMPRESSED:
            raise TransferError(413, "archive_too_large", "Archive exceeds total uncompressed size limit.")
        if set(names) != ALLOWED_ENTRIES:
            raise TransferError(422, "unexpected_entry", "Archive must contain manifest.json and bundle.json.")
        by_name = {i.filename: i for i in infos}
        remaining = [MAX_ARCHIVE_UNCOMPRESSED]
        manifest_blob = _read_zip_entry(zf, by_name["manifest.json"], remaining)
        bundle_blob = _read_zip_entry(zf, by_name["bundle.json"], remaining)

    try:
        manifest = json.loads(manifest_blob.decode("utf-8"))
    except Exception:
        raise TransferError(422, "malformed_manifest", "manifest.json is not valid JSON.") from None
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise TransferError(422, "unknown_schema", "Unknown manifest schema.")
    if manifest.get("schema_version") != BUNDLE_VERSION:
        raise TransferError(422, "unknown_schema", "Unsupported manifest schema version.")
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) != 1 or not isinstance(files[0], dict):
        raise TransferError(422, "malformed_manifest", "Manifest file list is invalid.")
    entry = files[0]
    if entry.get("path") != "bundle.json":
        raise TransferError(422, "malformed_manifest", "Manifest references an unexpected file.")
    if entry.get("size_bytes") != len(bundle_blob) or entry.get("sha256") != _sha256(bundle_blob):
        raise TransferError(422, "manifest_mismatch", "Bundle SHA-256/size does not match manifest.")
    if manifest.get("bundle_sha256") not in (None, _sha256(bundle_blob)):
        raise TransferError(422, "manifest_mismatch", "Bundle SHA-256 does not match manifest.")
    if manifest.get("file_count") not in (None, 1):
        raise TransferError(422, "malformed_manifest", "Manifest file count is invalid.")
    try:
        bundle = json.loads(bundle_blob.decode("utf-8"))
    except Exception:
        raise TransferError(422, "malformed_bundle", "bundle.json is not valid JSON.") from None
    if not isinstance(bundle, dict) or bundle.get("schema") != BUNDLE_SCHEMA:
        raise TransferError(422, "unknown_schema", "Unknown bundle schema.")
    if bundle.get("schema_version") != BUNDLE_VERSION:
        raise TransferError(422, "unknown_schema", "Unsupported bundle schema version.")
    return bundle


def _validate_bundle_metadata(bundle: dict[str, Any]) -> tuple[int, int, list[dict[str, Any]]]:
    source = bundle.get("source")
    if not isinstance(source, dict):
        raise TransferError(422, "invalid_ownership", "Bundle source ownership metadata is missing.")
    scid, spid = source.get("client_id"), source.get("project_id")
    if not isinstance(scid, int) or not isinstance(spid, int) or scid <= 0 or spid <= 0:
        raise TransferError(422, "invalid_ownership", "Bundle source ownership metadata is invalid.")
    scans = bundle.get("scans")
    if not isinstance(scans, list) or not scans or len(scans) > 100:
        raise TransferError(422, "invalid_bundle", "Bundle must contain 1-100 scans.")
    for entry in scans:
        if not isinstance(entry, dict):
            raise TransferError(422, "invalid_bundle", "Bundle scan entry is invalid.")
        if entry.get("source_client_id") != scid or entry.get("source_project_id") != spid:
            raise TransferError(422, "invalid_ownership", "Bundle scan ownership metadata does not match its source.")
        if not isinstance(entry.get("original_scan_id"), int):
            raise TransferError(422, "invalid_bundle", "Bundle scan is missing its original scan ID.")
        if not isinstance(entry.get("target_value"), str) or not isinstance(entry.get("target_kind"), str):
            raise TransferError(422, "invalid_bundle", "Bundle scan target metadata is invalid.")
        rows = entry.get("rows")
        if not isinstance(rows, dict):
            raise TransferError(422, "invalid_bundle", "Bundle scan rows are invalid.")
        for key in rows:
            if key not in IMPORT_MODELS:
                raise TransferError(422, "invalid_bundle", "Bundle contains an unknown data section.")
            if not isinstance(rows[key], list) or len(rows[key]) > 20000:
                raise TransferError(422, "invalid_bundle", "Bundle row section is invalid or too large.")
    return scid, spid, scans


def import_bundle(db: Session, *, blob: bytes, target_client: Any, target_project: Any,
                  actor, actor_username: str) -> dict[str, Any]:
    """Validate and import a ZIP bundle into an explicit authorized workspace."""
    bundle = parse_archive(blob)
    scid, spid, entries = _validate_bundle_metadata(bundle)
    imported_at = utcnow()
    created_scans: list[Scan] = []
    new_evidence_ids: dict[int, int] = {}
    total_rows = 0
    original_scan_ids: list[int] = []

    # Target records are scoped to the destination workspace; scanning target
    # syntax and ownership are never copied from the source client.
    target_cache: dict[tuple[str, str], Target] = {}
    for entry in entries:
        tv, tk = entry["target_value"], entry["target_kind"]
        if tk not in ("domain", "ipv4", "ipv6") or not tv or len(tv) > 253:
            raise TransferError(422, "invalid_bundle", "Bundle target metadata is invalid.")
        key = (tk, tv)
        if key not in target_cache:
            target = db.scalar(select(Target).where(
                Target.client_id == target_client.id, Target.project_id == target_project.id,
                Target.value == tv,
            ))
            if target is None:
                target = Target(client_id=target_client.id, project_id=target_project.id,
                                kind=tk, value=tv)
                db.add(target)
                db.flush()
            target_cache[key] = target
        target = target_cache[key]
        created_at = _parse_dt(entry.get("created_at")) or imported_at
        scan = Scan(
            client_id=target_client.id, project_id=target_project.id, target_id=target.id,
            created_by_user_id=actor.id, target_value=tv, target_kind=tk,
            profile=str(entry.get("profile") or "imported")[:48],
            mode=entry.get("mode") if entry.get("mode") in ("passive", "active") else "passive",
            status="completed",
            authorized=bool(entry.get("authorized")),
            scope_note=(str(entry["scope_note"])[:500] if entry.get("scope_note") else None),
            requested_by="import", cancel_requested=False,
            options_json={
                "import": {
                    "source_client_id": scid, "source_project_id": spid,
                    "original_scan_id": entry["original_scan_id"],
                    "exported_at": bundle.get("exported_at"), "imported_at": iso(imported_at),
                    "imported_by_user_id": actor.id,
                },
                "original_options": entry.get("options_json") or {},
            },
            error=None, started_at=_parse_dt(entry.get("started_at")),
            finished_at=_parse_dt(entry.get("finished_at")) or imported_at,
            created_at=created_at,
        )
        db.add(scan)
        db.flush()
        created_scans.append(scan)
        original_scan_ids.append(int(entry["original_scan_id"]))
        for m in entry.get("modules") or []:
            if not isinstance(m, dict):
                raise TransferError(422, "invalid_bundle", "Bundle module entry is invalid.")
            db.add(ScanModule(
                client_id=target_client.id, project_id=target_project.id,
                scan_id=scan.id, name=str(m.get("name") or "unknown")[:64],
                title=str(m.get("title") or "")[:120],
                activity=str(m.get("activity") or "passive")[:16],
                order_index=int(m.get("order_index") or 0),
                status=str(m.get("status") or "completed")[:16],
                started_at=_parse_dt(m.get("started_at")), finished_at=_parse_dt(m.get("finished_at")),
                duration_ms=(int(m["duration_ms"]) if m.get("duration_ms") is not None else None),
                summary=(str(m["summary"])[:2000] if m.get("summary") is not None else None),
                error=m.get("error"), details_json=m.get("details_json") if isinstance(m.get("details_json"), dict) else None,
            ))
        rows = entry["rows"]
        # Evidence first so finding/header evidence references can be remapped.
        for data in rows.get("evidence", []):
            ev = _row_from_import(Evidence, data)
            ev.client_id, ev.project_id, ev.scan_id = target_client.id, target_project.id, scan.id
            ev.created_at = _parse_dt(data.get("created_at")) or ev.created_at or imported_at
            if data.get("original_id") is not None and ev.collected_at is None:
                ev.collected_at = ev.created_at
            db.add(ev)
            db.flush()
            if data.get("original_id") is not None:
                new_evidence_ids[int(data["original_id"])] = ev.id
            total_rows += 1
        for key, model in EXPORT_MODELS:
            if key == "evidence":
                continue
            for data in rows.get(key, []):
                obj = _row_from_import(model, data)
                obj.client_id, obj.project_id, obj.scan_id = target_client.id, target_project.id, scan.id
                if model is Domain:
                    obj.target_id = target.id
                if model in (Finding, SecurityHeader) and obj.evidence_id is not None:
                    obj.evidence_id = new_evidence_ids.get(int(obj.evidence_id))
                obj.created_at = _parse_dt(data.get("created_at")) or obj.created_at or imported_at
                db.add(obj)
                db.flush()
                total_rows += 1
    # Deferred ownership FKs on children were validated by composite FKs; final
    # audit records provenance without overwriting or deleting any source data.
    record_audit(db, "import.create", actor=actor_username, user_id=actor.id,
                 object_type="project", object_id=target_project.id,
                 detail={"source_client_id": scid, "source_project_id": spid,
                         "original_scan_ids": original_scan_ids,
                         "new_scan_ids": [s.id for s in created_scans], "rows": total_rows},
                 client_id=target_client.id, project_id=target_project.id)
    db.commit()
    return {
        "imported": True, "source_client_id": scid, "source_project_id": spid,
        "client_id": target_client.id, "project_id": target_project.id,
        "scan_ids": [s.id for s in created_scans], "original_scan_ids": original_scan_ids,
        "rows": total_rows, "imported_at": iso(imported_at),
    }


__all__ = [
    "TransferError", "build_export", "store_export", "parse_archive", "import_bundle",
    "MAX_ARCHIVE_COMPRESSED", "MAX_ARCHIVE_UNCOMPRESSED",
]
