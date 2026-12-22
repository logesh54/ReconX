"""Client-specific filesystem storage with strict path and permission controls.

Layout under `~/.local/share/reconx/clients/<client_id>/`:
    client.json
    scans/
    reports/       (DB Report.path entries are relative to this root for legacy
                    compatibility: e.g. `example.com/scan-020/report.html`)
    evidence/
    exports/

SQLite remains the authoritative database. Filesystem paths are always generated
server-side; untrusted path strings are never joined without canonical checks.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from ..paths import clients_dir, data_dir, ensure_data_dirs

_CLIENT_SUBDIRS = ("scans", "reports", "evidence", "exports")


def client_id_int(client_id: int) -> int:
    try:
        cid = int(client_id)
    except (TypeError, ValueError):
        raise ValueError("invalid client id") from None
    if cid <= 0:
        raise ValueError("invalid client id")
    return cid


def client_root(client_id: int) -> Path:
    return clients_dir() / str(client_id_int(client_id))


def client_reports_dir(client_id: int) -> Path:
    return client_root(client_id) / "reports"


def client_exports_dir(client_id: int) -> Path:
    return client_root(client_id) / "exports"


def client_scans_dir(client_id: int) -> Path:
    return client_root(client_id) / "scans"


def client_evidence_dir(client_id: int) -> Path:
    return client_root(client_id) / "evidence"


def _chmod_dir(path: Path) -> None:
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _chmod_file(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_client_storage(client_id: int, *, name: str, slug: str | None = None,
                          is_legacy: bool = False) -> Path:
    """Create/refresh the client storage directory layout with 700/600 permissions."""
    ensure_data_dirs()
    root = clients_dir()
    root.mkdir(parents=True, exist_ok=True)
    _chmod_dir(root)
    croot = client_root(client_id)
    if croot.is_symlink():
        raise ValueError("client storage root must not be a symlink")
    croot.mkdir(parents=True, exist_ok=True)
    _chmod_dir(croot)
    for sub in _CLIENT_SUBDIRS:
        d = croot / sub
        if d.is_symlink():
            raise ValueError(f"client storage {sub} must not be a symlink")
        d.mkdir(parents=True, exist_ok=True)
        _chmod_dir(d)
    meta_path = croot / "client.json"
    if meta_path.is_symlink():
        raise ValueError("client metadata must not be a symlink")
    meta = {
        "client_id": client_id_int(client_id),
        "name": name,
        "slug": slug,
        "legacy": bool(is_legacy),
        "layout": "reconx-client-storage-v1",
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    _chmod_file(meta_path)
    return croot


def _check_no_symlink_components(root: Path, relative: Path) -> None:
    """Reject symlinks anywhere along an existing path under root."""
    cur = root
    for part in relative.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("symlink path component rejected")


def safe_client_path(client_id: int, relative: str, *, must_exist: bool = False) -> Path:
    """Resolve a DB/relative path safely inside the client's storage directory.

    Rejects absolute paths, drive/UNC/backslash paths, NUL/control bytes, `..`,
    symlink components, and anything resolving outside the client root.
    """
    if not isinstance(relative, str) or not relative or "\x00" in relative or "\r" in relative or "\n" in relative:
        raise ValueError("invalid relative path")
    if "\\" in relative:
        raise ValueError("backslash paths rejected")
    rel_path = Path(relative)
    if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
        raise ValueError("path traversal rejected")
    if any(part in ("", ".") or part.strip() != part for part in rel_path.parts):
        raise ValueError("ambiguous path rejected")
    root = client_root(client_id)
    if root.is_symlink():
        raise ValueError("client storage root must not be a symlink")
    root_resolved = root.resolve()
    _check_no_symlink_components(root, rel_path)
    candidate = root / rel_path
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError:
        raise ValueError("path escapes client storage") from None
    if must_exist:
        if candidate.is_symlink() or not candidate.is_file():
            raise FileNotFoundError("file not found")
        if not resolved.is_file():
            raise FileNotFoundError("file not found")
    return resolved


def client_relative_path(client_id: int, path: Path) -> str:
    """Return a POSIX relative path inside a client's storage root."""
    root = client_root(client_id).resolve()
    resolved = path.resolve()
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError:
        raise ValueError("path is outside client storage") from None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_file_verified(src: Path, dest: Path) -> tuple[str, int]:
    """Copy a regular file to dest, fsync-ish write, verify SHA-256, return (sha, size)."""
    if src.is_symlink() or not src.is_file():
        raise ValueError(f"source is not a regular file: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    _chmod_dir(dest.parent)
    if dest.exists() and (dest.is_symlink() or not dest.is_file()):
        raise ValueError(f"destination is not a regular file: {dest}")
    src_hash = sha256_file(src)
    size = src.stat().st_size
    tmp = dest.with_name(dest.name + ".reconx-tmp")
    if tmp.exists() or tmp.is_symlink():
        tmp.unlink()
    with src.open("rb") as fin, tmp.open("wb") as fout:
        for chunk in iter(lambda: fin.read(1 << 20), b""):
            fout.write(chunk)
        fout.flush()
        os.fsync(fout.fileno())
    _chmod_file(tmp)
    if sha256_file(tmp) != src_hash:
        tmp.unlink(missing_ok=True)
        raise ValueError("hash mismatch while copying report file")
    os.replace(tmp, dest)
    _chmod_file(dest)
    return src_hash, size


def copy_legacy_reports_to_client(client_id: int, src_reports: Path, dest_reports: Path) -> dict[str, Any]:
    """Copy existing report tree into a legacy client, verifying SHA-256 per file.

    Original files are left untouched for rollback/recovery. Symlinks are skipped
    and reported (never followed).
    """
    out: dict[str, Any] = {"copied": 0, "bytes": 0, "verified": 0, "skipped_symlinks": 0,
                           "source": str(src_reports), "dest": str(dest_reports)}
    if not src_reports.is_dir():
        return out
    dest_root = dest_reports.resolve()
    for src in sorted(src_reports.rglob("*")):
        if src.is_symlink():
            out["skipped_symlinks"] += 1
            continue
        if not src.is_file():
            continue
        rel = src.relative_to(src_reports)
        if ".." in rel.parts or rel.is_absolute():
            continue
        dest = dest_reports / rel
        if dest_root not in dest.resolve().parent.parents and dest.resolve() != dest_root:
            raise ValueError("legacy report copy escaped destination")
        # Narrower canonical containment: parent must be under destination root.
        try:
            dest.resolve().relative_to(dest_root)
        except ValueError:
            raise ValueError("legacy report copy escaped destination") from None
        src_hash = sha256_file(src)
        if dest.exists():
            if sha256_file(dest) != src_hash:
                raise ValueError(f"existing destination report differs: {rel}")
        else:
            digest, _size = copy_file_verified(src, dest)
            if digest != src_hash:
                raise ValueError(f"copy verification failed: {rel}")
        out["copied"] += 1
        out["verified"] += 1
        out["bytes"] += src.stat().st_size
    return out


def verify_client_storage(client_id: int) -> list[str]:
    """Return a list of permission/path problems for a client storage directory."""
    issues: list[str] = []
    root = client_root(client_id)
    if root.is_symlink():
        return ["client root is a symlink"]
    if not root.is_dir():
        return ["client root missing"]
    for p in [root, *(root / sub for sub in _CLIENT_SUBDIRS)]:
        if p.exists() and (stat.S_IMODE(p.stat().st_mode) & 0o077):
            issues.append(f"{p.name} permissions are not 700")
    meta = root / "client.json"
    if meta.exists() and (stat.S_IMODE(meta.stat().st_mode) & 0o077):
        issues.append("client.json permissions are not 600")
    return issues
