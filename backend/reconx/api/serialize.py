"""Serialization helpers for API responses (timestamps are always UTC ISO-8601)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import Scan, ScanLog, ScanModule


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def duration_ms(start: datetime | None, end: datetime | None) -> int | None:
    if start is None or end is None:
        return None
    return max(0, int((_as_utc(end) - _as_utc(start)).total_seconds() * 1000))


def module_to_dict(m: ScanModule) -> dict:
    details = m.details_json if isinstance(m.details_json, dict) else None
    counts = (details or {}).get("counts") or {}
    return {
        "id": m.id,
        "name": m.name,
        "title": m.title,
        "activity": m.activity,
        "order_index": m.order_index,
        "status": m.status,
        "created_at": iso(m.created_at),
        "started_at": iso(m.started_at),
        "finished_at": iso(m.finished_at),
        "duration_ms": m.duration_ms,
        "summary": m.summary,
        "error": m.error,
        "counts": counts,
        "details": details,
    }


def log_to_dict(l: ScanLog) -> dict:
    return {
        "id": l.id,
        "ts": iso(l.created_at),
        "module": l.module,
        "level": l.level,
        "message": l.message,
    }


def progress_of(mods: list[ScanModule]) -> dict:
    total = len(mods)
    done = sum(1 for m in mods if m.status in ("completed", "failed", "skipped", "cancelled"))
    return {
        "total": total,
        "done": done,
        "percent": 0 if total == 0 else int(round(done * 100 / total)),
    }


def scan_to_dict(db: Session, scan: Scan, *, include_modules: bool = True,
                 include_logs: bool = False, full_logs: bool = False) -> dict:
    mods = db.scalars(
        select(ScanModule)
        .where(ScanModule.scan_id == scan.id)
        .order_by(ScanModule.order_index, ScanModule.id)
    ).all()
    data = {
        "id": scan.id,
        "client_id": getattr(scan, "client_id", None),
        "project_id": getattr(scan, "project_id", None),
        "created_by_user_id": getattr(scan, "created_by_user_id", None),
        "target": scan.target_value,
        "target_kind": scan.target_kind,
        "profile": scan.profile,
        "mode": scan.mode,
        "status": scan.status,
        "authorized": scan.authorized,
        "scope_note": scan.scope_note,
        "requested_by": scan.requested_by,
        "cancel_requested": scan.cancel_requested,
        "error": scan.error,
        "options": scan.options_json or {},
        "created_at": iso(scan.created_at),
        "started_at": iso(scan.started_at),
        "finished_at": iso(scan.finished_at),
        "duration_ms": scan.duration_ms if hasattr(scan, "duration_ms") else duration_ms(scan.started_at, scan.finished_at),
        "progress": progress_of(mods),
    }
    if include_modules:
        data["modules"] = [module_to_dict(m) for m in mods]
    if include_logs:
        q = select(ScanLog).where(ScanLog.scan_id == scan.id).order_by(ScanLog.id.desc())
        q = q.limit(1000) if full_logs else q.limit(100)
        logs = list(reversed(db.scalars(q).all()))
        data["logs"] = [log_to_dict(l) for l in logs]
    return data


def domain_to_dict(d) -> dict:
    return {
        "id": d.id,
        "scan_id": d.scan_id,
        "name": d.name,
        "registrar": d.registrar,
        "registrar_iana_id": d.registrar_iana_id,
        "registrar_url": d.registrar_url,
        "created_date": d.created_date,
        "updated_date": d.updated_date,
        "expiration_date": d.expiration_date,
        "statuses": d.statuses_json or [],
        "nameservers": d.nameservers_json or [],
        "dnssec": d.dnssec,
        "redacted": bool(d.redacted),
        "source_url": d.rdap_source,
        "fetched_at": iso(d.fetched_at),
    }


def dns_record_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "name": r.name,
        "record_type": r.record_type,
        "ttl": r.ttl,
        "values": r.values_json or [],
        "source": r.source,
        "collected_at": iso(r.collected_at),
    }


def subdomain_to_dict(s) -> dict:
    return {
        "id": s.id,
        "scan_id": s.scan_id,
        "hostname": s.hostname,
        "discovery_sources": s.discovery_sources_json or [],
        "dns_status": s.dns_status,
        "ip_addresses": s.ip_addresses_json or [],
        "cname": s.cname_json or [],
        "is_wildcard": bool(s.is_wildcard),
        "first_seen_at": iso(s.first_seen_at),
        "last_seen_at": iso(s.last_seen_at),
        "resolved_at": iso(s.resolved_at),
        "evidence": s.evidence_json or {},
    }


def ip_to_dict(r) -> dict:
    raw = r.raw_json if isinstance(r.raw_json, dict) else {}
    sources = [k for k in ("rdap", "cymru", "ipinfo") if raw.get(k)]
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "ip": r.ip,
        "version": r.version,
        "is_global": r.is_global,
        "ptr": r.ptr,
        "asn": r.asn,
        "asn_org": r.asn_org,
        "isp": r.isp,
        "prefix": r.prefix,
        "country": r.country,
        "region": r.region,
        "city": r.city,
        "is_hosting": r.is_hosting,
        "cloud_provider": r.cloud_provider,
        "sources": sources,
        "collected_at": iso(r.collected_at),
    }


def waf_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "url": r.url,
        "provider": r.provider,
        "detected": bool(r.detected),
        "confidence": r.confidence,
        "detection_method": r.detection_method,
        "source": r.source,
        "evidence": r.evidence_json or {},
        "collected_at": iso(r.collected_at),
    }


def cdn_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "hostname": r.hostname,
        "provider": r.provider,
        "detected": bool(r.detected),
        "confidence": r.confidence,
        "cname": r.cname,
        "ips": r.ips_json or [],
        "evidence": r.evidence_json or {},
        "source": r.source,
        "collected_at": iso(r.collected_at),
    }


def security_header_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "hostname": r.hostname,
        "url": r.url,
        "scheme": r.scheme,
        "header_name": r.header_name,
        "header_label": r.header_label,
        "present": bool(r.present),
        "observed_value": r.observed_value,
        "assessment": r.assessment,
        "severity": r.severity,
        "explanation": r.explanation,
        "impact": r.impact,
        "remediation": r.remediation,
        "limitation": r.limitation,
        "evidence_id": r.evidence_id,
        "source": r.source,
        "collected_at": iso(r.collected_at),
    }


def technology_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "url": r.url,
        "name": r.name,
        "category": r.category,
        "version": r.version,
        "confidence": r.confidence,
        "source": r.source,
        "evidence": r.evidence_json or {},
        "collected_at": iso(r.collected_at),
    }


def asn_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "ip": r.ip,
        "asn": r.asn,
        "name": r.name,
        "description": r.description,
        "country": r.country,
        "registry": r.registry_name,
        "prefix": r.prefix,
        "source": r.source,
        "collected_at": iso(r.collected_at),
    }


def tls_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "hostname": r.hostname,
        "port": r.port,
        "subject": r.subject,
        "issuer": r.issuer,
        "san": list(r.san_json or []),
        "valid_from": r.valid_from,
        "valid_until": r.valid_until,
        "signature_algorithm": r.signature_algorithm,
        "public_key_type": r.public_key_type,
        "key_bits": r.key_bits,
        "chain": list(r.chain_json or []),
        "protocols": list(r.protocols_json or []),
        "ciphers": list(r.ciphers_json or []),
        "hsts": r.hsts,
        "source": r.source,
        "evidence": r.raw_json or {},
        "collected_at": iso(r.collected_at),
    }


def email_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "domain": r.domain,
        "mx": list(r.mx_json or []),
        "spf": r.spf_json,
        "dmarc": r.dmarc_json,
        "dkim": list(r.dkim_json or []),
        "dnssec": r.dnssec,
        "observations": r.observations_json or {},
        "collected_at": iso(r.collected_at),
    }


def open_port_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "ip": r.ip,
        "port": r.port,
        "protocol": r.protocol,
        "state": r.state,
        "service": r.service,
        "product": r.product,
        "version": r.version,
        "banner": r.banner,
        "source": r.source,
        "collected_at": iso(r.collected_at),
    }


def related_asset_to_dict(r) -> dict:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "asset": r.asset,
        "asset_type": r.asset_type,
        "relationship_type": r.relationship_type,
        "discovery_source": r.discovery_source,
        "evidence": r.evidence_json or {},
        "confidence": r.confidence,
        "collected_at": iso(r.collected_at),
    }


def row_to_dict(obj, *, drop: tuple[str, ...] = ("raw_json",)) -> dict:
    """Generic ORM row serializer for result tables."""
    out: dict = {}
    for col in obj.__table__.columns.keys():
        if col in drop:
            continue
        val = getattr(obj, col)
        if isinstance(val, datetime):
            out[col] = iso(val)
        else:
            out[col] = val
    return out
