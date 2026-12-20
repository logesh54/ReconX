"""Scan lifecycle API: create, list, detail, cancel, results, graph, logs."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.profiles import get_profile
from ...core.settings import get_settings
from ...core.validation import TargetValidationError, target_allowed, validate_target
from ...db.models import (
    AsnInformation,
    CdnDetection,
    DnsRecord,
    Domain,
    EmailSecurity,
    Evidence,
    Finding,
    IpAddress,
    OpenPort,
    RelatedAsset,
    Scan,
    ScanLog,
    ScanModule,
    Subdomain,
    Target,
    Technology,
    TlsCertificate,
    WafDetection,
    utcnow,
)
from ...modules import registry
from ..deps import get_db
from ..schemas import ScanCreate
from ..serialize import (
    asn_to_dict,
    cdn_to_dict,
    dns_record_to_dict,
    domain_to_dict,
    email_to_dict,
    ip_to_dict,
    log_to_dict,
    row_to_dict,
    scan_to_dict,
    subdomain_to_dict,
    technology_to_dict,
    tls_to_dict,
    waf_to_dict,
)

log = logging.getLogger("reconx.api.scans")
router = APIRouter(tags=["scans"])


def _fail(status: int, code: str, message: str) -> None:
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _client(request: Request) -> str | None:
    return request.client.host if request.client else None


# --------------------------------------------------------------------------- create
@router.post("/scans", status_code=201)
def create_scan(payload: ScanCreate, request: Request, db: Session = Depends(get_db)) -> dict:
    try:
        info = validate_target(payload.target)
    except TargetValidationError as exc:
        _fail(422, exc.code, exc.message)

    settings = get_settings(db)
    allow = settings.get("security.allowed_targets", []) or []
    if not target_allowed(info, allow):
        _fail(
            422, "target_not_allowed",
            f"{info.value} is a non-public address outside the authorized scope. "
            "Add it (CIDR, IP, domain or *.domain) to security.allowed_targets in Settings "
            "if you are authorized to test it.",
        )

    profile_id = (payload.profile or settings.get("scan.default_profile") or "quick_recon").strip()
    if get_profile(profile_id) is None:
        _fail(422, "unknown_profile", f"Unknown scan profile: {profile_id!r}.")

    if payload.mode == "active" and not payload.authorized:
        _fail(
            422, "authorization_required",
            "Active reconnaissance requires explicit authorization confirmation "
            "(authorized=true). Only scan systems you are authorized to test.",
        )

    if payload.modules:
        known = set(registry.registered_names())
        unknown = sorted(m for m in payload.modules if m not in known)
        if unknown:
            _fail(422, "unknown_module", f"Unknown or unavailable module(s): {', '.join(unknown)}.")

    try:
        planned, unavailable, filtered = registry.plan_modules(profile_id, payload.mode, payload.modules)
    except ValueError as exc:
        _fail(422, "invalid_plan", str(exc))

    if not planned:
        _fail(422, "no_modules", "No registered modules would run for this profile and mode.")

    target = db.scalar(select(Target).where(Target.value == info.value))
    if target is None:
        target = Target(kind=info.kind, value=info.value, label=payload.label)
        db.add(target)
        db.flush()
    elif payload.label:
        target.label = payload.label
    target.last_seen_at = utcnow()

    options = {
        "unavailable_modules": unavailable,
        "filtered_modules": filtered,
        "target_flags": list(info.flags),
        "requested_modules": payload.modules or [],
    }
    scan = Scan(
        target_id=target.id,
        target_value=info.value,
        target_kind=info.kind,
        profile=profile_id,
        mode=payload.mode,
        status="queued",
        authorized=bool(payload.authorized),
        scope_note=(payload.scope_note or "").strip() or None,
        requested_by=payload.requested_by,
        options_json=options,
    )
    db.add(scan)
    db.flush()
    for idx, spec in enumerate(planned):
        db.add(ScanModule(
            scan_id=scan.id, name=spec.name, title=spec.title,
            activity=spec.activity, order_index=idx, status="pending",
        ))
    audit(
        db, "scan.create", actor=payload.requested_by, object_type="scan", object_id=scan.id,
        detail={"target": info.value, "profile": profile_id, "mode": payload.mode,
                "modules": [s.name for s in planned], "unavailable": unavailable,
                "authorized": bool(payload.authorized)},
        client=_client(request),
    )
    db.commit()

    request.app.state.orchestrator.submit(scan.id)
    return scan_to_dict(db, scan)


# --------------------------------------------------------------------------- read
@router.get("/scans")
def list_scans(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: str | None = Query(None, max_length=20),
    target: str | None = Query(None, max_length=253),
    db: Session = Depends(get_db),
) -> dict:
    q = select(Scan)
    cq = select(func.count(Scan.id))
    conds = []
    if status:
        conds.append(Scan.status == status)
    if target:
        conds.append(Scan.target_value == target.strip().lower())
    for c in conds:
        q = q.where(c)
        cq = cq.where(c)
    total = int(db.scalar(cq) or 0)
    scans = db.scalars(q.order_by(Scan.id.desc()).offset(offset).limit(limit)).all()
    return {
        "items": [scan_to_dict(db, s) for s in scans],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = db.get(Scan, scan_id)
    if scan is None:
        _fail(404, "not_found", f"Scan {scan_id} not found.")
    return scan_to_dict(db, scan, include_logs=True)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int, request: Request, db: Session = Depends(get_db)) -> dict:
    scan = db.get(Scan, scan_id)
    if scan is None:
        _fail(404, "not_found", f"Scan {scan_id} not found.")
    before = scan.status
    if before in ("completed", "failed", "cancelled"):
        _fail(409, "not_cancellable", f"Scan {scan_id} is already {before}.")

    orch = request.app.state.orchestrator
    result = orch.request_cancel(scan_id)
    if result is None:
        _fail(404, "not_found", f"Scan {scan_id} not found.")
    audit(db, "scan.cancel", actor="web", object_type="scan", object_id=scan_id,
          detail={"previous_status": before, "result": result}, client=_client(request))
    db.commit()
    db.expire_all()
    scan = db.get(Scan, scan_id)
    return scan_to_dict(db, scan, include_logs=True)


@router.get("/scans/{scan_id}/results")
def scan_results(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = db.get(Scan, scan_id)
    if scan is None:
        _fail(404, "not_found", f"Scan {scan_id} not found.")

    def rows(model) -> list[dict]:
        items = db.scalars(
            select(model).where(model.scan_id == scan_id).order_by(model.id)
        ).all()
        return [row_to_dict(r) for r in items]

    domain = db.scalars(
        select(Domain).where(Domain.scan_id == scan_id).order_by(Domain.id.desc())
    ).first()
    evidence_objs = db.scalars(
        select(Evidence).where(Evidence.scan_id == scan_id).order_by(Evidence.id)
    ).all()
    evidence = [row_to_dict(e, drop=()) for e in evidence_objs]
    http_analysis = [
        e.payload_json for e in evidence_objs
        if e.kind == "http_probe" and isinstance(e.payload_json, dict)
    ]
    findings = [
        row_to_dict(f, drop=())
        for f in db.scalars(
            select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.id)
        ).all()
    ]
    return {
        "scan": scan_to_dict(db, scan),
        "domain": domain_to_dict(domain) if domain else None,
        "dns_records": [
            dns_record_to_dict(r)
            for r in db.scalars(
                select(DnsRecord).where(DnsRecord.scan_id == scan_id).order_by(DnsRecord.id)
            ).all()
        ],
        "subdomains": [
            subdomain_to_dict(x)
            for x in db.scalars(
                select(Subdomain).where(Subdomain.scan_id == scan_id).order_by(Subdomain.hostname)
            ).all()
        ],
        "ip_addresses": [
            ip_to_dict(x)
            for x in db.scalars(
                select(IpAddress).where(IpAddress.scan_id == scan_id).order_by(IpAddress.id)
            ).all()
        ],
        "asn_information": [
            asn_to_dict(x)
            for x in db.scalars(
                select(AsnInformation).where(AsnInformation.scan_id == scan_id).order_by(AsnInformation.asn)
            ).all()
        ],
        "http_analysis": http_analysis,
        "waf_detections": [
            waf_to_dict(x)
            for x in db.scalars(
                select(WafDetection).where(WafDetection.scan_id == scan_id).order_by(WafDetection.id)
            ).all()
        ],
        "cdn_detections": [
            cdn_to_dict(x)
            for x in db.scalars(
                select(CdnDetection).where(CdnDetection.scan_id == scan_id).order_by(CdnDetection.hostname)
            ).all()
        ],
        "technologies": [
            technology_to_dict(x)
            for x in db.scalars(
                select(Technology).where(Technology.scan_id == scan_id).order_by(Technology.name)
            ).all()
        ],
        "tls_certificates": [
            tls_to_dict(x)
            for x in db.scalars(
                select(TlsCertificate).where(TlsCertificate.scan_id == scan_id).order_by(TlsCertificate.hostname)
            ).all()
        ],
        "email_security": [
            email_to_dict(x)
            for x in db.scalars(
                select(EmailSecurity).where(EmailSecurity.scan_id == scan_id).order_by(EmailSecurity.domain)
            ).all()
        ],
        "related_assets": rows(RelatedAsset),
        "open_ports": rows(OpenPort),
        "findings": findings,
        "evidence": evidence,
    }


@router.get("/scans/{scan_id}/graph")
def scan_graph(scan_id: int, db: Session = Depends(get_db)) -> dict:
    """Evidence-derived asset graph. Edges exist only when backed by stored data."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        _fail(404, "not_found", f"Scan {scan_id} not found.")

    target_node_id = f"target:{scan.target_value}"
    nodes: dict[str, dict] = {
        target_node_id: {
            "id": target_node_id, "type": "target", "label": scan.target_value,
            "data": {"kind": scan.target_kind, "scan_id": scan_id},
        }
    }
    edges: list[dict] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_edge(src: str, dst: str, rel: str, evidence: str) -> None:
        key = (src, dst, rel)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({"id": f"{rel}:{src}->{dst}", "source": src, "target": dst,
                      "label": rel, "data": {"relationship": rel, "evidence": evidence}})

    for sd in db.scalars(select(Subdomain).where(Subdomain.scan_id == scan_id)).all():
        sid = f"subdomain:{sd.hostname}"
        if sid not in nodes:
            nodes[sid] = {"id": sid, "type": "subdomain", "label": sd.hostname,
                          "data": {"dns_status": sd.dns_status,
                                   "sources": sd.discovery_sources_json or []}}
        add_edge(target_node_id, sid, "subdomain_of", "subdomain_discovery")
        for ip in (sd.ip_addresses_json or []):
            iid = f"ip:{ip}"
            if iid not in nodes:
                nodes[iid] = {"id": iid, "type": "ip", "label": ip, "data": {"ip": ip}}
            add_edge(sid, iid, "resolves_to", "dns_resolution")

    for row in db.scalars(select(IpAddress).where(IpAddress.scan_id == scan_id)).all():
        iid = f"ip:{row.ip}"
        if iid not in nodes:
            nodes[iid] = {"id": iid, "type": "ip", "label": row.ip, "data": {"ip": row.ip}}
        nodes[iid]["data"].update({
            "asn": row.asn, "asn_org": row.asn_org, "country": row.country, "ptr": row.ptr,
            "prefix": row.prefix, "cloud_provider": row.cloud_provider,
        })
        raw = row.raw_json if isinstance(row.raw_json, dict) else {}
        if scan.target_kind in ("ipv4", "ipv6") and row.ip == scan.target_value:
            add_edge(target_node_id, iid, "scanned_address", "ip_intel")
        elif raw.get("origin") == "dns":
            add_edge(target_node_id, iid, "resolves_to", "dns_resolution")

    return {
        "scan_id": scan_id,
        "nodes": list(nodes.values()),
        "edges": edges,
        "note": "Relationships are derived only from collected evidence.",
    }


@router.get("/scans/{scan_id}/log")
def scan_log(
    scan_id: int,
    limit: int = Query(200, ge=1, le=1000),
    since_id: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> dict:
    if db.get(Scan, scan_id) is None:
        _fail(404, "not_found", f"Scan {scan_id} not found.")
    rows = db.scalars(
        select(ScanLog)
        .where(ScanLog.scan_id == scan_id, ScanLog.id > since_id)
        .order_by(ScanLog.id)
        .limit(limit)
    ).all()
    return {"items": [log_to_dict(r) for r in rows]}
