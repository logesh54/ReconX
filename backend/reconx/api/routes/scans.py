"""Scan lifecycle API: create, list, detail, cancel, results, graph, logs."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.auth import WRITE_ROLES, record_access_denied, record_audit
from ...core.profiles import get_profile
from ...core.settings import get_settings
from ...core.validation import TargetValidationError, target_allowed, validate_target
from ...core.orchestrator import ScanJobContext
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
    SecurityHeader,
    Subdomain,
    Target,
    Technology,
    TlsCertificate,
    WafDetection,
    utcnow,
)
from ...modules import registry
from ..deps import get_db, get_workspace, peer_of, require_workspace_role
from ..schemas import ScanCreate
from ..serialize import (
    asn_to_dict,
    cdn_to_dict,
    dns_record_to_dict,
    domain_to_dict,
    email_to_dict,
    ip_to_dict,
    log_to_dict,
    open_port_to_dict,
    related_asset_to_dict,
    row_to_dict,
    scan_to_dict,
    security_header_to_dict,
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


def _workspace_scan(db: Session, workspace, scan_id: int, request: Request, action: str) -> Scan:
    """Resolve a scan only inside its owning workspace; cross-tenant IDs are 404."""
    scan = db.get(Scan, scan_id)
    if scan is None or scan.client_id != workspace.client_id or scan.project_id != workspace.project_id:
        if scan is not None:
            record_access_denied(db, workspace.user, "access.scan_denied", "scan", scan_id,
                                 attempted_client_id=scan.client_id,
                                 attempted_project_id=scan.project_id,
                                 peer=peer_of(request))
            db.commit()
        _fail(404, "not_found", f"Scan {scan_id} not found.")
    return scan


# --------------------------------------------------------------------------- create
@router.post("/scans", status_code=201)
def create_scan(payload: ScanCreate, request: Request, workspace=Depends(get_workspace),
                db: Session = Depends(get_db)) -> dict:
    require_workspace_role(workspace, WRITE_ROLES, db=db, action="create scans",
                           object_type="project", object_id=workspace.project_id, request=request)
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

    target = db.scalar(select(Target).where(
        Target.client_id == workspace.client_id, Target.project_id == workspace.project_id,
        Target.value == info.value,
    ))
    if target is None:
        target = Target(client_id=workspace.client_id, project_id=workspace.project_id,
                        kind=info.kind, value=info.value, label=payload.label)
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
        client_id=workspace.client_id,
        project_id=workspace.project_id,
        created_by_user_id=workspace.user.id,
        target_id=target.id,
        target_value=info.value,
        target_kind=info.kind,
        profile=profile_id,
        mode=payload.mode,
        status="queued",
        authorized=bool(payload.authorized),
        scope_note=((payload.scope_note or payload.note or "")).strip() or None,
        requested_by=payload.requested_by,
        options_json=options,
    )
    db.add(scan)
    db.flush()
    for idx, spec in enumerate(planned):
        db.add(ScanModule(
            client_id=workspace.client_id, project_id=workspace.project_id,
            scan_id=scan.id, name=spec.name, title=spec.title,
            activity=spec.activity, order_index=idx, status="pending",
        ))
    record_audit(
        db, "scan.create", actor=workspace.user.username, user_id=workspace.user.id,
        object_type="scan", object_id=scan.id,
        detail={"target": info.value, "profile": profile_id, "mode": payload.mode,
                "modules": [s.name for s in planned], "unavailable": unavailable,
                "authorized": bool(payload.authorized)},
        peer=_client(request), client_id=workspace.client_id, project_id=workspace.project_id,
    )
    db.commit()

    job = ScanJobContext(
        scan_id=scan.id, client_id=workspace.client_id, project_id=workspace.project_id,
        initiated_by_user_id=workspace.user.id,
    )
    request.app.state.orchestrator.submit(job)
    return scan_to_dict(db, scan)


# --------------------------------------------------------------------------- read
@router.get("/scans")
def list_scans(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: str | None = Query(None, max_length=20),
    target: str | None = Query(None, max_length=253),
    workspace=Depends(get_workspace),
    db: Session = Depends(get_db),
) -> dict:
    q = select(Scan)
    cq = select(func.count(Scan.id))
    conds = [Scan.client_id == workspace.client_id, Scan.project_id == workspace.project_id]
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
def get_scan(scan_id: int, request: Request, workspace=Depends(get_workspace),
             db: Session = Depends(get_db)) -> dict:
    scan = _workspace_scan(db, workspace, scan_id, request, "view scan")
    return scan_to_dict(db, scan, include_logs=True)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int, request: Request, workspace=Depends(get_workspace),
                db: Session = Depends(get_db)) -> dict:
    scan = _workspace_scan(db, workspace, scan_id, request, "cancel scan")
    require_workspace_role(workspace, WRITE_ROLES, db=db, action="cancel scans",
                           object_type="scan", object_id=scan.id, request=request)
    before = scan.status
    if before in ("completed", "failed", "cancelled"):
        _fail(409, "not_cancellable", f"Scan {scan_id} is already {before}.")

    orch = request.app.state.orchestrator
    result = orch.request_cancel(scan_id)
    if result is None:
        _fail(404, "not_found", f"Scan {scan_id} not found.")
    record_audit(db, "scan.cancel", actor=workspace.user.username, user_id=workspace.user.id,
                 object_type="scan", object_id=scan_id,
                 detail={"previous_status": before, "result": result},
                 peer=_client(request), client_id=workspace.client_id, project_id=workspace.project_id)
    db.commit()
    db.expire_all()
    scan = db.get(Scan, scan_id)
    return scan_to_dict(db, scan, include_logs=True)


@router.get("/scans/{scan_id}/results")
def scan_results(scan_id: int, request: Request, workspace=Depends(get_workspace),
                 db: Session = Depends(get_db)) -> dict:
    scan = _workspace_scan(db, workspace, scan_id, request, "view scan results")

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
        "security_headers": [
            security_header_to_dict(x)
            for x in db.scalars(
                select(SecurityHeader).where(SecurityHeader.scan_id == scan_id)
                .order_by(SecurityHeader.hostname, SecurityHeader.scheme, SecurityHeader.id)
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
        "related_assets": [
            related_asset_to_dict(x)
            for x in db.scalars(
                select(RelatedAsset).where(RelatedAsset.scan_id == scan_id).order_by(RelatedAsset.asset)
            ).all()
        ],
        "open_ports": [
            open_port_to_dict(x)
            for x in db.scalars(
                select(OpenPort).where(OpenPort.scan_id == scan_id).order_by(OpenPort.ip, OpenPort.port)
            ).all()
        ],
        "findings": findings,
        "evidence": evidence,
    }


@router.get("/scans/{scan_id}/graph")
def scan_graph(scan_id: int, request: Request, workspace=Depends(get_workspace),
               db: Session = Depends(get_db)) -> dict:
    """Evidence-derived asset graph. Edges exist only when backed by stored data."""
    scan = _workspace_scan(db, workspace, scan_id, request, "view scan graph")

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

    # ---- Phase 4-6 enrichment: CDN, WAF, technologies, certificates, ports, related assets
    from urllib.parse import urlparse as _urlparse

    def _host_from_url(url: str | None) -> str:
        try:
            return (_urlparse(url or "").hostname or "").lower()
        except ValueError:
            return ""

    def host_node(hostname: str) -> str:
        host = (hostname or "").strip().lower()
        if host == scan.target_value:
            return target_node_id
        sid = f"subdomain:{host}"
        if sid not in nodes:
            nodes[sid] = {"id": sid, "type": "subdomain", "label": host,
                          "data": {"dns_status": None, "sources": [], "enriched": True}}
        return sid

    for cdn_row in db.scalars(select(CdnDetection).where(CdnDetection.scan_id == scan_id)).all():
        if cdn_row.detected and cdn_row.provider:
            pid = f"cdn:{cdn_row.provider}"
            if pid not in nodes:
                nodes[pid] = {"id": pid, "type": "cdn", "label": f"CDN: {cdn_row.provider}",
                              "data": {"provider": cdn_row.provider}}
            add_edge(host_node(cdn_row.hostname), pid, "served_via_cdn", "cdn_detection")

    for waf_row in db.scalars(select(WafDetection).where(WafDetection.scan_id == scan_id)).all():
        host = _host_from_url(waf_row.url)
        if waf_row.detected and waf_row.provider and host:
            pid = f"waf:{waf_row.provider}"
            if pid not in nodes:
                nodes[pid] = {"id": pid, "type": "waf", "label": f"WAF: {waf_row.provider}",
                              "data": {"provider": waf_row.provider}}
            add_edge(host_node(host), pid, "protected_by_waf", "waf_detection")

    tech_edges = 0
    for t in db.scalars(select(Technology).where(Technology.scan_id == scan_id).order_by(Technology.id)).all():
        host = _host_from_url(t.url)
        if not host or t.confidence != "confirmed" or tech_edges >= 30:
            continue
        tid = f"tech:{(t.name or '').lower()}"
        if tid not in nodes:
            nodes[tid] = {"id": tid, "type": "technology", "label": t.name,
                          "data": {"name": t.name, "version": t.version, "category": t.category}}
        add_edge(host_node(host), tid, "uses_technology", "tech_fingerprint")
        tech_edges += 1

    for cert in db.scalars(select(TlsCertificate).where(TlsCertificate.scan_id == scan_id)).all():
        cid = f"certificate:{cert.id}"
        nodes[cid] = {"id": cid, "type": "certificate", "label": cert.subject or cert.hostname,
                      "data": {"hostname": cert.hostname, "issuer": cert.issuer,
                               "valid_until": cert.valid_until, "san": cert.san_json or [],
                               "hsts": cert.hsts}}
        add_edge(host_node(cert.hostname), cid, "presents_certificate", "tls_analysis")

    # Ports are service endpoints, not per-host duplicates: one node per
    # protocol/port aggregates every exposing IP (with ips/host_count in data)
    # and each IP links to that shared endpoint. This avoids repeated
    # "443/tcp https" cards when several IPs expose the same service.
    port_rows = db.scalars(
        select(OpenPort)
        .where(OpenPort.scan_id == scan_id)
        .order_by(OpenPort.ip, OpenPort.protocol, OpenPort.port, OpenPort.id)
    ).all()
    ports_by_key: dict[tuple[str, int], list[OpenPort]] = {}
    for op in port_rows:
        iid = f"ip:{op.ip}"
        if iid not in nodes:
            nodes[iid] = {"id": iid, "type": "ip", "label": op.ip, "data": {"ip": op.ip}}
        proto = (op.protocol or "tcp").lower()
        ports_by_key.setdefault((proto, int(op.port)), []).append(op)

    for (proto, port), rows in ports_by_key.items():
        ips = sorted({r.ip for r in rows})
        services = sorted({r.service for r in rows if r.service})
        products = sorted({r.product for r in rows if r.product})
        versions = sorted({r.version for r in rows if r.version})
        states = sorted({r.state for r in rows if r.state})
        first = rows[0]
        pid = f"port:{proto}:{port}"
        label = f"{port}/{proto}" + (f" {services[0]}" if len(services) == 1 else "")
        nodes[pid] = {
            "id": pid,
            "type": "port",
            "label": label,
            "data": {
                "port": port,
                "protocol": proto,
                "state": states[0] if len(states) == 1 else (", ".join(states) or first.state),
                "service": services[0] if len(services) == 1 else (", ".join(services) or first.service),
                "product": products[0] if len(products) == 1 else (", ".join(products) or first.product),
                "version": versions[0] if len(versions) == 1 else (", ".join(versions) or first.version),
                "services": services,
                "products": products,
                "versions": versions,
                "states": states,
                "ips": ips,
                "host_count": len(ips),
            },
        }
        for ip in ips:
            add_edge(f"ip:{ip}", pid, "exposes", "port_service")

    for ra in db.scalars(select(RelatedAsset).where(RelatedAsset.scan_id == scan_id)).all():
        rid = f"related:{ra.asset_type}:{ra.asset}"
        if rid not in nodes:
            nodes[rid] = {"id": rid, "type": "related", "label": ra.asset,
                          "data": {"asset_type": ra.asset_type, "relationship": ra.relationship_type,
                                   "confidence": ra.confidence, "discovery_source": ra.discovery_source}}
        add_edge(target_node_id, rid, ra.relationship_type or "related_asset", "related_assets")

    return {
        "scan_id": scan_id,
        "nodes": list(nodes.values()),
        "edges": edges,
        "note": "Relationships are derived only from collected evidence.",
    }


@router.get("/scans/{scan_id}/log")
def scan_log(
    scan_id: int,
    request: Request,
    limit: int = Query(200, ge=1, le=1000),
    since_id: int = Query(0, ge=0),
    workspace=Depends(get_workspace),
    db: Session = Depends(get_db),
) -> dict:
    _workspace_scan(db, workspace, scan_id, request, "view scan log")
    rows = db.scalars(
        select(ScanLog)
        .where(ScanLog.scan_id == scan_id, ScanLog.id > since_id)
        .order_by(ScanLog.id)
        .limit(limit)
    ).all()
    return {"items": [log_to_dict(r) for r in rows]}
