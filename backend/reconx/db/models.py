"""SQLAlchemy ORM models for ReconX (22 tables).

Conventions:
  * every table has a surrogate integer primary key
  * every row carries UTC timestamps (`created_at`, plus domain-specific ones)
  * scan-scoped tables point at `scans.id` with ON DELETE CASCADE so removing a
    scan cleanly removes its snapshot data
  * evidence/source/timestamp fields are first-class: later phases only write
    data they can attribute to a source
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class IdMixin:
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)


class CreatedAtMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


# --------------------------------------------------------------------------
# Core scan model
# --------------------------------------------------------------------------
class Target(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "targets"

    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # domain|ipv4|ipv6
    value: Mapped[str] = mapped_column(String(253), nullable=False, unique=True, index=True)
    label: Mapped[str | None] = mapped_column(String(120))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Scan(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_target_created", "target_id", "created_at"),
        Index("ix_scans_status", "status"),
    )

    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False
    )
    target_value: Mapped[str] = mapped_column(String(253), nullable=False)
    target_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    profile: Mapped[str] = mapped_column(String(48), nullable=False)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="passive")  # passive|active
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued", index=True)
    # queued | running | completed | failed | cancelled
    authorized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scope_note: Mapped[str | None] = mapped_column(Text)
    requested_by: Mapped[str] = mapped_column(String(16), nullable=False, default="web")  # web|cli
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    options_json: Mapped[dict | None] = mapped_column(JSON)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ScanModule(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "scan_modules"
    __table_args__ = (Index("ix_scan_modules_scan_order", "scan_id", "order_index"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    activity: Mapped[str] = mapped_column(String(16), nullable=False, default="passive")
    order_index: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    # pending | running | completed | failed | skipped | cancelled
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    summary: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    details_json: Mapped[dict | None] = mapped_column(JSON)


class ScanLog(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "scan_logs"
    __table_args__ = (Index("ix_scan_logs_scan_created", "scan_id", "created_at"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    module: Mapped[str | None] = mapped_column(String(64))
    level: Mapped[str] = mapped_column(String(10), nullable=False, default="INFO")
    message: Mapped[str] = mapped_column(Text, nullable=False)


# --------------------------------------------------------------------------
# Reconnaissance result tables (populated from Phase 2 onwards)
# --------------------------------------------------------------------------
class Domain(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "domains"

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[int | None] = mapped_column(ForeignKey("targets.id", ondelete="SET NULL"))
    name: Mapped[str] = mapped_column(String(253), nullable=False)
    rdap_source: Mapped[str | None] = mapped_column(String(200))
    registrar: Mapped[str | None] = mapped_column(String(200))
    registrar_iana_id: Mapped[str | None] = mapped_column(String(32))
    registrar_url: Mapped[str | None] = mapped_column(String(300))
    created_date: Mapped[str | None] = mapped_column(String(40))
    updated_date: Mapped[str | None] = mapped_column(String(40))
    expiration_date: Mapped[str | None] = mapped_column(String(40))
    statuses_json: Mapped[list | None] = mapped_column(JSON)
    nameservers_json: Mapped[list | None] = mapped_column(JSON)
    dnssec: Mapped[bool | None] = mapped_column(Boolean)
    redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    raw_json: Mapped[dict | None] = mapped_column(JSON)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DnsRecord(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "dns_records"
    __table_args__ = (Index("ix_dns_records_scan_type", "scan_id", "record_type"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain_name: Mapped[str] = mapped_column(String(253), nullable=False)
    record_type: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(253), nullable=False)
    ttl: Mapped[int | None] = mapped_column(Integer)
    values_json: Mapped[list | None] = mapped_column(JSON)
    raw_json: Mapped[dict | None] = mapped_column(JSON)
    source: Mapped[str | None] = mapped_column(String(64))
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Subdomain(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "subdomains"
    __table_args__ = (
        UniqueConstraint("scan_id", "hostname", name="uq_subdomains_scan_hostname"),
        Index("ix_subdomains_scan", "scan_id"),
    )

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    discovery_sources_json: Mapped[list | None] = mapped_column(JSON)
    dns_status: Mapped[str | None] = mapped_column(String(20))  # resolved|nxdomain|error
    ip_addresses_json: Mapped[list | None] = mapped_column(JSON)
    cname_json: Mapped[list | None] = mapped_column(JSON)
    is_wildcard: Mapped[bool | None] = mapped_column(Boolean)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    evidence_json: Mapped[dict | None] = mapped_column(JSON)


class IpAddress(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "ip_addresses"
    __table_args__ = (Index("ix_ip_addresses_scan_ip", "scan_id", "ip"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    version: Mapped[int | None] = mapped_column(Integer)
    is_global: Mapped[bool | None] = mapped_column(Boolean)
    ptr: Mapped[str | None] = mapped_column(String(253))
    asn: Mapped[str | None] = mapped_column(String(32))
    asn_org: Mapped[str | None] = mapped_column(String(200))
    isp: Mapped[str | None] = mapped_column(String(200))
    prefix: Mapped[str | None] = mapped_column(String(64))
    country: Mapped[str | None] = mapped_column(String(64))
    region: Mapped[str | None] = mapped_column(String(96))
    city: Mapped[str | None] = mapped_column(String(96))
    is_hosting: Mapped[bool | None] = mapped_column(Boolean)
    cloud_provider: Mapped[str | None] = mapped_column(String(64))
    raw_json: Mapped[dict | None] = mapped_column(JSON)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AsnInformation(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "asn_information"
    __table_args__ = (Index("ix_asn_scan_asn", "scan_id", "asn"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ip: Mapped[str | None] = mapped_column(String(45))
    asn: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str | None] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    country: Mapped[str | None] = mapped_column(String(64))
    registry_name: Mapped[str | None] = mapped_column("registry", String(32))
    prefix: Mapped[str | None] = mapped_column(String(64))
    source: Mapped[str | None] = mapped_column(String(64))
    raw_json: Mapped[dict | None] = mapped_column(JSON)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WafDetection(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "waf_detections"

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    provider: Mapped[str | None] = mapped_column(String(120))
    detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="probable")
    # confirmed | probable | not_detected
    detection_method: Mapped[str | None] = mapped_column(String(64))
    source: Mapped[str | None] = mapped_column(String(64))
    evidence_json: Mapped[dict | None] = mapped_column(JSON)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CdnDetection(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "cdn_detections"

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    provider: Mapped[str | None] = mapped_column(String(120))
    detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="probable")
    cname: Mapped[str | None] = mapped_column(String(253))
    ips_json: Mapped[list | None] = mapped_column(JSON)
    evidence_json: Mapped[dict | None] = mapped_column(JSON)
    source: Mapped[str | None] = mapped_column(String(64))
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityHeader(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "security_headers"
    __table_args__ = (
        UniqueConstraint("scan_id", "hostname", "scheme", "header_name",
                         name="uq_security_headers_scan_target_header"),
        Index("ix_security_headers_scan_host", "scan_id", "hostname"),
    )

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    scheme: Mapped[str] = mapped_column(String(8), nullable=False)  # https | http
    header_name: Mapped[str] = mapped_column(String(64), nullable=False)  # lowercase canonical
    header_label: Mapped[str] = mapped_column(String(96), nullable=False)
    present: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    observed_value: Mapped[str | None] = mapped_column(Text)
    assessment: Mapped[str] = mapped_column(String(20), nullable=False)
    # correct | weak | missing | not_assessed | error
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    limitation: Mapped[str | None] = mapped_column(Text)
    evidence_id: Mapped[int | None] = mapped_column(
        ForeignKey("evidence.id", ondelete="SET NULL")
    )
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="reconx.security_headers")
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Technology(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "technologies"

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str | None] = mapped_column(String(500))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str | None] = mapped_column(String(96))
    version: Mapped[str | None] = mapped_column(String(64))
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="probable")
    evidence_json: Mapped[dict | None] = mapped_column(JSON)
    source: Mapped[str | None] = mapped_column(String(64))
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TlsCertificate(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "tls_certificates"
    __table_args__ = (Index("ix_tls_scan_host", "scan_id", "hostname"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=443)
    subject: Mapped[str | None] = mapped_column(String(500))
    issuer: Mapped[str | None] = mapped_column(String(500))
    san_json: Mapped[list | None] = mapped_column(JSON)
    valid_from: Mapped[str | None] = mapped_column(String(40))
    valid_until: Mapped[str | None] = mapped_column(String(40))
    signature_algorithm: Mapped[str | None] = mapped_column(String(64))
    public_key_type: Mapped[str | None] = mapped_column(String(32))
    key_bits: Mapped[int | None] = mapped_column(Integer)
    chain_json: Mapped[list | None] = mapped_column(JSON)
    protocols_json: Mapped[list | None] = mapped_column(JSON)
    ciphers_json: Mapped[list | None] = mapped_column(JSON)
    hsts: Mapped[bool | None] = mapped_column(Boolean)
    source: Mapped[str | None] = mapped_column(String(64))
    raw_json: Mapped[dict | None] = mapped_column(JSON)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EmailSecurity(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "email_security"

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    mx_json: Mapped[list | None] = mapped_column(JSON)
    spf_json: Mapped[dict | None] = mapped_column(JSON)
    dmarc_json: Mapped[dict | None] = mapped_column(JSON)
    dkim_json: Mapped[dict | None] = mapped_column(JSON)
    dnssec: Mapped[bool | None] = mapped_column(Boolean)
    observations_json: Mapped[list | None] = mapped_column(JSON)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RelatedAsset(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "related_assets"
    __table_args__ = (Index("ix_related_scan_asset", "scan_id", "asset"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset: Mapped[str] = mapped_column(String(253), nullable=False)
    asset_type: Mapped[str | None] = mapped_column(String(32))  # domain|ip|asn|url
    relationship_type: Mapped[str | None] = mapped_column(String(64))
    discovery_source: Mapped[str | None] = mapped_column(String(96))
    evidence_json: Mapped[dict | None] = mapped_column(JSON)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class OpenPort(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "open_ports"
    __table_args__ = (Index("ix_ports_scan_ip", "scan_id", "ip"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False, default="tcp")
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    service: Mapped[str | None] = mapped_column(String(64))
    product: Mapped[str | None] = mapped_column(String(120))
    version: Mapped[str | None] = mapped_column(String(64))
    banner: Mapped[str | None] = mapped_column(Text)
    source: Mapped[str | None] = mapped_column(String(64))
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Finding(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_scan_severity", "scan_id", "severity"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    module: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    # info | low | medium | high | critical
    category: Mapped[str | None] = mapped_column(String(96))
    classification: Mapped[str] = mapped_column(String(20), nullable=False, default="observation")
    # confirmed | observation | informational
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    evidence_id: Mapped[int | None] = mapped_column(
        ForeignKey("evidence.id", ondelete="SET NULL")
    )


class Evidence(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "evidence"
    __table_args__ = (Index("ix_evidence_scan_module", "scan_id", "module"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    module: Mapped[str | None] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str | None] = mapped_column(String(120))
    source_url: Mapped[str | None] = mapped_column(String(500))
    note: Mapped[str | None] = mapped_column(Text)
    payload_json: Mapped[dict | list | None] = mapped_column(JSON)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Report(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "reports"
    __table_args__ = (Index("ix_reports_scan_format", "scan_id", "format"),)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False)  # pdf|html|json|csv|xlsx
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    size_bytes: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="generated")
    generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ApplicationSetting(Base):
    __tablename__ = "application_settings"

    key: Mapped[str] = mapped_column(String(96), primary_key=True)
    value_json: Mapped[dict | list | str | int | bool | None] = mapped_column(JSON)
    is_secret: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class AuditLog(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_created", "created_at"),)

    actor: Mapped[str] = mapped_column(String(32), nullable=False, default="system")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str | None] = mapped_column(String(32))
    object_id: Mapped[str | None] = mapped_column(String(64))
    detail_json: Mapped[dict | None] = mapped_column(JSON)
    client: Mapped[str | None] = mapped_column(String(64))


# Stable list used by tests / doctor command
ALL_TABLES = [
    "targets", "scans", "scan_modules", "scan_logs", "domains", "dns_records",
    "subdomains", "ip_addresses", "asn_information", "waf_detections",
    "cdn_detections", "security_headers", "technologies", "tls_certificates", "email_security",
    "related_assets", "open_ports", "findings", "evidence", "reports",
    "application_settings", "audit_logs",
]
