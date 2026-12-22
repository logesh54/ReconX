"""SQLAlchemy ORM models for ReconX (30 tables; multi-client isolation).

Conventions:
  * every table has a surrogate integer primary key
  * every row carries UTC timestamps (`created_at`, plus domain-specific ones)
  * tenant-owned rows carry non-null client_id/project_id with composite foreign
    keys so a row cannot reference another client's project or scan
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
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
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


def _tenant_columns() -> tuple[Mapped[int], Mapped[int]]:
    """Typing helper only; concrete columns are declared on each model."""
    raise NotImplementedError


# --------------------------------------------------------------------------
# Identity, tenancy and sessions
# --------------------------------------------------------------------------
class User(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("username", name="uq_users_username"),)

    username: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_super_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Client(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "clients"
    __table_args__ = (UniqueConstraint("slug", name="uq_clients_slug"),)

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    is_legacy: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class Project(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("client_id", "slug", name="uq_projects_client_slug"),
        UniqueConstraint("id", "client_id", name="uq_projects_id_client"),
        Index("ix_projects_client", "client_id"),
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey("clients.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    is_legacy: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class ClientMembership(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "client_memberships"
    __table_args__ = (
        UniqueConstraint("user_id", "client_id", name="uq_client_memberships_user_client"),
        CheckConstraint(
            "role IN ('security_admin','client_admin','client_viewer')",
            name="ck_client_memberships_role",
        ),
        Index("ix_client_memberships_client", "client_id"),
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    client_id: Mapped[int] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class ProjectMembership(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "project_memberships"
    __table_args__ = (
        UniqueConstraint("user_id", "project_id", name="uq_project_memberships_user_project"),
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_project_memberships_project_client", ondelete="CASCADE",
        ),
        Index("ix_project_memberships_project", "project_id", "client_id"),
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class Session(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "sessions"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_sessions_token_hash"),
        Index("ix_sessions_user", "user_id"),
        Index("ix_sessions_expiry", "expires_at", "idle_expires_at"),
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    idle_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_reason: Mapped[str | None] = mapped_column(String(64))


# --------------------------------------------------------------------------
# Core scan model
# --------------------------------------------------------------------------
class Target(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("client_id", "project_id", "value", name="uq_targets_tenant_value"),
        UniqueConstraint("id", "client_id", "project_id", name="uq_targets_id_tenant"),
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_targets_project_client", ondelete="RESTRICT",
        ),
        Index("ix_targets_value", "value"),
        Index("ix_targets_tenant", "client_id", "project_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # domain|ipv4|ipv6
    value: Mapped[str] = mapped_column(String(253), nullable=False)
    label: Mapped[str | None] = mapped_column(String(120))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Scan(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("id", "client_id", "project_id", name="uq_scans_id_tenant"),
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_scans_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["target_id", "client_id", "project_id"],
            ["targets.id", "targets.client_id", "targets.project_id"],
            name="fk_scans_target_tenant", ondelete="CASCADE",
        ),
        Index("ix_scans_target_created", "target_id", "created_at"),
        Index("ix_scans_status", "status"),
        Index("ix_scans_tenant_created", "client_id", "project_id", "created_at"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False
    )
    created_by_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_scan_modules_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_scan_modules_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_scan_modules_scan_order", "scan_id", "order_index"),
        Index("ix_scan_modules_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_scan_logs_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_scan_logs_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_scan_logs_scan_created", "scan_id", "created_at"),
        Index("ix_scan_logs_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    module: Mapped[str | None] = mapped_column(String(64))
    level: Mapped[str] = mapped_column(String(10), nullable=False, default="INFO")
    message: Mapped[str] = mapped_column(Text, nullable=False)


# --------------------------------------------------------------------------
# Reconnaissance result tables
# --------------------------------------------------------------------------
class Domain(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "domains"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_domains_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_domains_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_domains_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_dns_records_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_dns_records_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_dns_records_scan_type", "scan_id", "record_type"),
        Index("ix_dns_records_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_subdomains_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_subdomains_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_subdomains_scan", "scan_id"),
        Index("ix_subdomains_tenant", "client_id", "project_id", "hostname"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_ip_addresses_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_ip_addresses_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_ip_addresses_scan_ip", "scan_id", "ip"),
        Index("ix_ip_addresses_tenant", "client_id", "project_id", "ip"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_asn_information_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_asn_information_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_asn_scan_asn", "scan_id", "asn"),
        Index("ix_asn_information_tenant", "client_id", "project_id", "asn"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_waf_detections_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_waf_detections_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_waf_detections_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    provider: Mapped[str | None] = mapped_column(String(120))
    detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="probable")
    detection_method: Mapped[str | None] = mapped_column(String(64))
    source: Mapped[str | None] = mapped_column(String(64))
    evidence_json: Mapped[dict | None] = mapped_column(JSON)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CdnDetection(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "cdn_detections"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_cdn_detections_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_cdn_detections_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_cdn_detections_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_security_headers_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_security_headers_scan_tenant", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["evidence_id", "client_id", "project_id"],
            ["evidence.id", "evidence.client_id", "evidence.project_id"],
            name="fk_security_headers_evidence_tenant", ondelete="CASCADE",
        ),
        Index("ix_security_headers_scan_host", "scan_id", "hostname"),
        Index("ix_security_headers_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_technologies_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_technologies_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_technologies_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_tls_certificates_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_tls_certificates_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_tls_scan_host", "scan_id", "hostname"),
        Index("ix_tls_certificates_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_email_security_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_email_security_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_email_security_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_related_assets_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_related_assets_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_related_scan_asset", "scan_id", "asset"),
        Index("ix_related_assets_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_open_ports_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_open_ports_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_ports_scan_ip", "scan_id", "ip"),
        Index("ix_open_ports_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_findings_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_findings_scan_tenant", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["evidence_id", "client_id", "project_id"],
            ["evidence.id", "evidence.client_id", "evidence.project_id"],
            name="fk_findings_evidence_tenant", ondelete="CASCADE",
        ),
        Index("ix_findings_scan_severity", "scan_id", "severity"),
        Index("ix_findings_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        UniqueConstraint("id", "client_id", "project_id", name="uq_evidence_id_tenant"),
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_evidence_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_evidence_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_evidence_scan_module", "scan_id", "module"),
        Index("ix_evidence_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_reports_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_reports_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_reports_scan_format", "scan_id", "format"),
        Index("ix_reports_tenant", "client_id", "project_id", "scan_id"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False)  # pdf|html|json|csv|xlsx
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    size_bytes: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="generated")
    generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Export(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "exports"
    __table_args__ = (
        UniqueConstraint("sha256", name="uq_exports_sha256"),
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_exports_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_exports_scan_tenant", ondelete="CASCADE",
        ),
        Index("ix_exports_tenant", "client_id", "project_id", "created_at"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[int | None] = mapped_column(Integer)
    created_by_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="zip")
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    scope_json: Mapped[dict | None] = mapped_column(JSON)


class ScanComparison(IdMixin, CreatedAtMixin, Base):
    __tablename__ = "scan_comparisons"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_scan_comparisons_project_client", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["base_scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_scan_comparisons_base_tenant", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["other_scan_id", "client_id", "project_id"],
            ["scans.id", "scans.client_id", "scans.project_id"],
            name="fk_scan_comparisons_other_tenant", ondelete="CASCADE",
        ),
        Index("ix_scan_comparisons_tenant", "client_id", "project_id", "created_at"),
    )

    client_id: Mapped[int] = mapped_column(Integer, nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    base_scan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    other_scan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    counts_json: Mapped[dict | None] = mapped_column(JSON)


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
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "client_id"], ["projects.id", "projects.client_id"],
            name="fk_audit_logs_project_client", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "project_id IS NULL OR (client_id IS NOT NULL AND project_id IS NOT NULL)",
            name="ck_audit_logs_tenant_pair",
        ),
        Index("ix_audit_created", "created_at"),
        Index("ix_audit_tenant", "client_id", "project_id", "created_at"),
    )

    actor: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str | None] = mapped_column(String(32))
    object_id: Mapped[str | None] = mapped_column(String(64))
    detail_json: Mapped[dict | None] = mapped_column(JSON)
    client: Mapped[str | None] = mapped_column(String(64))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    client_id: Mapped[int | None] = mapped_column(Integer)
    project_id: Mapped[int | None] = mapped_column(Integer)
    outcome: Mapped[str | None] = mapped_column(String(16))


# Stable list used by tests / doctor command
ALL_TABLES = [
    "clients", "projects", "users", "client_memberships", "project_memberships", "sessions",
    "exports", "scan_comparisons",
    "targets", "scans", "scan_modules", "scan_logs", "domains", "dns_records",
    "subdomains", "ip_addresses", "asn_information", "waf_detections",
    "cdn_detections", "security_headers", "technologies", "tls_certificates", "email_security",
    "related_assets", "open_ports", "findings", "evidence", "reports",
    "application_settings", "audit_logs",
]

# Models whose rows are tenant-owned and carry non-null client_id/project_id.
TENANT_MODELS = (
    Target, Scan, ScanModule, ScanLog, Domain, DnsRecord, Subdomain, IpAddress,
    AsnInformation, WafDetection, CdnDetection, SecurityHeader, Technology, TlsCertificate,
    EmailSecurity, RelatedAsset, OpenPort, Finding, Evidence, Report, Export, ScanComparison,
    ProjectMembership,
)
