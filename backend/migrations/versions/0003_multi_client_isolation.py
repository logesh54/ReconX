"""multi-client isolation and tenant ownership

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-22 06:00:00.000000

This migration is intentionally conservative:
  * additive ownership columns are backfilled to a clearly labelled legacy
    workspace before NOT NULL/composite constraints are applied
  * all existing primary keys, scan IDs, evidence IDs, report IDs, timestamps
    and report path strings are preserved
  * existing report files are copied into the legacy client's storage tree and
    verified by SHA-256; original files remain untouched
  * SQLite tables are rebuilt with composite FKs preventing cross-client project
    or scan references
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from reconx.core.storage import client_reports_dir, ensure_client_storage

revision: str = "0003"
down_revision: Union[str, None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TENANT_TABLES = [
    "targets", "scans", "scan_modules", "scan_logs", "domains", "dns_records",
    "subdomains", "ip_addresses", "asn_information", "waf_detections", "cdn_detections",
    "security_headers", "technologies", "tls_certificates", "email_security",
    "related_assets", "open_ports", "findings", "evidence", "reports",
]
SCAN_CHILD_TABLES = [t for t in TENANT_TABLES if t not in ("targets", "scans")]


def _tenant_pair_fk(batch_op, table: str) -> None:
    batch_op.create_foreign_key(
        f"fk_{table}_project_client", "projects",
        ["project_id", "client_id"], ["id", "client_id"], ondelete="RESTRICT",
    )


def _scan_fk(batch_op, table: str) -> None:
    batch_op.create_foreign_key(
        f"fk_{table}_scan_tenant", "scans",
        ["scan_id", "client_id", "project_id"],
        ["id", "client_id", "project_id"], ondelete="CASCADE",
    )


def upgrade() -> None:
    bind = op.get_bind()

    # ------------------------------------------------------------------ identity tables
    op.create_table(
        "users",
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("is_super_admin", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username", name="uq_users_username"),
    )
    op.create_table(
        "clients",
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_legacy", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug", name="uq_clients_slug"),
    )
    op.create_table(
        "projects",
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_legacy", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_id", "slug", name="uq_projects_client_slug"),
        sa.UniqueConstraint("id", "client_id", name="uq_projects_id_client"),
    )
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.create_index("ix_projects_client", ["client_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_projects_client_id"), ["client_id"], unique=False)
    op.create_table(
        "client_memberships",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('security_admin','client_admin','client_viewer')",
                           name="ck_client_memberships_role"),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "client_id", name="uq_client_memberships_user_client"),
    )
    with op.batch_alter_table("client_memberships", schema=None) as batch_op:
        batch_op.create_index("ix_client_memberships_client", ["client_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_client_memberships_user_id"), ["user_id"], unique=False)
    op.create_table(
        "project_memberships",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id", "client_id"], ["projects.id", "projects.client_id"],
                                name="fk_project_memberships_project_client", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "project_id", name="uq_project_memberships_user_project"),
    )
    with op.batch_alter_table("project_memberships", schema=None) as batch_op:
        batch_op.create_index("ix_project_memberships_project", ["project_id", "client_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_project_memberships_user_id"), ["user_id"], unique=False)
    op.create_table(
        "sessions",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token", sa.String(length=128), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=64), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_sessions_token_hash"),
    )
    with op.batch_alter_table("sessions", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_sessions_user_id"), ["user_id"], unique=False)
        batch_op.create_index("ix_sessions_user", ["user_id"], unique=False)
        batch_op.create_index("ix_sessions_expiry", ["expires_at", "idle_expires_at"], unique=False)

    # ------------------------------------------------------------------ legacy placeholders
    now = sa.text("CURRENT_TIMESTAMP")
    bind.execute(sa.text(
        "INSERT INTO users (username, display_name, password_hash, is_super_admin, is_active, "
        "is_system, created_at) VALUES ('legacy-import', 'Legacy import (system)', "
        "'!system-locked', 0, 0, 1, CURRENT_TIMESTAMP)"
    ))
    legacy_user_id = int(bind.execute(sa.text("SELECT id FROM users WHERE username='legacy-import'")).scalar_one())
    bind.execute(sa.text(
        "INSERT INTO clients (name, slug, description, is_legacy, created_by_user_id, created_at) "
        "VALUES ('Legacy Workspace — Unassigned', 'legacy-unassigned', "
        "'Existing pre-isolation records pending manual assignment.', 1, :u, CURRENT_TIMESTAMP)"
    ).bindparams(u=legacy_user_id))
    legacy_client_id = int(bind.execute(sa.text("SELECT id FROM clients WHERE slug='legacy-unassigned'")).scalar_one())
    bind.execute(sa.text(
        "INSERT INTO projects (client_id, name, slug, description, is_legacy, created_by_user_id, created_at) "
        "VALUES (:c, 'Unassigned Legacy Scans', 'legacy-unassigned', "
        "'Unassigned legacy scans pending manual review.', 1, :u, CURRENT_TIMESTAMP)"
    ).bindparams(c=legacy_client_id, u=legacy_user_id))
    legacy_project_id = int(bind.execute(
        sa.text("SELECT id FROM projects WHERE client_id=:c AND slug='legacy-unassigned'").bindparams(c=legacy_client_id)
    ).scalar_one())

    # ------------------------------------------------------------------ additive ownership columns
    for table in TENANT_TABLES:
        op.add_column(table, sa.Column("client_id", sa.Integer(), nullable=True))
        op.add_column(table, sa.Column("project_id", sa.Integer(), nullable=True))
    op.add_column("scans", sa.Column("created_by_user_id", sa.Integer(), nullable=True))
    op.add_column("audit_logs", sa.Column("user_id", sa.Integer(), nullable=True))
    op.add_column("audit_logs", sa.Column("client_id", sa.Integer(), nullable=True))
    op.add_column("audit_logs", sa.Column("project_id", sa.Integer(), nullable=True))
    op.add_column("audit_logs", sa.Column("outcome", sa.String(length=16), nullable=True))

    # Backfill every existing record into the one legacy workspace. No ownership
    # is guessed from domains, target names, reports or scan content.
    for table in TENANT_TABLES:
        bind.execute(sa.text(
            f'UPDATE "{table}" SET client_id=:c, project_id=:p'
        ).bindparams(c=legacy_client_id, p=legacy_project_id))
    bind.execute(sa.text("UPDATE scans SET created_by_user_id=:u").bindparams(u=legacy_user_id))
    bind.execute(sa.text(
        "UPDATE audit_logs SET client_id=:c, project_id=:p, outcome='legacy'"
    ).bindparams(c=legacy_client_id, p=legacy_project_id))

    # ------------------------------------------------------------------ rebuild tenant tables
    # targets: keep original values but scope uniqueness per client/project.
    with op.batch_alter_table("targets", schema=None) as batch_op:
        batch_op.alter_column("client_id", existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column("project_id", existing_type=sa.Integer(), nullable=False)
        _tenant_pair_fk(batch_op, "targets")
        batch_op.drop_index("ix_targets_value")
        batch_op.create_index("ix_targets_value", ["value"], unique=False)
        batch_op.create_unique_constraint("uq_targets_tenant_value", ["client_id", "project_id", "value"])
        batch_op.create_unique_constraint("uq_targets_id_tenant", ["id", "client_id", "project_id"])
        batch_op.create_index("ix_targets_tenant", ["client_id", "project_id"], unique=False)

    # scans: instance-level tenant tuple + immutable initiating user + target tenant consistency.
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.alter_column("client_id", existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column("project_id", existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column("created_by_user_id", existing_type=sa.Integer(), nullable=False)
        _tenant_pair_fk(batch_op, "scans")
        batch_op.create_foreign_key(
            "fk_scans_target_tenant", "targets",
            ["target_id", "client_id", "project_id"],
            ["id", "client_id", "project_id"], ondelete="CASCADE",
        )
        batch_op.create_foreign_key(
            "fk_scans_created_by_user", "users", ["created_by_user_id"], ["id"], ondelete="RESTRICT"
        )
        batch_op.create_unique_constraint("uq_scans_id_tenant", ["id", "client_id", "project_id"])
        batch_op.create_index("ix_scans_tenant_created", ["client_id", "project_id", "created_at"], unique=False)

    # evidence needs its composite unique key before findings/security_headers can reference it.
    with op.batch_alter_table("evidence", schema=None) as batch_op:
        batch_op.alter_column("client_id", existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column("project_id", existing_type=sa.Integer(), nullable=False)
        _tenant_pair_fk(batch_op, "evidence")
        _scan_fk(batch_op, "evidence")
        batch_op.create_unique_constraint("uq_evidence_id_tenant", ["id", "client_id", "project_id"])
        batch_op.create_index("ix_evidence_tenant", ["client_id", "project_id", "scan_id"], unique=False)

    for table in [t for t in SCAN_CHILD_TABLES if t != "evidence"]:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.alter_column("client_id", existing_type=sa.Integer(), nullable=False)
            batch_op.alter_column("project_id", existing_type=sa.Integer(), nullable=False)
            _tenant_pair_fk(batch_op, table)
            _scan_fk(batch_op, table)
            batch_op.create_index(f"ix_{table}_tenant", ["client_id", "project_id", "scan_id"], unique=False)

    # cross-table evidence ownership FKs (nullable evidence_id skips validation when NULL)
    for table, fk_name in (("findings", "fk_findings_evidence_tenant"),
                           ("security_headers", "fk_security_headers_evidence_tenant")):
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.create_foreign_key(
                fk_name, "evidence", ["evidence_id", "client_id", "project_id"],
                ["id", "client_id", "project_id"], ondelete="CASCADE",
            )

    # exports: explicit serialized project/scan bundles stored in client storage.
    op.create_table(
        "exports",
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=True),
        sa.Column("created_by_user_id", sa.Integer(), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("path", sa.String(length=500), nullable=False),
        sa.Column("format", sa.String(length=16), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("scope_json", sa.JSON(), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["project_id", "client_id"], ["projects.id", "projects.client_id"],
                                name="fk_exports_project_client", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["scan_id", "client_id", "project_id"], ["scans.id", "scans.client_id", "scans.project_id"],
                                name="fk_exports_scan_tenant", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("sha256", name="uq_exports_sha256"),
    )
    with op.batch_alter_table("exports", schema=None) as batch_op:
        batch_op.create_index("ix_exports_tenant", ["client_id", "project_id", "created_at"], unique=False)

    op.create_table(
        "scan_comparisons",
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("base_scan_id", sa.Integer(), nullable=False),
        sa.Column("other_scan_id", sa.Integer(), nullable=False),
        sa.Column("created_by_user_id", sa.Integer(), nullable=False),
        sa.Column("counts_json", sa.JSON(), nullable=True),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["project_id", "client_id"], ["projects.id", "projects.client_id"],
                                name="fk_scan_comparisons_project_client", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["base_scan_id", "client_id", "project_id"], ["scans.id", "scans.client_id", "scans.project_id"],
                                name="fk_scan_comparisons_base_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["other_scan_id", "client_id", "project_id"], ["scans.id", "scans.client_id", "scans.project_id"],
                                name="fk_scan_comparisons_other_tenant", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("scan_comparisons", schema=None) as batch_op:
        batch_op.create_index("ix_scan_comparisons_tenant", ["client_id", "project_id", "created_at"], unique=False)

    # audit_logs: existing rows are legacy tenant records; new global auth/system
    # events may be tenant-null; membership in a tenant is always paired.
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.create_foreign_key(
            "fk_audit_logs_user", "users", ["user_id"], ["id"], ondelete="SET NULL"
        )
        batch_op.create_foreign_key(
            "fk_audit_logs_project_client", "projects", ["project_id", "client_id"],
            ["id", "client_id"], ondelete="RESTRICT",
        )
        batch_op.create_check_constraint(
            "ck_audit_logs_tenant_pair",
            "project_id IS NULL OR (client_id IS NOT NULL AND project_id IS NOT NULL)",
        )
        batch_op.create_index("ix_audit_tenant", ["client_id", "project_id", "created_at"], unique=False)

    # ------------------------------------------------------------------ legacy report copy
    # Copy files without touching the original global reports tree; DB paths stay
    # relative strings like `example.com/scan-020/report.html` inside client root.
    ensure_client_storage(legacy_client_id, name="Legacy Workspace — Unassigned",
                          slug="legacy-unassigned", is_legacy=True)
    from reconx.paths import reports_dir
    from reconx.core.storage import copy_legacy_reports_to_client
    src = reports_dir()
    dest = client_reports_dir(legacy_client_id)
    if src.is_dir():
        copy_legacy_reports_to_client(legacy_client_id, src, dest)

    # Final database integrity checks after all rebuilds.
    bad = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
    if bad:
        raise RuntimeError(f"foreign_key_check failed after 0003 migration: {bad[:5]}")
    integrity = bind.execute(sa.text("PRAGMA integrity_check")).scalar()
    if integrity != "ok":
        raise RuntimeError(f"integrity_check failed after 0003 migration: {integrity}")


def downgrade() -> None:
    # Reverse schema changes. Copies in clients/<legacy>/reports and the backup
    # DB remain available for recovery; original reports tree was never removed.
    bind = op.get_bind()
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.drop_index("ix_audit_tenant")
        batch_op.drop_constraint("ck_audit_logs_tenant_pair", type_="check")
        batch_op.drop_constraint("fk_audit_logs_project_client", type_="foreignkey")
        batch_op.drop_constraint("fk_audit_logs_user", type_="foreignkey")
        batch_op.drop_column("outcome")
        batch_op.drop_column("project_id")
        batch_op.drop_column("client_id")
        batch_op.drop_column("user_id")

    op.drop_table("scan_comparisons")
    op.drop_table("exports")

    for table, fk_name in (("findings", "fk_findings_evidence_tenant"),
                           ("security_headers", "fk_security_headers_evidence_tenant")):
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.drop_constraint(fk_name, type_="foreignkey")

    for table in [t for t in SCAN_CHILD_TABLES if t != "evidence"]:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.drop_index(f"ix_{table}_tenant")
            batch_op.drop_constraint(f"fk_{table}_scan_tenant", type_="foreignkey")
            batch_op.drop_constraint(f"fk_{table}_project_client", type_="foreignkey")
            batch_op.drop_column("project_id")
            batch_op.drop_column("client_id")

    with op.batch_alter_table("evidence", schema=None) as batch_op:
        batch_op.drop_index("ix_evidence_tenant")
        batch_op.drop_constraint("uq_evidence_id_tenant", type_="unique")
        batch_op.drop_constraint("fk_evidence_scan_tenant", type_="foreignkey")
        batch_op.drop_constraint("fk_evidence_project_client", type_="foreignkey")
        batch_op.drop_column("project_id")
        batch_op.drop_column("client_id")

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_index("ix_scans_tenant_created")
        batch_op.drop_constraint("uq_scans_id_tenant", type_="unique")
        batch_op.drop_constraint("fk_scans_created_by_user", type_="foreignkey")
        batch_op.drop_constraint("fk_scans_target_tenant", type_="foreignkey")
        batch_op.drop_constraint("fk_scans_project_client", type_="foreignkey")
        batch_op.drop_column("created_by_user_id")
        batch_op.drop_column("project_id")
        batch_op.drop_column("client_id")

    with op.batch_alter_table("targets", schema=None) as batch_op:
        batch_op.drop_index("ix_targets_tenant")
        batch_op.drop_constraint("uq_targets_id_tenant", type_="unique")
        batch_op.drop_constraint("uq_targets_tenant_value", type_="unique")
        batch_op.drop_constraint("fk_targets_project_client", type_="foreignkey")
        batch_op.drop_index("ix_targets_value")
        batch_op.create_index("ix_targets_value", ["value"], unique=True)
        batch_op.drop_column("project_id")
        batch_op.drop_column("client_id")

    op.drop_table("sessions")
    op.drop_table("project_memberships")
    op.drop_table("client_memberships")
    op.drop_table("projects")
    op.drop_table("clients")
    op.drop_table("users")
