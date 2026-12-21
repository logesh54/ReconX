"""security headers assessment table

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-21 07:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0002'
down_revision: Union[str, None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'security_headers',
        sa.Column('scan_id', sa.Integer(), nullable=False),
        sa.Column('hostname', sa.String(length=253), nullable=False),
        sa.Column('url', sa.String(length=500), nullable=False),
        sa.Column('scheme', sa.String(length=8), nullable=False),
        sa.Column('header_name', sa.String(length=64), nullable=False),
        sa.Column('header_label', sa.String(length=96), nullable=False),
        sa.Column('present', sa.Boolean(), nullable=False),
        sa.Column('observed_value', sa.Text(), nullable=True),
        sa.Column('assessment', sa.String(length=20), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=False),
        sa.Column('explanation', sa.Text(), nullable=False),
        sa.Column('impact', sa.Text(), nullable=False),
        sa.Column('remediation', sa.Text(), nullable=False),
        sa.Column('limitation', sa.Text(), nullable=True),
        sa.Column('evidence_id', sa.Integer(), nullable=True),
        sa.Column('source', sa.String(length=64), nullable=False),
        sa.Column('collected_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['evidence_id'], ['evidence.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('scan_id', 'hostname', 'scheme', 'header_name',
                            name='uq_security_headers_scan_target_header'),
    )
    with op.batch_alter_table('security_headers', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_security_headers_scan_id'), ['scan_id'], unique=False)
        batch_op.create_index('ix_security_headers_scan_host', ['scan_id', 'hostname'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('security_headers', schema=None) as batch_op:
        batch_op.drop_index('ix_security_headers_scan_host')
        batch_op.drop_index(batch_op.f('ix_security_headers_scan_id'))
    op.drop_table('security_headers')
