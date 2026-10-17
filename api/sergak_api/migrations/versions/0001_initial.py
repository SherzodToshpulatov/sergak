"""dastlabki sxema: sites, disclosure_changes, scans, attempts

Revision ID: 0001
Revises:
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade():
    op.create_table(
        "sites",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("domain", sa.String(253), nullable=False),
        sa.Column("pool", sa.String(16), nullable=False),
        sa.Column("sector", sa.String(100), nullable=True),
        sa.Column("disclosure", sa.String(16), nullable=False),
        sa.Column("anon_code", sa.String(16), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("domain", "pool", name="uq_sites_domain_pool"),
    )
    op.create_index("ix_sites_domain", "sites", ["domain"])
    op.create_table(
        "disclosure_changes",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("site_id", sa.Integer, sa.ForeignKey("sites.id"), nullable=False),
        sa.Column("old", sa.String(16), nullable=True),
        sa.Column("new", sa.String(16), nullable=False),
        sa.Column("note", sa.Text, nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_disclosure_changes_site_id", "disclosure_changes", ["site_id"])
    op.create_table(
        "scans",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("site_id", sa.Integer, sa.ForeignKey("sites.id"), nullable=False),
        sa.Column("url", sa.Text, nullable=False),
        sa.Column("cooldown_key", sa.String(253), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("requester_ip_hash", sa.String(64), nullable=True),
        sa.Column("vantage", sa.String(200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("collected_at", sa.String(40), nullable=True),
        sa.Column("engine_version", sa.String(40), nullable=True),
        sa.Column("schema_version", sa.Integer, nullable=True),
        sa.Column("valid", sa.Boolean, nullable=True),
        sa.Column("complete", sa.Boolean, nullable=True),
        sa.Column("http_tls_verified", sa.Boolean, nullable=True),
        sa.Column("report", JSONType, nullable=True),
        sa.Column("error", sa.Text, nullable=True),
    )
    for col in ("site_id", "cooldown_key", "requester_ip_hash", "created_at"):
        op.create_index(f"ix_scans_{col}", "scans", [col])
    op.create_table(
        "attempts",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("scan_id", sa.String(36), sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("not_measured", JSONType, nullable=False),
        sa.Column("error_type", sa.String(100), nullable=True),
        sa.Column("error_message", sa.Text, nullable=True),
        sa.Column("vantage", sa.String(200), nullable=True),
    )
    op.create_index("ix_attempts_scan_id", "attempts", ["scan_id"])


def downgrade():
    op.drop_table("attempts")
    op.drop_table("scans")
    op.drop_table("disclosure_changes")
    op.drop_table("sites")
