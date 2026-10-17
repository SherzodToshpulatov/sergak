"""research partiyalari (snapshot): research_batches, scans.batch_id

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "research_batches",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_name", sa.String(255), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("lines", sa.Integer, nullable=False),
        sa.Column("imported", sa.Integer, nullable=False),
        sa.Column("skipped", sa.Integer, nullable=False),
        sa.Column("collected_from", sa.String(40), nullable=True),
        sa.Column("collected_to", sa.String(40), nullable=True),
        sa.Column("replaced_at", sa.DateTime(timezone=True), nullable=True),
    )
    # batch_alter_table — SQLite'da ham (jadvalni qayta yaratib) ishlaydi
    with op.batch_alter_table("scans") as b:
        b.add_column(sa.Column("batch_id", sa.Integer, nullable=True))
        b.create_foreign_key("fk_scans_batch_id", "research_batches", ["batch_id"], ["id"])
        b.create_index("ix_scans_batch_id", ["batch_id"])


def downgrade():
    with op.batch_alter_table("scans") as b:
        b.drop_index("ix_scans_batch_id")
        b.drop_constraint("fk_scans_batch_id", type_="foreignkey")
        b.drop_column("batch_id")
    op.drop_table("research_batches")
