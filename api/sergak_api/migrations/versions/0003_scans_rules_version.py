"""scans.rules_version — hisobotni baholagan qoidalar versiyasi (sxema 3)

Eski yozuvlar null qoladi: engine_version yoki sanadan taxmin qilinmaydi.

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("scans") as b:
        b.add_column(sa.Column("rules_version", sa.String(40), nullable=True))
        b.create_index("ix_scans_rules_version", ["rules_version"])


def downgrade():
    with op.batch_alter_table("scans") as b:
        b.drop_index("ix_scans_rules_version")
        b.drop_column("rules_version")
