"""scans.requested_url (kiritilgan manzil, rules-v2.1); scans.site_id null bo'lishi mumkin

site_id null — netguard bloklagan web skan: sayt yozuvi o'chiriladi, skan va
urinishlar qoladi. Eski yozuvlarda requested_url null (url dan taxmin qilinmaydi).

Revision ID: 0004
Revises: 0003
"""
import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("scans") as b:
        b.add_column(sa.Column("requested_url", sa.Text(), nullable=True))
        b.alter_column("site_id", existing_type=sa.Integer(), nullable=True)


def downgrade():
    with op.batch_alter_table("scans") as b:
        b.alter_column("site_id", existing_type=sa.Integer(), nullable=False)
        b.drop_column("requested_url")
