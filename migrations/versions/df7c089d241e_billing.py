"""Razorpay test subscriptions and webhook receipts."""
from alembic import op
import sqlalchemy as sa

revision = "df7c089d241e"
down_revision = "c1d8b20c794a"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("subscriptions",
        sa.Column("organization_id", sa.Integer, sa.ForeignKey("organizations.id"), primary_key=True),
        sa.Column("provider_id", sa.String(80), unique=True, nullable=False),
        sa.Column("plan_id", sa.String(80), nullable=False),
        sa.Column("tier", sa.String(20), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("period_end", sa.BigInteger),
        sa.Column("cancel_requested", sa.Boolean, nullable=False),
        sa.Column("checkout_url", sa.String(512)))
    op.create_table("billing_receipts",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False))


def downgrade():
    op.drop_table("billing_receipts")
    op.drop_table("subscriptions")
