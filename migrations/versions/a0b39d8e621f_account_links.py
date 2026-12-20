"""Single-use account links and session revocation."""
from alembic import op
import sqlalchemy as sa

revision = "a0b39d8e621f"
down_revision = "43be825176af"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("users", sa.Column("auth_version", sa.Integer, nullable=False, server_default="0"))
    op.create_table(
        "account_links",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("actor_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("organization_id", sa.Integer, sa.ForeignKey("organizations.id", ondelete="CASCADE")),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_account_links_expires_at", "account_links", ["expires_at"])


def downgrade():
    op.drop_table("account_links")
    op.drop_column("users", "auth_version")
