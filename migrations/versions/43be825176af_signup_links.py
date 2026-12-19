"""Expiring workspace verification links."""
from alembic import op
import sqlalchemy as sa

revision = "43be825176af"
down_revision = "d7922282ae1c"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("signup_links", sa.Column("digest", sa.String(64), primary_key=True),
                    sa.Column("email", sa.String(255), nullable=False),
                    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_signup_links_expires_at", "signup_links", ["expires_at"])


def downgrade():
    op.drop_table("signup_links")
