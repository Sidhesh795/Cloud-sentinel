"""Retain dashboard token revocations until expiry."""
from alembic import op
import sqlalchemy as sa

revision = "ab43df5f701c"
down_revision = "cef87103ac42"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("revoked_access_tokens",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column("expires_at", sa.BigInteger(), nullable=False, index=True))


def downgrade():
    op.drop_table("revoked_access_tokens")
