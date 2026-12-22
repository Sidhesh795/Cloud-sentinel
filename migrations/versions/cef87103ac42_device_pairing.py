"""Short-lived agent pairing codes."""
from alembic import op
import sqlalchemy as sa

revision = "cef87103ac42"
down_revision = "b1c82139ef02"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("devices", sa.Column("pairing_hash", sa.String(64)))
    op.add_column("devices", sa.Column("pairing_expires", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("devices", "pairing_expires")
    op.drop_column("devices", "pairing_hash")
