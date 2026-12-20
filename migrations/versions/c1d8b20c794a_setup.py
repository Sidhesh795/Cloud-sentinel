"""Remember the administrator's place in workspace setup."""
from alembic import op
import sqlalchemy as sa

revision = "c1d8b20c794a"
down_revision = "a0b39d8e621f"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("organizations", sa.Column("setup_step", sa.String(20), nullable=True))


def downgrade():
    op.drop_column("organizations", "setup_step")
