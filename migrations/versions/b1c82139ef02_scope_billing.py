"""Pin the opt-in billing pilot to an existing admin's workspace at migration time."""
import os

from alembic import op
import sqlalchemy as sa

revision = "b1c82139ef02"
down_revision = "df7c089d241e"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("organizations", sa.Column("billing_test_enabled", sa.Boolean(),
                                             nullable=False, server_default=sa.false()))
    admin = os.getenv("BILLING_TEST_SEED_ADMIN")
    if admin:
        result = op.get_bind().execute(sa.text("""
            UPDATE organizations SET billing_test_enabled = true
            WHERE status = 'ACTIVE' AND id IN (
                SELECT organization_id FROM users WHERE username = :admin
                AND upper(role) = 'ADMIN' AND status = 'ACTIVE' AND is_active = true
            )
        """), {"admin": admin})
        if result.rowcount != 1:
            raise RuntimeError("The billing pilot needs one existing active admin workspace.")


def downgrade():
    op.drop_column("organizations", "billing_test_enabled")
