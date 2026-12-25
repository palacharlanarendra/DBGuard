"""Example dangerous Alembic migration for testing DBGuard."""

from alembic import op
import sqlalchemy as sa


revision = "0001_dangerous"
down_revision = None


def upgrade() -> None:
    op.drop_column("customers", "email")
    op.add_column("orders", sa.Column("status", sa.String(length=32), nullable=False))
    op.alter_column("users", "bio", type_=sa.String(length=100))
    op.create_index("ix_orders_created_at", "orders", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_orders_created_at", table_name="orders")
