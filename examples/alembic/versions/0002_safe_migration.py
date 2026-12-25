"""Example safe Alembic migration using expand-and-contract & concurrent indexes."""

from alembic import op
import sqlalchemy as sa


revision = "0002_safe"
down_revision = "0001_dangerous"


def upgrade() -> None:
    # Safe: bound lock wait time before DDL
    op.execute("SET lock_timeout = '5s'")

    # Safe: nullable column added first (expand phase)
    op.add_column("orders", sa.Column("notes", sa.Text(), nullable=True))

    # Safe: NOT NULL with server_default
    op.add_column(
        "orders",
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
    )

    # Safe: concurrent index inside autocommit_block
    with op.get_context().autocommit_block():
        op.create_index(
            "ix_orders_priority",
            "orders",
            ["priority"],
            postgresql_concurrently=True,
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.drop_index("ix_orders_priority", table_name="orders", postgresql_concurrently=True)
    op.drop_column("orders", "priority")
    op.drop_column("orders", "notes")
