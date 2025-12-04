from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import Column, Integer, String, DateTime, Text, CheckConstraint


# revision identifiers
revision: str = "add_user_groups_001"
down_revision: Union[str, None] = "fabaaad1cf1f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Create user_group table
    op.create_table(
        "user_group",
        Column("identifier", Integer, primary_key=True, autoincrement=True),
        Column("name", String(length=250), nullable=False, unique=True, index=True),
        Column("display_name", String(length=255), nullable=False),
        Column("description", String(length=1000), nullable=True),
        Column("created_by", String(length=250), nullable=True),
        Column("date_created", DateTime, nullable=False),
        Column("date_modified", DateTime, nullable=False),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["user.subject_identifier"],
            name="fk_user_group_created_by",
            ondelete="SET NULL",
        ),
    )

    # Create user_group_member table
    op.create_table(
        "user_group_member",
        Column("group_identifier", Integer, primary_key=True),
        Column("user_identifier", String(length=250), primary_key=True),
        Column("role", String(length=50), nullable=False, server_default="member"),
        Column("date_joined", DateTime, nullable=False),
        sa.ForeignKeyConstraint(
            ["group_identifier"],
            ["user_group.identifier"],
            name="fk_user_group_member_group",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_identifier"],
            ["user.subject_identifier"],
            name="fk_user_group_member_user",
            ondelete="CASCADE",
        ),
    )

    # Update permission table to support groups
    op.drop_constraint("PRIMARY", "permission", type_="primary")

    op.add_column(
        "permission",
        Column("group_identifier", Integer, nullable=True),
    )

    op.alter_column(
        "permission",
        "user_identifier",
        existing_type=String(length=250),
        nullable=True,
    )

    op.create_foreign_key(
        "fk_permission_group",
        "permission",
        "user_group",
        ["group_identifier"],
        ["identifier"],
        ondelete="CASCADE",
    )

    op.create_index(
        "ix_permission_composite",
        "permission",
        ["aiod_entry_identifier", "user_identifier", "group_identifier"],
        unique=True,
    )

    op.create_check_constraint(
        "check_user_or_group",
        "permission",
        "(user_identifier IS NOT NULL AND group_identifier IS NULL) OR "
        "(user_identifier IS NULL AND group_identifier IS NOT NULL)",
    )


def downgrade() -> None:
    # Remove CHECK constraint
    op.drop_constraint("check_user_or_group", "permission", type_="check")

    # Remove composite index
    op.drop_index("ix_permission_composite", "permission")

    # Remove foreign key for group_identifier
    op.drop_constraint("fk_permission_group", "permission", type_="foreignkey")

    # Make user_identifier non-nullable again
    op.alter_column(
        "permission",
        "user_identifier",
        existing_type=String(length=250),
        nullable=False,
    )

    # Remove group_identifier column
    op.drop_column("permission", "group_identifier")

    # Restore original primary key
    op.create_primary_key(
        "PRIMARY",
        "permission",
        ["aiod_entry_identifier", "user_identifier"],
    )

    # Drop user_group_member table
    op.drop_table("user_group_member")

    # Drop user_group table
    op.drop_table("user_group")
