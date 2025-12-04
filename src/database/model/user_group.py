"""User Group models for permission management."""

from datetime import datetime
from typing import Optional, TYPE_CHECKING

from sqlmodel import SQLModel, Field, Relationship
from database.model.field_length import IDENTIFIER_LENGTH

if TYPE_CHECKING:
    from database.authorization import Permission, User


class UserGroupBase(SQLModel):
    """Base model for user groups."""

    name: str = Field(
        max_length=IDENTIFIER_LENGTH,
        unique=True,
        index=True,
        description="Unique name identifier for the group.",
        schema_extra={"example": "ml-research-team"},
    )
    display_name: str = Field(
        max_length=255,
        description="Human-readable display name for the group.",
        schema_extra={"example": "ML Research Team"},
    )
    description: Optional[str] = Field(
        default=None,
        max_length=1000,
        description="Description of the group's purpose.",
        schema_extra={"example": "Group for machine learning research team members"},
    )


class UserGroup(UserGroupBase, table=True):  # type: ignore [call-arg]
    """A group of users for permission management."""

    __tablename__ = "user_group"

    identifier: int = Field(default=None, primary_key=True)
    created_by: str = Field(
        foreign_key="user.subject_identifier",
        ondelete="SET NULL",
        nullable=True,
        description="User who created this group.",
    )
    date_created: datetime = Field(
        default_factory=datetime.utcnow, description="When the group was created."
    )
    date_modified: datetime = Field(
        default_factory=datetime.utcnow, description="When the group was last modified."
    )

    # Relationships
    members: list["UserGroupMember"] = Relationship(
        back_populates="group", sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    permissions: list["Permission"] = Relationship(back_populates="group")


class UserGroupMemberRole(str):
    """Roles within a user group."""

    MEMBER = "member"
    ADMIN = "admin"


class UserGroupMember(SQLModel, table=True):  # type: ignore [call-arg]
    """Many-to-many relationship between users and groups."""

    __tablename__ = "user_group_member"

    group_identifier: int = Field(
        foreign_key="user_group.identifier",
        primary_key=True,
        ondelete="CASCADE",
        description="The group this membership belongs to.",
    )
    user_identifier: str = Field(
        foreign_key="user.subject_identifier",
        primary_key=True,
        ondelete="CASCADE",
        description="The user who is a member of this group.",
    )
    role: str = Field(
        default=UserGroupMemberRole.MEMBER,
        max_length=50,
        description="The role of the user within the group (member or admin).",
    )
    date_joined: datetime = Field(
        default_factory=datetime.utcnow, description="When the user joined the group."
    )

    # Relationships
    group: UserGroup = Relationship(back_populates="members")
    user: "User" = Relationship(back_populates="group_memberships")


class UserGroupCreate(UserGroupBase):
    """Schema for creating a new user group."""

    pass


class UserGroupUpdate(SQLModel):
    """Schema for updating a user group."""

    display_name: Optional[str] = Field(default=None, max_length=255)
    description: Optional[str] = Field(default=None, max_length=1000)


class UserGroupRead(UserGroupBase):
    """Schema for reading a user group."""

    identifier: int
    created_by: Optional[str]
    date_created: datetime
    date_modified: datetime
    member_count: Optional[int] = Field(
        default=None, description="Number of members in the group (calculated)"
    )


class UserGroupMemberAdd(SQLModel):
    """Schema for adding a member to a group."""

    user_identifier: str = Field(description="Subject identifier of the user to add.")
    role: str = Field(
        default=UserGroupMemberRole.MEMBER, description="Role for the user in the group."
    )


class UserGroupMemberRead(SQLModel):
    """Schema for reading group membership."""

    user_identifier: str
    user_name: Optional[str] = Field(
        default=None, description="Display name of the user (from Keycloak)"
    )
    role: str
    date_joined: datetime
