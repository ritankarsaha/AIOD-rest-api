import enum
import functools
from datetime import datetime
from typing import TYPE_CHECKING, Optional

import sqlalchemy
from sqlalchemy import Column, CheckConstraint
from sqlmodel import SQLModel, Field, Relationship, select, Session

from authentication import KeycloakUser
from database.model.concept.aiod_entry import AIoDEntryORM, EntryStatus

if TYPE_CHECKING:
    from database.model.user_group import UserGroup, UserGroupMember


class User(SQLModel, table=True):  # type: ignore [call-arg]
    """A user which is explicitly registered or uploaded an asset."""

    __tablename__ = "user"
    subject_identifier: str = Field(primary_key=True)

    # Relationships
    group_memberships: list["UserGroupMember"] = Relationship(back_populates="user")


@functools.total_ordering
class PermissionType(enum.Enum):
    # Enum instead of StrEnum because we *never* want to do str-comparison.
    # Definition order is important: permissions defined later include earlier ones
    READ: str = "read"
    WRITE: str = "write"
    ADMIN: str = "admin"

    def __lt__(self, other: "PermissionType") -> bool:
        if not isinstance(other, PermissionType):
            return NotImplemented
        # _sort_order_ is definition order: https://github.com/python/cpython/blob/main/Lib/enum.py
        return self._sort_order_ < other._sort_order_  # type: ignore[attr-defined]


class Permission(SQLModel, table=True):  # type: ignore [call-arg]
    __tablename__ = "permission"
    __table_args__ = (
        CheckConstraint(
            "(user_identifier IS NOT NULL AND group_identifier IS NULL) OR "
            "(user_identifier IS NULL AND group_identifier IS NOT NULL)",
            name="check_user_or_group",
        ),
    )

    # ondelete="CASCADE" signifies the Permission will be deleted if the referred row is deleted
    aiod_entry_identifier: int = Field(
        foreign_key="aiod_entry.identifier", primary_key=True, ondelete="CASCADE"
    )
    user_identifier: Optional[str] = Field(
        foreign_key="user.subject_identifier", primary_key=True, ondelete="CASCADE", default=None
    )
    group_identifier: Optional[int] = Field(
        foreign_key="user_group.identifier", primary_key=True, ondelete="CASCADE", default=None
    )

    type_: PermissionType = Field(
        sa_column=Column(sqlalchemy.Enum(PermissionType)), default=PermissionType.READ
    )
    aiod_entry: AIoDEntryORM = Relationship(
        back_populates="permissions",
    )
    group: Optional["UserGroup"] = Relationship(back_populates="permissions")


def _user_has_permission(
    user: KeycloakUser,
    aiod_entry: AIoDEntryORM,
    *,
    at_least: PermissionType,
    session: Optional[Session] = None,
) -> bool:
    # Admin users always have permission
    if user.is_admin:
        return True

    # Checking direct user permissions
    has_direct_permission = any(
        permission.user_identifier == user._subject_identifier and permission.type_ >= at_least
        for permission in aiod_entry.permissions
    )
    if has_direct_permission:
        return True

    # Checking group permissions
    if session is not None:
        user_groups = get_user_groups(user, session)
        user_group_ids = {group.identifier for group in user_groups}

        has_group_permission = any(
            permission.group_identifier is not None
            and permission.group_identifier in user_group_ids
            and permission.type_ >= at_least
            for permission in aiod_entry.permissions
        )
        if has_group_permission:
            return True

    return False


def user_can_read(user: KeycloakUser, aiod_entry, session: Optional[Session] = None) -> bool:
    if aiod_entry.status == EntryStatus.PUBLISHED:
        return True
    return _user_has_permission(user, aiod_entry, at_least=PermissionType.READ, session=session)


def user_can_write(user: KeycloakUser, aiod_entry, session: Optional[Session] = None) -> bool:
    return _user_has_permission(user, aiod_entry, at_least=PermissionType.WRITE, session=session)


def user_can_administer(user: KeycloakUser, aiod_entry, session: Optional[Session] = None) -> bool:
    return _user_has_permission(user, aiod_entry, at_least=PermissionType.ADMIN, session=session)


def register_user(kc_user: KeycloakUser, session: Session) -> User:
    query = select(User).where(User.subject_identifier == kc_user._subject_identifier)
    user = session.scalars(query).first()
    if user is None:
        user = User(subject_identifier=kc_user._subject_identifier)
        session.add(user)
    return user


def get_user_groups(user: KeycloakUser, session: Session) -> list["UserGroup"]:
    """Get all groups that a user is a member of."""
    from database.model.user_group import UserGroup, UserGroupMember

    query = (
        select(UserGroup)
        .join(UserGroupMember, UserGroupMember.group_identifier == UserGroup.identifier)
        .where(UserGroupMember.user_identifier == user._subject_identifier)
    )
    return list(session.scalars(query).all())


def set_permission(
    user: KeycloakUser, resource: AIoDEntryORM, session: Session, *, type_: PermissionType
):
    """Set permission for a user on a resource."""
    key = {
        "user_identifier": user._subject_identifier,
        "group_identifier": None,
        "aiod_entry_identifier": resource.identifier,
    }
    permission = session.get(Permission, key)
    if permission is None:
        permission = Permission(
            user_identifier=user._subject_identifier, group_identifier=None, aiod_entry=resource
        )
    permission.type_ = type_
    session.add(permission)


def set_group_permission(
    group_id: int, resource: AIoDEntryORM, session: Session, *, type_: PermissionType
):
    """Set permission for a group on a resource."""
    key = {
        "user_identifier": None,
        "group_identifier": group_id,
        "aiod_entry_identifier": resource.identifier,
    }
    permission = session.get(Permission, key)
    if permission is None:
        permission = Permission(
            user_identifier=None, group_identifier=group_id, aiod_entry=resource
        )
    permission.type_ = type_
    session.add(permission)


def remove_permission(user: KeycloakUser, resource: AIoDEntryORM, session: Session):
    """Remove a user's permission on a resource."""
    key = {
        "user_identifier": user._subject_identifier,
        "group_identifier": None,
        "aiod_entry_identifier": resource.identifier,
    }
    permission = session.get(Permission, key)
    if permission is not None:
        session.delete(permission)


def remove_group_permission(group_id: int, resource: AIoDEntryORM, session: Session):
    """Remove a group's permission on a resource."""
    key = {
        "user_identifier": None,
        "group_identifier": group_id,
        "aiod_entry_identifier": resource.identifier,
    }
    permission = session.get(Permission, key)
    if permission is not None:
        session.delete(permission)
