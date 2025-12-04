"""Router for user group management."""

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, func
from sqlmodel import Session

from authentication import KeycloakUser, get_user_or_raise, get_user_by_sub
from database.authorization import User, register_user
from database.session import get_session
from database.model.user_group import (
    UserGroup,
    UserGroupMember,
    UserGroupCreate,
    UserGroupUpdate,
    UserGroupRead,
    UserGroupMemberAdd,
    UserGroupMemberRead,
    UserGroupMemberRole,
)
from dependencies.pagination import PaginationParams


router = APIRouter(prefix="/groups", tags=["User Groups"])


def _is_group_admin(user: KeycloakUser, group: UserGroup, session: Session) -> bool:
    """Check if user is an admin of the group."""
    if user.is_admin:
        return True

    stmt = select(UserGroupMember).where(
        UserGroupMember.group_identifier == group.identifier,
        UserGroupMember.user_identifier == user._subject_identifier,
        UserGroupMember.role == UserGroupMemberRole.ADMIN,
    )
    membership = session.scalars(stmt).first()
    return membership is not None


def _is_group_member(user: KeycloakUser, group: UserGroup, session: Session) -> bool:
    """Check if user is a member of the group (any role)."""
    if user.is_admin:
        return True

    stmt = select(UserGroupMember).where(
        UserGroupMember.group_identifier == group.identifier,
        UserGroupMember.user_identifier == user._subject_identifier,
    )
    membership = session.scalars(stmt).first()
    return membership is not None


@router.post(
    "",
    response_model=UserGroupRead,
    status_code=status.HTTP_201_CREATED,
    description="Create a new user group. The creator becomes an admin of the group.",
)
def create_group(
    group_data: UserGroupCreate,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
) -> UserGroupRead:
    """Create a new user group."""

    # Checking if group name already exists
    stmt = select(UserGroup).where(UserGroup.name == group_data.name)
    existing = session.scalars(stmt).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Group with name '{group_data.name}' already exists",
        )

    # Registering user if not already registered
    db_user = register_user(user, session)

    # Creating the group
    group = UserGroup(
        **group_data.model_dump(),
        created_by=user._subject_identifier,
    )
    session.add(group)
    session.flush()

    # Adding creator as admin member
    membership = UserGroupMember(
        group_identifier=group.identifier,
        user_identifier=user._subject_identifier,
        role=UserGroupMemberRole.ADMIN,
    )
    session.add(membership)
    session.commit()
    session.refresh(group)

    return UserGroupRead(
        **group.model_dump(),
        member_count=1,
    )


@router.get(
    "",
    response_model=list[UserGroupRead],
    description="List all groups. Regular users see groups they're members of, admins see all groups.",
)
def list_groups(
    pagination: PaginationParams,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
) -> list[UserGroupRead]:
    """List user groups."""
    if user.is_admin:
        # Admins can see all groups
        stmt = select(UserGroup).offset(pagination.offset)
        if pagination.limit:
            stmt = stmt.limit(pagination.limit)
    else:
        # Regular users see only groups they're members of
        stmt = (
            select(UserGroup)
            .join(UserGroupMember, UserGroupMember.group_identifier == UserGroup.identifier)
            .where(UserGroupMember.user_identifier == user._subject_identifier)
            .offset(pagination.offset)
        )
        if pagination.limit:
            stmt = stmt.limit(pagination.limit)

    groups = session.scalars(stmt).all()

    # Get member counts
    result = []
    for group in groups:
        member_count_stmt = select(func.count()).where(
            UserGroupMember.group_identifier == group.identifier
        )
        member_count = session.scalar(member_count_stmt) or 0

        result.append(
            UserGroupRead(
                **group.model_dump(),
                member_count=member_count,
            )
        )

    return result


@router.get(
    "/{group_id}",
    response_model=UserGroupRead,
    description="Get details of a specific group. Must be a member or system admin.",
)
def get_group(
    group_id: int,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
) -> UserGroupRead:
    """Get a specific group."""
    group = session.get(UserGroup, group_id)
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group with ID {group_id} not found",
        )

    # Checking if user can view this group
    if not user.is_admin and not _is_group_member(user, group, session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a member of this group to view it",
        )

    # Getting member count
    member_count_stmt = select(func.count()).where(
        UserGroupMember.group_identifier == group.identifier
    )
    member_count = session.scalar(member_count_stmt) or 0

    return UserGroupRead(
        **group.model_dump(),
        member_count=member_count,
    )


@router.put(
    "/{group_id}",
    response_model=UserGroupRead,
    description="Update a group. Must be a group admin or system admin.",
)
def update_group(
    group_id: int,
    group_data: UserGroupUpdate,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
) -> UserGroupRead:
    """Update a group."""
    group = session.get(UserGroup, group_id)
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group with ID {group_id} not found",
        )

    # Checking if user can update this group
    if not _is_group_admin(user, group, session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a group admin to update it",
        )

    # Updating fields
    update_data = group_data.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(group, field, value)

    group.date_modified = datetime.utcnow()
    session.add(group)
    session.commit()
    session.refresh(group)

    # Getting member count
    member_count_stmt = select(func.count()).where(
        UserGroupMember.group_identifier == group.identifier
    )
    member_count = session.scalar(member_count_stmt) or 0

    return UserGroupRead(
        **group.model_dump(),
        member_count=member_count,
    )


@router.delete(
    "/{group_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    description="Delete a group. Must be a group admin or system admin. This will remove all permissions associated with the group.",
)
def delete_group(
    group_id: int,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
):
    """Delete a group."""
    group = session.get(UserGroup, group_id)
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group with ID {group_id} not found",
        )

    # Checking if user can delete this group
    if not _is_group_admin(user, group, session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a group admin to delete it",
        )

    session.delete(group)
    session.commit()


@router.get(
    "/{group_id}/members",
    response_model=list[UserGroupMemberRead],
    description="List all members of a group. Must be a member or system admin.",
)
def list_group_members(
    group_id: int,
    pagination: PaginationParams,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
) -> list[UserGroupMemberRead]:
    """List members of a group."""
    group = session.get(UserGroup, group_id)
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group with ID {group_id} not found",
        )

    # Checking if user can view members
    if not user.is_admin and not _is_group_member(user, group, session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a member of this group to view its members",
        )

    stmt = (
        select(UserGroupMember)
        .where(UserGroupMember.group_identifier == group_id)
        .offset(pagination.offset)
    )
    if pagination.limit:
        stmt = stmt.limit(pagination.limit)

    memberships = session.scalars(stmt).all()

    result = []
    for membership in memberships:
        # Trying to get user name from Keycloak
        kc_user = get_user_by_sub(membership.user_identifier)
        user_name = kc_user.name if kc_user else None

        result.append(
            UserGroupMemberRead(
                user_identifier=membership.user_identifier,
                user_name=user_name,
                role=membership.role,
                date_joined=membership.date_joined,
            )
        )

    return result


@router.post(
    "/{group_id}/members",
    response_model=UserGroupMemberRead,
    status_code=status.HTTP_201_CREATED,
    description="Add a member to a group. Must be a group admin or system admin.",
)
def add_group_member(
    group_id: int,
    member_data: UserGroupMemberAdd,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
) -> UserGroupMemberRead:
    """Add a member to a group."""
    group = session.get(UserGroup, group_id)
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group with ID {group_id} not found",
        )

    # Checking if user can add members
    if not _is_group_admin(user, group, session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a group admin to add members",
        )

    # Checking if member already exists
    stmt = select(UserGroupMember).where(
        UserGroupMember.group_identifier == group_id,
        UserGroupMember.user_identifier == member_data.user_identifier,
    )
    existing = session.scalars(stmt).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this group",
        )

    # Ensuring user exists in database
    kc_user = get_user_by_sub(member_data.user_identifier)
    if kc_user:
        register_user(kc_user, session)
    else:
        # User must exist in Keycloak to be added to a group
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with identifier '{member_data.user_identifier}' not found in Keycloak",
        )

    # Adding membership
    membership = UserGroupMember(
        group_identifier=group_id,
        user_identifier=member_data.user_identifier,
        role=member_data.role,
    )
    session.add(membership)
    session.commit()
    session.refresh(membership)

    return UserGroupMemberRead(
        user_identifier=membership.user_identifier,
        user_name=kc_user.name if kc_user else None,
        role=membership.role,
        date_joined=membership.date_joined,
    )


@router.put(
    "/{group_id}/members/{user_identifier}",
    response_model=UserGroupMemberRead,
    description="Update a member's role. Must be a group admin or system admin.",
)
def update_group_member(
    group_id: int,
    user_identifier: str,
    role: str,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
) -> UserGroupMemberRead:
    """Update a member's role."""
    group = session.get(UserGroup, group_id)
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group with ID {group_id} not found",
        )

    # Checking if user can update members
    if not _is_group_admin(user, group, session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a group admin to update members",
        )

    # Validating role
    if role not in [UserGroupMemberRole.MEMBER, UserGroupMemberRole.ADMIN]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role. Must be '{UserGroupMemberRole.MEMBER}' or '{UserGroupMemberRole.ADMIN}'",
        )

    # Getting membership
    stmt = select(UserGroupMember).where(
        UserGroupMember.group_identifier == group_id,
        UserGroupMember.user_identifier == user_identifier,
    )
    membership = session.scalars(stmt).first()
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User is not a member of this group",
        )

    membership.role = role
    session.add(membership)
    session.commit()
    session.refresh(membership)

    # Get user name
    kc_user = get_user_by_sub(user_identifier)
    user_name = kc_user.name if kc_user else None

    return UserGroupMemberRead(
        user_identifier=membership.user_identifier,
        user_name=user_name,
        role=membership.role,
        date_joined=membership.date_joined,
    )


@router.delete(
    "/{group_id}/members/{user_identifier}",
    status_code=status.HTTP_204_NO_CONTENT,
    description="Remove a member from a group. Must be a group admin or system admin.",
)
def remove_group_member(
    group_id: int,
    user_identifier: str,
    user: KeycloakUser = Depends(get_user_or_raise),
    session: Session = Depends(get_session),
):
    """Remove a member from a group."""
    group = session.get(UserGroup, group_id)
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group with ID {group_id} not found",
        )

    # Checking if user can remove members
    if not _is_group_admin(user, group, session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a group admin to remove members",
        )

    # Get membership
    stmt = select(UserGroupMember).where(
        UserGroupMember.group_identifier == group_id,
        UserGroupMember.user_identifier == user_identifier,
    )
    membership = session.scalars(stmt).first()
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User is not a member of this group",
        )

    # Prevent removing the last admin
    if membership.role == UserGroupMemberRole.ADMIN:
        admin_count_stmt = select(func.count()).where(
            UserGroupMember.group_identifier == group_id,
            UserGroupMember.role == UserGroupMemberRole.ADMIN,
        )
        admin_count = session.scalar(admin_count_stmt) or 0
        if admin_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot remove the last admin from the group",
            )

    session.delete(membership)
    session.commit()
