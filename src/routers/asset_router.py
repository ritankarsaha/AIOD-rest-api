import re
from http import HTTPStatus
from typing import cast
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlmodel import Session, select
import logging

from authentication import (
    KeycloakUser,
    get_user_or_none,
    get_user_or_raise,
    get_user_by_username,
    get_user_by_sub,
)
from database.authorization import (
    user_can_administer,
    set_permission,
    set_group_permission,
    remove_permission,
    remove_group_permission,
    Permission,
    register_user,
)
from database.model.user_group import UserGroup
from database.session import get_session
from database.model.helper_functions import get_asset_by_identifier
from routers.resource_routers import versioned_routers
from database.model.concept.aiod_entry import EntryStatus
from database.authorization import user_can_read, PermissionType
from versioning import Version

logger = logging.getLogger(__file__)


def create(url_prefix: str = "", version: Version = Version.LATEST) -> APIRouter:
    router = APIRouter()

    @router.post(
        "/assets/permissions",
        tags=["Assets"],
        description="Manage permissions that a user or group has for an asset. "
        "Provide either 'user' or 'group_id', but not both.",
    )
    def add_or_update_permission(
        asset_identifier: str = Body(
            description="The identifier of the asset for which to update the permission."
        ),
        user: str | None = Body(
            description="The username or subject identifier of the user.",
            examples=["jsmith01", "4a80f256-3928-4cfa-ba66-5e22bb36fc01"],
            default=None,
        ),
        group_id: int | None = Body(
            description="The ID of the group to grant permissions to.",
            examples=[1, 42],
            default=None,
        ),
        permission_type: PermissionType | None = Body(
            description="The permission to add for the user or group. "
            "If not set, their permissions will be removed.",
            default=None,
        ),
        session: Session = Depends(get_session),
        current_user: KeycloakUser = Depends(get_user_or_raise),
    ):
        # Validating that exactly one of user or group_id is provided
        if (user is None and group_id is None) or (user is not None and group_id is not None):
            raise HTTPException(
                status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
                detail="You must provide either 'user' or 'group_id', but not both.",
            )

        _, resource = get_asset_by_identifier(asset_identifier, session)
        if not user_can_administer(current_user, resource.aiod_entry, session=session):
            raise HTTPException(
                status_code=HTTPStatus.FORBIDDEN,
                detail=f"You are not allowed to update permissions for asset {asset_identifier}.",
            )

        if user is not None:
            # Handling user permission
            sub_pattern = r"\S{8}(-\S{4}){3}-\S{12}"
            if re.match(sub_pattern, user):
                other = KeycloakUser(name="unknown", roles=set(), _subject_identifier=user)
            else:
                other = get_user_by_username(user)  # type: ignore[assignment]
            if not other:
                raise HTTPException(
                    status_code=HTTPStatus.NOT_FOUND,
                    detail=f"User with name {user!r} not found.",
                )

            register_user(other, session)  # Should be replaced by KC pushing to REST API
            if other._subject_identifier == current_user._subject_identifier:
                # This request is more likely to be an accident than on purpose.
                # Additionally, we do not want to allow people to accidentally remove all
                # administrators from an asset which this restriction ensures.
                raise HTTPException(
                    status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
                    detail="You cannot change permissions that pertain to yourself.",
                )
            if permission_type:
                set_permission(other, resource.aiod_entry, session, type_=permission_type)
                session.commit()
            else:
                remove_permission(other, resource.aiod_entry, session)
                session.commit()
        else:
            # Handling group permission
            # At this point, we know group_id is not None due to validation above
            group_id = cast(int, group_id)
            group = session.get(UserGroup, group_id)
            if not group:
                raise HTTPException(
                    status_code=HTTPStatus.NOT_FOUND,
                    detail=f"Group with ID {group_id} not found.",
                )

            if permission_type:
                set_group_permission(group_id, resource.aiod_entry, session, type_=permission_type)
                session.commit()
            else:
                remove_group_permission(group_id, resource.aiod_entry, session)
                session.commit()

    @router.get(
        "/assets/permissions/{identifier}",
        tags=["Assets"],
        description="Show the permissions for this asset (both user and group permissions). "
        "Requires admin rights of the asset.",
    )
    def show_permission(
        identifier: str,
        session: Session = Depends(get_session),
        current_user: KeycloakUser = Depends(get_user_or_raise),
    ):
        _, resource = get_asset_by_identifier(identifier, session)
        if not user_can_administer(current_user, resource.aiod_entry, session=session):
            raise HTTPException(
                status_code=HTTPStatus.FORBIDDEN,
                detail=f"You are not allowed to see permissions for asset {identifier}.",
            )

        permissions = select(Permission).where(
            Permission.aiod_entry_identifier == resource.aiod_entry.identifier
        )
        result: dict[str, list] = {
            "users": [],
            "groups": [],
        }
        for permission in session.scalars(permissions).all():
            if permission.user_identifier is not None:
                # User permission
                if (user := get_user_by_sub(permission.user_identifier)) is not None:
                    result["users"].append(
                        {
                            "user_identifier": permission.user_identifier,
                            "name": user.name,
                            "permission": permission.type_,
                        }
                    )
                else:
                    logger.warning(f"Could not find user for sub {permission.user_identifier}.")
            elif permission.group_identifier is not None:
                # Group permission
                group = session.get(UserGroup, permission.group_identifier)
                if group:
                    result["groups"].append(
                        {
                            "group_id": permission.group_identifier,
                            "group_name": group.name,
                            "group_display_name": group.display_name,
                            "permission": permission.type_,
                        }
                    )
                else:
                    logger.warning(f"Could not find group for ID {permission.group_identifier}.")
        return result

    @router.get(
        f"/assets/{{identifier}}",
        tags=["Assets"],
        description="Fetch any asset by its identifier.",
    )
    def asset(
        identifier: str,
        session: Session = Depends(get_session),
        user: KeycloakUser = Depends(get_user_or_none),
    ):
        """
        Get the resource identified by AIoD identifier, return in aiod schema.
        """
        model_class, resource = get_asset_by_identifier(identifier, session)

        if not resource or resource.date_deleted is not None:
            raise HTTPException(
                status_code=HTTPStatus.NOT_FOUND,
                detail=f"No active asset found for identifier '{identifier}'",
            )

        if resource.aiod_entry.status != EntryStatus.PUBLISHED:
            if user is None:
                raise HTTPException(
                    status_code=HTTPStatus.UNAUTHORIZED,
                    detail="This asset is not published. It requires authentication to access.",
                )
            if not user_can_read(user, resource.aiod_entry, session=session):
                raise HTTPException(
                    status_code=HTTPStatus.FORBIDDEN,
                    detail="You are not allowed to view this resource.",
                )

        for router in versioned_routers.get(version, []):
            if router.resource_class == model_class:
                return router.orm_to_read(resource)

        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail=f"No router found to deserialize asset of type '{model_class.__name__}'",
        )

    return router
