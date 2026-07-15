from fastapi import APIRouter, HTTPException, Depends, status
from typing import List

from app.core.db import db
from app.core.dependencies import get_current_user
from app.schemas.org import (
    OrgCreate,
    OrgUpdate,
    OrgResponse,
    OrgMemberAdd,
    OrgMemberRoleUpdate,
    OrgMemberResponse
)
from prisma.models import User

router = APIRouter(prefix="/organizations", tags=["organizations"])

async def get_membership(org_id: str, user_id: str):
    """Retrieve membership record for a user in an organization, or raise 403."""
    membership = await db.organizationmember.find_unique(
        where={
            "organization_id_user_id": {
                "organization_id": org_id,
                "user_id": user_id
            }
        }
    )
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not a member of this organization"
        )
    return membership

def require_role(membership, allowed_roles: List[str]):
    """Enforce role restrictions, raising 403 if unauthorized."""
    if membership.role not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied. Requires one of these roles: {', '.join(allowed_roles)}"
        )

@router.post("", response_model=OrgResponse, status_code=status.HTTP_201_CREATED)
async def create_organization(payload: OrgCreate, current_user: User = Depends(get_current_user)):
    # Check if organization name is already taken
    existing_org = await db.organization.find_unique(where={"name": payload.name})
    if existing_org:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organization with this name already exists"
        )

    # Create organization and automatically add current user as owner
    org = await db.organization.create(
        data={
            "name": payload.name,
            "members": {
                "create": {
                    "user_id": current_user.id,
                    "role": "owner"
                }
            }
        }
    )
    return org

@router.get("", response_model=List[OrgResponse])
async def list_user_organizations(current_user: User = Depends(get_current_user)):
    # Find all organizations the user belongs to
    memberships = await db.organizationmember.find_many(
        where={"user_id": current_user.id},
        include={"organization": True}
    )
    return [m.organization for m in memberships if m.organization is not None]

@router.get("/{id}", response_model=OrgResponse)
async def get_organization(id: str, current_user: User = Depends(get_current_user)):
    # Verify membership
    await get_membership(id, current_user.id)
    
    org = await db.organization.find_unique(where={"id": id})
    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found"
        )
    return org

@router.put("/{id}", response_model=OrgResponse)
async def update_organization(id: str, payload: OrgUpdate, current_user: User = Depends(get_current_user)):
    # Verify user is owner or admin
    membership = await get_membership(id, current_user.id)
    require_role(membership, ["owner", "admin"])
    
    # Check name conflicts
    existing_org = await db.organization.find_unique(where={"name": payload.name})
    if existing_org and existing_org.id != id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organization with this name already exists"
        )
        
    updated_org = await db.organization.update(
        where={"id": id},
        data={"name": payload.name}
    )
    return updated_org

@router.delete("/{id}", status_code=status.HTTP_200_OK)
async def delete_organization(id: str, current_user: User = Depends(get_current_user)):
    # Verify user is owner
    membership = await get_membership(id, current_user.id)
    require_role(membership, ["owner"])
    
    # Delete organization (cascades to organization members via schema config)
    await db.organization.delete(where={"id": id})
    return {"detail": "Organization deleted successfully"}

# --- Membership Management Routes ---

@router.get("/{id}/members", response_model=List[OrgMemberResponse])
async def list_members(id: str, current_user: User = Depends(get_current_user)):
    # Verify membership (any member can list members)
    await get_membership(id, current_user.id)
    
    members = await db.organizationmember.find_many(
        where={"organization_id": id},
        include={"user": True}
    )
    return members

@router.post("/{id}/members", response_model=OrgMemberResponse, status_code=status.HTTP_201_CREATED)
async def add_member(id: str, payload: OrgMemberAdd, current_user: User = Depends(get_current_user)):
    # Verify current user is owner or admin
    membership = await get_membership(id, current_user.id)
    require_role(membership, ["owner", "admin"])
    
    # Verify target user exists
    target_user = await db.user.find_unique(where={"id": payload.user_id})
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found"
        )
        
    # Check if target user is already a member
    existing_member = await db.organizationmember.find_unique(
        where={
            "organization_id_user_id": {
                "organization_id": id,
                "user_id": payload.user_id
            }
        }
    )
    if existing_member:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this organization"
        )
        
    # Create membership
    new_member = await db.organizationmember.create(
        data={
            "organization_id": id,
            "user_id": payload.user_id,
            "role": payload.role.value
        },
        include={"user": True}
    )
    return new_member

@router.put("/{id}/members/{user_id}", response_model=OrgMemberResponse)
async def update_member_role(id: str, user_id: str, payload: OrgMemberRoleUpdate, current_user: User = Depends(get_current_user)):
    # Verify current user is owner or admin
    membership = await get_membership(id, current_user.id)
    require_role(membership, ["owner", "admin"])
    
    # If the target user is an owner, only another owner can change their role
    target_membership = await get_membership(id, user_id)
    if target_membership.role == "owner":
        require_role(membership, ["owner"])
        
    # Prevent the last owner from demoting themselves
    if user_id == current_user.id and target_membership.role == "owner" and payload.role.value != "owner":
        owners_count = await db.organizationmember.count(
            where={
                "organization_id": id,
                "role": "owner"
            }
        )
        if owners_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the only owner of the organization"
            )

    updated_member = await db.organizationmember.update(
        where={
            "organization_id_user_id": {
                "organization_id": id,
                "user_id": user_id
            }
        },
        data={"role": payload.role.value},
        include={"user": True}
    )
    return updated_member

@router.delete("/{id}/members/{user_id}", status_code=status.HTTP_200_OK)
async def remove_member(id: str, user_id: str, current_user: User = Depends(get_current_user)):
    # Verify current user is owner or admin
    membership = await get_membership(id, current_user.id)
    require_role(membership, ["owner", "admin"])
    
    # Check if target membership exists
    target_membership = await get_membership(id, user_id)
    
    # Non-owners cannot remove owners
    if target_membership.role == "owner":
        require_role(membership, ["owner"])
        
    # Prevent self-removal of the only owner
    if user_id == current_user.id and target_membership.role == "owner":
        owners_count = await db.organizationmember.count(
            where={
                "organization_id": id,
                "role": "owner"
            }
        )
        if owners_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot remove the only owner from the organization"
            )
            
    await db.organizationmember.delete(
        where={
            "organization_id_user_id": {
                "organization_id": id,
                "user_id": user_id
            }
        }
    )
    return {"detail": "Member removed successfully"}
