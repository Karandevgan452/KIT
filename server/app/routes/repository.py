from fastapi import APIRouter, HTTPException, Depends, status, Query
from typing import List, Optional

from app.core.db import db
from app.core.dependencies import get_current_user, RepositoryAuth
from app.schemas.repository import RepoCreate, RepoResponse
from prisma.models import User, Repository

router = APIRouter(prefix="/repositories", tags=["repositories"])

@router.post("", response_model=RepoResponse, status_code=status.HTTP_201_CREATED)
async def create_repository(payload: RepoCreate, current_user: User = Depends(get_current_user)):
    # 1. Authorize ownership creation
    if payload.owner_type == "user":
        if payload.owner_id != current_user.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You can only create repositories owned by yourself"
            )
    elif payload.owner_type == "organization":
        # Check if org exists
        org = await db.organization.find_unique(where={"id": payload.owner_id})
        if not org:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target organization not found"
            )
        # Check if user is owner/admin of organization
        membership = await db.organizationmember.find_unique(
            where={
                "organization_id_user_id": {
                    "organization_id": payload.owner_id,
                    "user_id": current_user.id
                }
            }
        )
        if not membership or membership.role not in ["owner", "admin"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You must be an owner or admin of the organization to create a repository"
            )

    # 2. Check for name conflicts
    existing_repo = await db.repository.find_unique(
        where={
            "owner_id_name": {
                "owner_id": payload.owner_id,
                "name": payload.name
            }
        }
    )
    if existing_repo:
        raise HTTPException(
            status_code=status.HTTP_499_CLIENT_CLOSED_REQUEST or status.HTTP_409_CONFLICT,
            detail="A repository with this name already exists for this owner"
        )

    # 3. Create repository
    repo = await db.repository.create(
        data={
            "owner_id": payload.owner_id,
            "owner_type": payload.owner_type.value,
            "name": payload.name,
            "visibility": payload.visibility.value,
            "default_branch": "main"
        }
    )
    return repo

@router.get("", response_model=List[RepoResponse])
async def list_repositories(
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(20, ge=1, le=100, description="Items per page"),
    current_user: Optional[User] = Depends(get_current_user)
):
    """
    List repositories accessible to the user (owned by them, their orgs, or public).
    Supports pagination.
    """
    skip = (page - 1) * limit

    # Gather user's organization IDs
    org_memberships = await db.organizationmember.find_many(
        where={"user_id": current_user.id}
    )
    org_ids = [m.organization_id for m in org_memberships]

    # Query repositories:
    # 1. Owned by the user directly
    # 2. Owned by the user's organizations
    # 3. Any public repositories
    repos = await db.repository.find_many(
        where={
            "OR": [
                {
                    "owner_type": "user",
                    "owner_id": current_user.id
                },
                {
                    "owner_type": "organization",
                    "owner_id": {"in": org_ids}
                },
                {
                    "visibility": "public"
                }
            ]
        },
        skip=skip,
        take=limit,
        order={"created_at": "desc"}
    )
    return repos

@router.get("/{repo_id}", response_model=RepoResponse)
async def get_repository(
    repo_id: str,
    repo: Repository = Depends(RepositoryAuth(action="read"))
):
    """Get details of a repository. Handled by RepositoryAuth middleware."""
    return repo

@router.delete("/{repo_id}", status_code=status.HTTP_200_OK)
async def delete_repository(
    repo_id: str,
    current_user: User = Depends(get_current_user),
    repo: Repository = Depends(RepositoryAuth(action="write"))
):
    """
    Delete a repository.
    Enforces that only the repository owner (or organization owners) can perform delete operations.
    """
    if repo.owner_type == "user":
        if repo.owner_id != current_user.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the repository owner can delete this repository"
            )
    elif repo.owner_type == "organization":
        # Verify user is owner in organization
        membership = await db.organizationmember.find_unique(
            where={
                "organization_id_user_id": {
                    "organization_id": repo.owner_id,
                    "user_id": current_user.id
                }
            }
        )
        if not membership or membership.role != "owner":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only organization owners can delete organization repositories"
            )

    await db.repository.delete(where={"id": repo_id})
    return {"detail": "Repository deleted successfully"}
