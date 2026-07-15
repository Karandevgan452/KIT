from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from typing import Optional
import jwt

from app.core.config import settings
from app.core.db import db
from prisma.models import User, Repository

# Optional oauth2 scheme for endpoints that support public access
oauth2_scheme_opt = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)
# Required oauth2 scheme
oauth2_scheme_req = OAuth2PasswordBearer(tokenUrl="/auth/login")

async def get_optional_current_user(token: Optional[str] = Depends(oauth2_scheme_opt)) -> Optional[User]:
    """Retrieve user if token is provided, otherwise return None (for public access)."""
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        user_id = payload.get("sub")
        if not user_id:
            return None
        user = await db.user.find_unique(where={"id": user_id})
        return user
    except jwt.PyJWTError:
        return None

async def get_current_user(token: str = Depends(oauth2_scheme_req)) -> User:
    """Strict dependency to require an authenticated user."""
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        user = await db.user.find_unique(where={"id": user_id})
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

class RepositoryAuth:
    """
    Middleware dependency to authorize access to a repository.
    
    If the action is 'read' and the repository is public, it allows anonymous access.
    Otherwise, if the user lacks access or the repository does not exist,
    it returns a 404 status code (rather than 403) to prevent leaking the repository's existence.
    """
    def __init__(self, action: str = "read"):
        self.action = action

    async def __call__(
        self,
        repo_id: str,
        current_user: Optional[User] = Depends(get_optional_current_user)
    ) -> Repository:
        # Fetch the repository
        repo = await db.repository.find_unique(where={"id": repo_id})
        if not repo:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Repository not found"
            )

        is_public = repo.visibility == "public"

        # If it is a read action and repository is public, grant access immediately
        if self.action == "read" and is_public:
            return repo

        # For private repositories or write actions, user authentication is required
        if not current_user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Repository not found"
            )

        # Evaluate permissions by owner type
        if repo.owner_type == "user":
            if repo.owner_id != current_user.id:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Repository not found"
                )
            return repo

        elif repo.owner_type == "organization":
            # Query organization member entry
            membership = await db.organizationmember.find_unique(
                where={
                    "organization_id_user_id": {
                        "organization_id": repo.owner_id,
                        "user_id": current_user.id
                    }
                }
            )
            # If not a member, return 404 to avoid leaking private org repository existence
            if not membership:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Repository not found"
                )

            # If write access is requested, require owner or admin role
            if self.action == "write":
                if membership.role not in ["owner", "admin"]:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Write access denied. Insufficient organization role"
                    )
            return repo

        # Fallback safety default
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found"
        )
