from datetime import datetime
from pydantic import BaseModel, Field
from enum import Enum

class VisibilityType(str, Enum):
    PUBLIC = "public"
    PRIVATE = "private"

class OwnerType(str, Enum):
    USER = "user"
    ORGANIZATION = "organization"

class RepoCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=50, pattern=r"^[a-zA-Z0-9\-_]+$", description="Repository name can only contain alphanumeric characters, hyphens, and underscores")
    visibility: VisibilityType = VisibilityType.PUBLIC
    owner_id: str
    owner_type: OwnerType = OwnerType.USER

class RepoResponse(BaseModel):
    id: str
    owner_id: str
    owner_type: str
    name: str
    visibility: str
    default_branch: str
    created_at: datetime

    class Config:
        from_attributes = True
