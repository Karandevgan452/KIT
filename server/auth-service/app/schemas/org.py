from datetime import datetime
from pydantic import BaseModel, Field
from typing import Optional, List
from enum import Enum
from app.schemas.user import UserResponse

class OrgRole(str, Enum):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"

class OrgCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=50, pattern=r"^[a-zA-Z0-9\-_ ]+$", description="Organization name can only contain alphanumeric characters, spaces, hyphens, and underscores")

class OrgUpdate(BaseModel):
    name: str = Field(..., min_length=2, max_length=50, pattern=r"^[a-zA-Z0-9\-_ ]+$")

class OrgResponse(BaseModel):
    id: str
    name: str
    created_at: datetime

    class Config:
        from_attributes = True

class OrgMemberAdd(BaseModel):
    user_id: str
    role: OrgRole = OrgRole.MEMBER

class OrgMemberRoleUpdate(BaseModel):
    role: OrgRole

class OrgMemberResponse(BaseModel):
    id: str
    organization_id: str
    user_id: str
    role: str
    user: Optional[UserResponse] = None

    class Config:
        from_attributes = True
