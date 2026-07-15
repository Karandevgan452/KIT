import datetime
from fastapi import APIRouter, HTTPException, Depends, status
from pydantic import BaseModel

from app.core.db import db
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    generate_refresh_token,
    hash_token,
    verify_token_hash
)
from app.schemas.user import UserRegister, UserLogin, TokenResponse, UserResponse
from app.core.config import settings

router = APIRouter(prefix="/auth", tags=["auth"])

class RefreshRequest(BaseModel):
    refresh_token: str

class LogoutRequest(BaseModel):
    refresh_token: str

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(payload: UserRegister):
    # Check if user already exists
    existing_user = await db.user.find_unique(where={"email": payload.email})
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists"
        )
    
    # Hash password with Argon2id
    hashed_pwd = hash_password(payload.password)
    
    # Create user in db
    new_user = await db.user.create(
        data={
            "email": payload.email,
            "password_hash": hashed_pwd
        }
    )
    return new_user

@router.post("/login", response_model=TokenResponse)
async def login(payload: UserLogin):
    # Retrieve user
    user = await db.user.find_unique(where={"email": payload.email})
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    # Generate opaque refresh token
    opaque_token, expires_at = generate_refresh_token()
    hashed_refresh = hash_token(opaque_token)
    
    # Create database session
    # First, create a placeholder session to get an ID
    now = datetime.datetime.now(datetime.timezone.utc)
    session = await db.session.create(
        data={
            "user_id": user.id,
            "refresh_token_hash": hashed_refresh,
            "expires_at": expires_at
        }
    )
    
    # Format client refresh token as session_id.opaque_token
    client_refresh_token = f"{session.id}.{opaque_token}"
    
    # Generate JWT access token
    access_token = create_access_token(user_id=user.id, email=user.email)
    
    return TokenResponse(
        access_token=access_token,
        refresh_token=client_refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )

@router.post("/refresh", response_model=TokenResponse)
async def refresh(payload: RefreshRequest):
    token_parts = payload.refresh_token.split(".")
    if len(token_parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token format"
        )
    
    session_id, opaque_token = token_parts
    
    # Find session in database
    session = await db.session.find_unique(
        where={"id": session_id},
        include={"user": True}
    )
    
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session not found"
        )
    
    # Check if session is already revoked
    if session.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked"
        )
    
    # Check if session has expired
    # Need to make sure timezone comparison is correct
    expires_at = session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
    
    if datetime.datetime.now(datetime.timezone.utc) > expires_at:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired"
        )
    
    # Verify the opaque token against the stored hash
    if not verify_token_hash(opaque_token, session.refresh_token_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    # Revoke old session as part of refresh token rotation (RTR)
    now = datetime.datetime.now(datetime.timezone.utc)
    await db.session.update(
        where={"id": session_id},
        data={"revoked_at": now}
    )
    
    # Generate new refresh token and create new session
    new_opaque_token, new_expires_at = generate_refresh_token()
    new_hashed_refresh = hash_token(new_opaque_token)
    
    new_session = await db.session.create(
        data={
            "user_id": session.user_id,
            "refresh_token_hash": new_hashed_refresh,
            "expires_at": new_expires_at
        }
    )
    
    new_client_refresh_token = f"{new_session.id}.{new_opaque_token}"
    new_access_token = create_access_token(user_id=session.user.id, email=session.user.email)
    
    return TokenResponse(
        access_token=new_access_token,
        refresh_token=new_client_refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )

@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(payload: LogoutRequest):
    token_parts = payload.refresh_token.split(".")
    if len(token_parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid refresh token format"
        )
    
    session_id, opaque_token = token_parts
    
    # Find session
    session = await db.session.find_unique(where={"id": session_id})
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    # Verify hash
    if not verify_token_hash(opaque_token, session.refresh_token_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    # Update to revoked
    now = datetime.datetime.now(datetime.timezone.utc)
    await db.session.update(
        where={"id": session_id},
        data={"revoked_at": now}
    )
    
    return {"detail": "Logged out successfully"}
