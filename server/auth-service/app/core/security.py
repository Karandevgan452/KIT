import datetime
import secrets
from typing import Optional, Tuple
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core.config import settings

# Initialize Argon2 PasswordHasher with recommended memory/time parameters
ph = PasswordHasher()

def hash_password(password: str) -> str:
    """Hash password using Argon2id."""
    return ph.hash(password)

def verify_password(password: str, hashed_password: str) -> bool:
    """Verify standard password against its Argon2id hash."""
    try:
        return ph.verify(hashed_password, password)
    except VerifyMismatchError:
        return False

def hash_token(token: str) -> str:
    """Hash opaque refresh token using Argon2id so it's never stored in plaintext."""
    return ph.hash(token)

def verify_token_hash(token: str, token_hash: str) -> bool:
    """Verify opaque refresh token against stored Argon2id hash."""
    try:
        return ph.verify(token_hash, token)
    except VerifyMismatchError:
        return False

def create_access_token(user_id: str, email: str) -> str:
    """Generate JWT access token."""
    now = datetime.datetime.now(datetime.timezone.utc)
    expire = now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": user_id,
        "email": email,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp())
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)

def generate_refresh_token() -> Tuple[str, datetime.datetime]:
    """Generate a cryptographically secure opaque refresh token and its expiration datetime."""
    token = secrets.token_hex(32)
    expire = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    return token, expire

def decode_access_token(token: str) -> Optional[dict]:
    """Decode and validate a JWT access token."""
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        return payload
    except jwt.PyJWTError:
        return None
