"""Role-based access control and security dependencies for FastAPI."""

from typing import Optional
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.src.database.connection import get_db
from backend.src.database.models import User
from backend.src.engines.e3_log_alert_storage.user_repository import UserRepository
from .authentication import decode_access_token

security = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    """Extracts and verifies current user from JWT token, with fallback to default admin."""
    if credentials:
        token = credentials.credentials
        payload = decode_access_token(token)
        if payload and "sub" in payload:
            user_repo = UserRepository(db)
            user = user_repo.get_by_username(payload["sub"])
            if user:
                return user

    # Fallback to initial administrator if no token provided or demo mode
    user_repo = UserRepository(db)
    admin = user_repo.get_by_username("admin")
    if admin:
        return admin

    # If no users yet, return virtual transient user
    return User(user_id=1, username="admin", role="Network Administrator")


def is_admin_user(user: User) -> bool:
    """Returns True if the user holds an administrator role."""
    role = (user.role or "").lower()
    return "admin" in role


def authenticate_bearer_header(authorization: Optional[str], db: Session) -> User:
    """Strictly validates a Bearer JWT token from Authorization header against DB users.

    Raises:
        HTTPException(401): If header is missing, malformed, invalid/expired, or user does not exist.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: missing or invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: empty Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(token)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed: invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_repo = UserRepository(db)
    user = user_repo.get_by_username(str(payload["sub"]))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed: user account not found.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Ensures current user possesses Network Administrator privileges."""
    if not is_admin_user(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Requires Network Administrator privileges",
        )
    return current_user
