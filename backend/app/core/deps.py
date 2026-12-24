"""FastAPI dependencies: current user resolution and role-based authorization."""
from __future__ import annotations

from collections.abc import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_access_token
from app.models import User

ROLE_LEVEL = {"viewer": 1, "analyst": 2, "admin": 3}

_bearer = HTTPBearer(auto_error=False)


def get_token_payload(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    try:
        return decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"}
        ) from None


def get_current_user(
    request: Request, payload: dict = Depends(get_token_payload), db: Session = Depends(get_db)
) -> User:
    try:
        user_id = int(payload["sub"])
    except (KeyError, ValueError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token subject") from None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User inactive or not found")
    request.state.user_id = user.id
    request.state.token_payload = payload
    return user


def require_role(minimum: str) -> Callable[[User], User]:
    needed = ROLE_LEVEL[minimum]

    def _checker(user: User = Depends(get_current_user)) -> User:
        if ROLE_LEVEL.get(user.role_name, 0) < needed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role '{minimum}' or higher")
        return user

    return _checker


require_viewer = require_role("viewer")
require_analyst = require_role("analyst")
require_admin = require_role("admin")
