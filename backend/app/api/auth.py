from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user, get_token_payload
from app.core.security import create_access_token, hash_password, needs_rehash, revoke_token, verify_password
from app.models import Role, User
from app.schemas import LoginRequest, ProfileUpdate, RegisterRequest, TokenResponse, UserOut
from app.services.audit_service import audit

router = APIRouter(prefix="/auth", tags=["auth"])

# Hash of a random password: used to equalise timing when the e-mail is unknown.
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


def user_out(u: User) -> UserOut:
    return UserOut(id=u.id, email=u.email, full_name=u.full_name, role=u.role_name, is_active=u.is_active,
                   created_at=u.created_at, last_login_at=u.last_login_at, bio=u.bio)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> UserOut:
    email = body.email.lower()
    if db.scalar(select(User.id).where(func.lower(User.email) == email)):
        audit(db, "auth.register", request=request, status="failure", details={"email": email, "reason": "exists"})
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this e-mail already exists")
    role = db.scalar(select(Role).where(Role.name == get_settings().default_registration_role))
    user = User(email=email, full_name=body.full_name.strip(), hashed_password=hash_password(body.password),
                role_id=role.id)
    db.add(user)
    db.commit()
    audit(db, "auth.register", user_id=user.id, request=request, resource_type="user", resource_id=user.id)
    return user_out(user)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    email = body.email.lower()
    user = db.scalar(select(User).where(func.lower(User.email) == email))
    ok = verify_password(body.password, user.hashed_password if user else _DUMMY_HASH)
    if not user or not ok or not user.is_active:
        audit(db, "auth.login", user_id=user.id if user else None, request=request, status="failure",
              details={"email": email})
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid e-mail or password")
    if needs_rehash(user.hashed_password):
        user.hashed_password = hash_password(body.password)
    user.last_login_at = datetime.now(UTC)
    db.commit()
    token, ttl = create_access_token(user.id, user.role_name)
    audit(db, "auth.login", user_id=user.id, request=request)
    return TokenResponse(access_token=token, expires_in=ttl, user=user_out(user))


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, payload: dict = Depends(get_token_payload), user: User = Depends(get_current_user),
           db: Session = Depends(get_db)) -> None:
    revoke_token(payload["jti"], payload["exp"])
    audit(db, "auth.logout", user_id=user.id, request=request)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return user_out(user)


@router.patch("/me", response_model=UserOut)
def update_me(body: ProfileUpdate, request: Request, user: User = Depends(get_current_user),
              db: Session = Depends(get_db)) -> UserOut:
    if body.full_name is not None:
        user.full_name = body.full_name.strip()
    if body.bio is not None:
        user.bio = body.bio
    if body.new_password:
        if not body.current_password or not verify_password(body.current_password, user.hashed_password):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
        user.hashed_password = hash_password(body.new_password)
    db.commit()
    audit(db, "auth.profile_update", user_id=user.id, request=request,
          details={"password_changed": bool(body.new_password)})
    return user_out(user)
