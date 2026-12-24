import time
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.exc import IntegrityError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from backend.auth.auth import (
    _payload,
    access_digest,
    bearer_scheme,
    authenticate_user,
    create_access_token,
    create_mfa_pending_token,
    get_current_user,
    username_from_pending_token,
)
from backend import config
from backend.database import get_db
from backend.security.ratelimit import ip_limit, too_many, username_blocked, username_failed
from backend.models import RevokedAccessToken, User
from backend.schemas import LoginRequest, LoginResponse, MfaLoginRequest, UserBase, UserSummary


router = APIRouter(prefix="/auth", tags=["auth"])


def _finish_login(db: Session, user: User, mfa_at: int | None = None) -> LoginResponse:
    now = datetime.now(timezone.utc)
    user.last_login = now
    user.last_seen = now
    db.commit()
    return LoginResponse(
        access_token=create_access_token(user.username, version=user.auth_version, mfa_at=mfa_at),
        user=UserSummary.model_validate(user),
    )


@router.post("/login", response_model=LoginResponse, dependencies=[Depends(ip_limit("login", "RL_LOGIN_PER_MIN"))])
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> LoginResponse:
    from backend.security.behavior import record_login

    ip = request.client.host if request.client else None
    if wait := username_blocked(payload.username):
        raise too_many(wait)
    user = authenticate_user(db, payload.username, payload.password)
    if user is None:
        username_failed(payload.username)
    if user is not None and user.mfa_enabled:
        return LoginResponse(mfa_required=True, mfa_token=create_mfa_pending_token(user.username, version=user.auth_version))
    record_login(db, payload.username, user, ip)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return _finish_login(db, user)


@router.post("/mfa/verify", response_model=LoginResponse, dependencies=[Depends(ip_limit("mfa", "RL_MFA_PER_MIN"))])
def verify_mfa(payload: MfaLoginRequest, request: Request, db: Session = Depends(get_db)) -> LoginResponse:
    from backend.security import mfa
    from backend.security.behavior import record_login

    username = username_from_pending_token(payload.mfa_token, db)
    user = db.query(User).filter(User.username == username).first() if username else None
    if user is None or not user.is_active or not user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA session expired. Sign in again.")
    ok = mfa.check_code(db, user, payload.code)
    record_login(db, user.username, user if ok else None, request.client.host if request.client else None)
    if not ok:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid code")
    return _finish_login(db, user, mfa_at=int(datetime.now(timezone.utc).timestamp()))


@router.get("/me", response_model=UserBase)
def read_current_user(current_user: User = Depends(get_current_user)) -> User:
    return current_user


@router.post("/logout", status_code=204)
def logout(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    token = credentials.credentials
    payload = _payload(token)
    if not payload:
        raise HTTPException(401, "Session expired.")
    digest = access_digest(token)
    db.query(RevokedAccessToken).filter(RevokedAccessToken.expires_at <= int(time.time())).delete()
    db.add(RevokedAccessToken(digest=digest, expires_at=payload["exp"]))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        # Another tab may have committed the same logout concurrently.
        if not db.get(RevokedAccessToken, digest):
            raise
