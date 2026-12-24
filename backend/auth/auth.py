import hashlib
from uuid import uuid4
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend import models
from backend.config import DEMO_MODE, JWT_SECRET, MFA_VALID_MINUTES, SESSION_MINUTES
from backend.database import get_db


SECRET_KEY = JWT_SECRET
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))


def create_access_token(subject: str, expires_delta: timedelta | None = None, mfa_at: int | None = None, *, version: int = 0) -> str:
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload = {"sub": subject, "v": version, "exp": expire, "jti": uuid4().hex}
    if mfa_at:
        payload["mfa_at"] = mfa_at
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_gateway_token(subject: str, mfa_at: int | None = None, *, version: int = 0, binding: str | None = None) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=SESSION_MINUTES)
    payload = {"sub": subject, "v": version, "aud": "gateway", "exp": expire}
    if binding:
        payload["binding"] = binding
    if mfa_at:
        payload["mfa_at"] = mfa_at
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_mfa_pending_token(subject: str, *, version: int = 0) -> str:
    """Short-lived proof that the password step passed. Audience 'mfa' means it never authenticates API calls."""
    expire = datetime.now(timezone.utc) + timedelta(minutes=5)
    return jwt.encode({"sub": subject, "v": version, "aud": "mfa", "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)


def username_from_pending_token(token: str, db: Session) -> str | None:
    try:
        return _current_subject(db, jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], audience="mfa"))
    except jwt.PyJWTError:
        return None


def _payload(token: str) -> dict | None:
    for kwargs in ({"audience": "gateway"}, {}):
        try:
            return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], **kwargs)
        except jwt.PyJWTError:
            continue
    return None


def _current_subject(db: Session, payload: dict | None) -> str | None:
    if not payload:
        return None
    return db.query(models.User.username).filter_by(
        username=payload.get("sub"), auth_version=payload.get("v", 0),
        is_active=True, status="ACTIVE",
    ).scalar()


def access_digest(token: str) -> str:
    # Fingerprint the signed input, including for older tokens without a jti.
    return hashlib.sha256(token.rsplit(".", 1)[0].encode()).hexdigest()


def username_from_token(token: str, db: Session) -> str | None:
    """Accepts a gateway session token or a regular access token."""
    payload = _payload(token)
    if payload and not payload.get("aud") and db.get(models.RevokedAccessToken, access_digest(token)):
        return None
    return _current_subject(db, payload)


def gateway_binding(token: str) -> str | None:
    payload = _payload(token) or {}
    return payload.get("binding") if payload.get("aud") == "gateway" else None


def mfa_at_from_token(token: str) -> int | None:
    """Unix time of the TOTP step-up carried by the token, if it is still fresh."""
    payload = _payload(token or "")
    at = payload.get("mfa_at") if payload else None
    if isinstance(at, int) and 0 <= datetime.now(timezone.utc).timestamp() - at <= MFA_VALID_MINUTES * 60:
        return at
    return None


def authenticate_user(db: Session, username: str, password: str) -> models.User | None:
    clean_username = (username or "").strip()
    user = (
        db.query(models.User)
        .filter(func.lower(models.User.username) == clean_username.lower())
        .first()
    )
    if not user and DEMO_MODE:
        from backend.data.seed import (
            DEMO_PASSWORD,
            USERS,
            upsert_baseline_telemetry,
            upsert_device,
            upsert_organization,
            upsert_security_tags,
            upsert_user,
        )

        demo_match = next(
            (u for u in USERS if u["username"].lower() == clean_username.lower()),
            None,
        )
        if demo_match and password == DEMO_PASSWORD:
            org = upsert_organization(db)
            user = upsert_user(db, org, demo_match)
            device = upsert_device(db, user)
            upsert_security_tags(db, user, device)
            upsert_baseline_telemetry(db, user, device)
            db.commit()
            db.refresh(user)

    if not user:
        return None

    if not user.is_active or getattr(user, "status", "ACTIVE") != "ACTIVE":
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def normalize_role(role: str) -> str:
    return role.strip().upper()


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> models.User:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    if not username or db.get(models.RevokedAccessToken, access_digest(credentials.credentials)):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = db.query(models.User).filter(models.User.username == username).first()
    if user is None or not user.is_active or user.auth_version != payload.get("v", 0):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*allowed_roles: str):
    allowed = {normalize_role(role) for role in allowed_roles}

    def dependency(current_user: models.User = Depends(get_current_user)) -> models.User:
        if normalize_role(current_user.role) not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role for this operation",
            )
        return current_user

    return dependency


def require_admin_or_security(
    current_user: models.User = Depends(get_current_user),
) -> models.User:
    role = normalize_role(current_user.role)
    if role not in {"ADMIN", "SECURITY_ANALYST", "ANALYST"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator or security analyst role required",
        )
    return current_user


PRIVILEGED_ROLES = {"ADMIN", "SECURITY_ANALYST", "ANALYST"}


def is_privileged(user: models.User) -> bool:
    return normalize_role(user.role) in PRIVILEGED_ROLES


def get_scoped_user(db: Session, current_user: models.User, user_id: int) -> models.User:
    """Target user visible to current_user: self, or same-org user for privileged roles. 404 otherwise."""
    if user_id == current_user.id:
        return current_user
    target = db.query(models.User).filter(models.User.id == user_id).first()
    if (
        target is None
        or not is_privileged(current_user)
        or target.organization_id != current_user.organization_id
    ):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return target
