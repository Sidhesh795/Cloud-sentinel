"""One-time recovery and employee invitations. Never accept a tenant or role from a recipient."""
import hashlib
import logging
import secrets
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.api.signup import Start, send_email_link
from backend.auth.auth import hash_password, require_roles
from backend.config import DEMO_MODE
from backend.billing import require_seat
from backend.database import get_db
from backend.models import AccountLink, User, utcnow
from backend.security.ratelimit import ip_limit, limiter

router = APIRouter(prefix="/account", tags=["account"])
log = logging.getLogger(__name__)


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=40, max_length=100)
    password: str = Field(min_length=12, max_length=72)


class Acceptance(Credentials):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9.-]+$")


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def issue(db, actor, email, purpose, minutes):
    now = utcnow()
    token = secrets.token_urlsafe(32)
    db.execute(delete(AccountLink).where(AccountLink.expires_at <= now))
    db.add(AccountLink(digest=digest(token), email=email, actor_id=actor.id,
                       version=actor.auth_version, organization_id=actor.organization_id,
                       purpose=purpose, expires_at=now + timedelta(minutes=minutes)))
    db.commit()
    return token


def invalid():
    return HTTPException(400, "This link is invalid or expired. Request a new one.")


def consume(db, body, purpose):
    if DEMO_MODE:
        raise HTTPException(403, "Unavailable in demo mode.")
    if len(body.password.encode()) > 72:
        raise HTTPException(422, "Use a password of at most 72 UTF-8 bytes.")
    link = db.scalar(delete(AccountLink).where(
        AccountLink.digest == digest(body.token), AccountLink.purpose == purpose,
        AccountLink.expires_at > utcnow()).returning(AccountLink))
    if not link:
        raise invalid()
    return link


def deliver_reset(email, token):
    try:
        send_email_link(email, token, "account=reset", "Reset your CloudSentinel password",
                        "Choose a new password within 20 minutes")
    except HTTPException:
        log.warning("Password reset email delivery failed")


@router.post("/forgot", status_code=202, dependencies=[Depends(ip_limit("forgot", "RL_SIGNUP", 600))])
def forgot(body: Start, tasks: BackgroundTasks, db: Session = Depends(get_db)):
    email = str(body.email).lower()
    limiter.check("forgot:" + digest(email), 3, 600)
    users = db.scalars(select(User).where(func.lower(User.email) == email).limit(2)).all()
    if not DEMO_MODE and len(users) == 1 and users[0].is_active and users[0].status == "ACTIVE":
        tasks.add_task(deliver_reset, email, issue(db, users[0], email, "reset", 20))
    return {"message": "If this account is active, a reset link will arrive shortly. It expires in 20 minutes."}


@router.post("/reset", dependencies=[Depends(ip_limit("reset", "RL_SIGNUP", 600))])
def reset(body: Credentials, db: Session = Depends(get_db)):
    link = consume(db, body, "reset")
    changed = db.execute(update(User).where(
        User.id == link.actor_id, User.auth_version == link.version, User.is_active.is_(True),
        User.status == "ACTIVE", func.lower(User.email) == link.email,
    ).values(password_hash=hash_password(body.password), auth_version=User.auth_version + 1))
    if changed.rowcount != 1:
        raise invalid()
    db.commit()
    return {"message": "Password updated. Sign in with your new password."}


@router.post("/invite", status_code=202)
def invite(body: Start, db: Session = Depends(get_db), admin: User = Depends(require_roles("ADMIN"))):
    if DEMO_MODE or not admin.organization_id or admin.status != "ACTIVE" or admin.organization.status != "ACTIVE":
        raise HTTPException(403, "An active workspace administrator is required.")
    email = str(body.email).lower()
    limiter.check(f"invite:{admin.organization_id}", 30, 600)
    limiter.check("invite-email:" + digest(email), 3, 600)
    if db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise HTTPException(409, "This address cannot be invited.")
    require_seat(db, admin.organization_id)
    token = issue(db, admin, email, "invite", 1440)
    try:
        send_email_link(email, token, "account=accept", "CloudSentinel employee invitation",
                        "Accept your invitation as an employee within 24 hours")
    except HTTPException:
        db.execute(delete(AccountLink).where(AccountLink.digest == digest(token)))
        db.commit()
        raise
    return {"message": "Invitation sent. The link expires in 24 hours."}


@router.post("/accept", status_code=201, dependencies=[Depends(ip_limit("accept", "RL_SIGNUP", 600))])
def accept(body: Acceptance, db: Session = Depends(get_db)):
    link = consume(db, body, "invite")
    admin = db.get(User, link.actor_id)
    if not (admin and admin.is_active and admin.status == "ACTIVE" and admin.role.upper() == "ADMIN"
            and link.organization_id and admin.organization_id == link.organization_id
            and admin.auth_version == link.version and admin.organization.status == "ACTIVE"):
        raise invalid()
    if db.scalar(select(User.id).where(func.lower(User.email) == link.email)):
        raise invalid()
    if db.scalar(select(User.id).where(func.lower(User.username) == body.username)):
        raise HTTPException(409, "Choose another username.")
    require_seat(db, link.organization_id)
    db.add(User(username=body.username, display_name=body.username, email=link.email,
                organization_id=link.organization_id, role="EMPLOYEE", password_hash=hash_password(body.password)))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This username or email is already registered.") from None
    return {"message": "Your employee account is ready. Sign in to your workspace."}
