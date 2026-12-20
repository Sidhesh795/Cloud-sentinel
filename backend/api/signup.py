"""Self-service workspace creation. Only the mailbox owner chooses credentials."""
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from urllib.error import URLError
from urllib.request import Request, urlopen

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.auth.auth import hash_password
from backend.config import DEMO_MODE
from backend.database import get_db
from backend.models import Organization, SignupLink, User
from backend.security.ratelimit import ip_limit, limiter

router = APIRouter(prefix="/signup", tags=["signup"])


class Start(BaseModel):
    email: EmailStr = Field(max_length=255)


class Finish(BaseModel):
    token: str = Field(min_length=40, max_length=100)
    organization: str = Field(min_length=1, max_length=120)
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9.-]+$")
    password: str = Field(min_length=12, max_length=72)


def send_link(email: str, token: str):
    send_email_link(email, token, "signup=verify", "Verify your email to create a CloudSentinel workspace",
                    "Create your workspace within 20 minutes")


def send_email_link(email: str, token: str, query: str, subject: str, instruction: str):
    origin = os.getenv("SIGNUP_PUBLIC_ORIGIN", "").rstrip("/")
    sender = os.getenv("SIGNUP_FROM_EMAIL")
    key = os.getenv("RESEND_API_KEY")
    if not (origin.startswith("https://") and sender and key):
        raise HTTPException(503, "Workspace verification email is unavailable.")
    data = {"from": sender, "to": [email], "subject": subject,
            "text": f"{instruction}:\n{origin}/?{query}#token={token}\n\nIf you did not request this, you can ignore this email."}
    request = Request("https://api.resend.com/emails", data=json.dumps(data).encode(),
                      headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                               "User-Agent": "CloudSentinel/1.0"})
    try:
        with urlopen(request, timeout=8) as result:
            result.read()
    except (URLError, TimeoutError):
        raise HTTPException(503, "Email delivery failed. Please try again.") from None


@router.post("/request", status_code=202, dependencies=[Depends(ip_limit("signup", "RL_SIGNUP", 600))])
def request_link(body: Start, db: Session = Depends(get_db)):
    if DEMO_MODE:
        raise HTTPException(503, "Workspace signup requires a non-demo deployment.")
    email = str(body.email).lower()
    limiter.check("signup:email:" + hashlib.sha256(email.encode()).hexdigest(), 3, 600)
    now = datetime.now(timezone.utc)
    db.execute(delete(SignupLink).where(SignupLink.expires_at <= now))
    token = secrets.token_urlsafe(32)
    db.add(SignupLink(digest=hashlib.sha256(token.encode()).hexdigest(), email=email,
                      expires_at=now + timedelta(minutes=20)))
    db.commit()
    send_link(email, token)
    return {"message": "Check your email for the verification link."}


@router.post("/complete", status_code=201, dependencies=[Depends(ip_limit("signup-finish", "RL_SIGNUP", 600))])
def complete(body: Finish, db: Session = Depends(get_db)):
    if DEMO_MODE:
        raise HTTPException(503, "Workspace signup requires a non-demo deployment.")
    name = body.organization.strip()
    if not name or len(body.password.encode()) > 72:
        raise HTTPException(422, "Enter a workspace name and a password of at most 72 UTF-8 bytes.")
    digest = hashlib.sha256(body.token.encode()).hexdigest()
    email = db.scalar(delete(SignupLink).where(SignupLink.digest == digest,
                      SignupLink.expires_at > datetime.now(timezone.utc)).returning(SignupLink.email))
    if not email:
        raise HTTPException(400, "This verification link is expired or already used.")
    if db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise HTTPException(409, "This email already has an account. Sign in instead.")
    if db.scalar(select(User.id).where(func.lower(User.username) == body.username)):
        raise HTTPException(409, "Choose a different username.")
    try:
        org = Organization(name=name, setup_step="welcome", slug="org-" + secrets.token_hex(12), environment="PROD")
        db.add(org)
        db.flush()
        db.add(User(username=body.username, email=email, password_hash=hash_password(body.password),
                    organization_id=org.id, display_name=body.username, role="ADMIN"))
        db.execute(delete(SignupLink).where(SignupLink.email == email))
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This username or email is already registered.") from None
    return {"message": "Workspace created. Sign in with your new username."}
