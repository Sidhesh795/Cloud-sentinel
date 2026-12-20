"""Workspace setup. Progress is a bookmark, never evidence of authorization."""
from io import BytesIO
from pathlib import Path
from typing import Literal
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.auth.auth import require_roles
from backend.database import get_db
from backend.models import AccountLink, Application, Device, Organization, User, utcnow
from backend.schemas import ApplicationRead, OrganizationRead
from backend.security.policy_engine import POLICY_MATRIX

router = APIRouter(prefix="/organization/setup", tags=["organization"])


def workspace(admin: User = Depends(require_roles("ADMIN"))) -> Organization:
    org = admin.organization
    if admin.status != "ACTIVE" or not org or org.status != "ACTIVE":
        raise HTTPException(403, "An active workspace administrator is required.")
    return org


class Bookmark(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    step: Literal["profile", "team", "agent", "device", "application", "policy", "summary", "finished"]
    name: str | None = Field(default=None, min_length=1, max_length=120)


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=120)
    sensitivity: int = Field(ge=0, le=100)
    provider: Literal["AWS", "AZURE", "GCP", "OTHER"]


@router.get("")
def overview(org: Organization = Depends(workspace), db: Session = Depends(get_db)):
    return {
        "enrolled": db.query(Device).filter(Device.organization_id == org.id,
                                             Device.credential_hash.isnot(None)).count(),
        "pending": db.query(AccountLink).filter(AccountLink.organization_id == org.id,
                                                AccountLink.purpose == "invite",
                                                AccountLink.expires_at > utcnow()).count(),
        "policy": POLICY_MATRIX,
    }


@router.patch("", response_model=OrganizationRead)
def save(body: Bookmark, org: Organization = Depends(workspace), db: Session = Depends(get_db)):
    if body.name is not None:
        org.name = body.name
    org.setup_step = body.step
    org.updated_at = utcnow()
    db.commit()
    return org


@router.post("/applications", status_code=201, response_model=ApplicationRead)
def register(body: Resource, org: Organization = Depends(workspace), db: Session = Depends(get_db)):
    app = Application(organization_id=org.id, name=body.name, sensitivity=body.sensitivity,
                      cloud_provider=body.provider, category="Internal", description="Workspace application")
    db.add(app)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Application name unavailable. Choose another name.") from None
    return app


@router.get("/agent")
def agent_package(org: Organization = Depends(workspace)):
    root = Path(__file__).resolve().parents[2] / "agent"
    output = BytesIO()
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for filename in ("__init__.py", "__main__.py", "cli.py", "collectors.py", "secure_store.py", "service.py"):
            archive.write(root / filename, "agent/" + filename)
    return Response(output.getvalue(), media_type="application/zip", headers={
        "Content-Disposition": 'attachment; filename="cloudsentinel-agent.zip"',
        "Cache-Control": "private, no-store",
    })
