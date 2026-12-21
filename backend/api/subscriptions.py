"""Admin-managed Razorpay test subscriptions. No client-supplied price or tenant."""
import hashlib
import hmac
import json
import os
import re
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from backend import billing as pay
from backend.api.onboarding import workspace
from backend.database import get_db
from backend.models import BillingReceipt, Organization, Subscription
from backend.security.ratelimit import limiter

router = APIRouter(prefix="/billing", tags=["billing"])


class Checkout(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tier: Literal["starter", "team", "business"]


@router.get("/plans")
def plans():
    return pay.PLANS


def summary(db, org_id):
    allowed = pay.eligible(db, org_id)
    sub = db.get(Subscription, org_id) if allowed else None
    tier = pay.effective(sub)
    return dict(tier=tier, seats=pay.PLANS[tier]["seats"], used=pay.used(db, org_id),
                checkout_enabled=allowed and pay.configured(), limits_enabled=allowed,
                status=sub.status if sub else "free", subscription=sub.tier if sub else None,
                period_end=sub.period_end if sub else None,
                cancel_requested=bool(sub and sub.cancel_requested),
                checkout_url=sub.checkout_url if sub and pay.configured() else None)


@router.get("")
def billing(org: Organization = Depends(workspace), db: Session = Depends(get_db)):
    return summary(db, org.id)


def current(db, org_id):
    if not pay.eligible(db, org_id):
        raise HTTPException(403, "Test checkout is unavailable for this workspace.")
    limiter.check(f"billing:{org_id}", 20, 60)
    if not pay.configured():
        raise HTTPException(503, "Configure Razorpay test credentials first.")
    pay.lock_workspace(db, org_id)
    return db.get(Subscription, org_id)


def sync(sub):
    pay.apply_snapshot(sub, pay.provider("GET", "subscriptions/" + sub.provider_id))


@router.post("/checkout")
def checkout(body: Checkout, org: Organization = Depends(workspace), db: Session = Depends(get_db)):
    sub = current(db, org.id)
    if sub and sub.status not in pay.TERMINAL:
        if sub.tier == body.tier and sub.status == "created":
            return summary(db, org.id)
        raise HTTPException(409, "Refresh or finish your existing subscription before starting another.")
    if pay.effective(sub) != "free" or pay.used(db, org.id) > pay.PLANS[body.tier]["seats"]:
        raise HTTPException(409, "This plan is unavailable for the current membership or paid period.")
    pay.verify_price(body.tier)
    pid = pay.plan_id(body.tier)
    result = pay.provider("POST", "subscriptions", {
        "plan_id": pid, "quantity": 1, "total_count": 12, "customer_notify": False,
        "expire_by": int(time.time()) + 3600, "notes": {"workspace_id": str(org.id)},
    })
    if not re.fullmatch("sub_[a-zA-Z0-9]+", result.get("id") or "") or result.get("status") != "created":
        raise HTTPException(502, pay.INVALID)
    if sub is None:
        sub = Subscription(organization_id=org.id)
        db.add(sub)
    sub.provider_id, sub.plan_id, sub.tier = result["id"], pid, body.tier
    sub.status, sub.cancel_requested, sub.period_end = "created", False, None
    pay.apply_snapshot(sub, result)
    db.commit()
    return summary(db, org.id)


@router.post("/refresh")
def refresh(org: Organization = Depends(workspace), db: Session = Depends(get_db)):
    sub = current(db, org.id)
    if sub:
        sync(sub)
        db.commit()
    return summary(db, org.id)


@router.post("/cancel")
def cancel(org: Organization = Depends(workspace), db: Session = Depends(get_db)):
    sub = current(db, org.id)
    if not sub or sub.status in pay.TERMINAL or sub.cancel_requested:
        raise HTTPException(409, "No subscription is available to cancel.")
    sync(sub)
    if sub.status not in pay.TERMINAL:
        result = pay.provider("POST", f"subscriptions/{sub.provider_id}/cancel",
                              {"cancel_at_cycle_end": sub.status == "active"})
        pay.apply_snapshot(sub, result)
        sub.cancel_requested = True
    db.commit()
    return summary(db, org.id)


async def raw_body(request: Request) -> bytes:
    return await request.body()


@router.post("/webhook")
def webhook(request: Request, raw: bytes = Depends(raw_body), db: Session = Depends(get_db)):
    if not pay.configured():
        raise HTTPException(503, "Billing disabled.")
    expected = hmac.new(os.environ["RAZORPAY_WEBHOOK_SECRET"].encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(), request.headers.get("X-Razorpay-Signature", "").encode()):
        raise HTTPException(400, "Invalid webhook signature.")
    try:
        body = json.loads(raw)
        if not body["event"].startswith("subscription."):
            return {"received": True}
        sid = body["payload"]["subscription"]["entity"]["id"]
        if not isinstance(sid, str):
            raise ValueError
    except (KeyError, TypeError, AttributeError, ValueError):
        raise HTTPException(400, "Invalid webhook body.") from None
    org_id = db.query(Subscription.organization_id).filter_by(provider_id=sid).scalar()
    if pay.eligible(db, org_id):
        pay.lock_workspace(db, org_id)
        receipt = hashlib.sha256(raw).hexdigest()
        sub = db.get(Subscription, org_id)
        if sub.provider_id == sid and not db.get(BillingReceipt, receipt):
            # Fetch current state so late events cannot roll a subscription backwards.
            sync(sub)
            db.add(BillingReceipt(digest=receipt))
            db.commit()
    return {"received": True}
