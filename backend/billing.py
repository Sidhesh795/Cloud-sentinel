"""Test-only subscription adapter and workspace seat policy."""
import os
import re
import time

import httpx
from fastapi import HTTPException
from sqlalchemy import select, update

from backend import config
from backend.models import Organization, Subscription, User

# Monthly INR, active members including administrators.
PLANS = {
    "free": {"price": 0, "seats": 5},
    "starter": {"price": 299, "seats": 15},
    "team": {"price": 699, "seats": 50},
    "business": {"price": 1499, "seats": 150},
}
TERMINAL = {"cancelled", "completed", "expired"}
INVALID = "Razorpay returned an unexpected subscription. Contact the workspace administrator."


def enabled():
    return not config.DEMO_MODE and os.getenv("BILLING_MODE") == "razorpay_workspace_test"


def eligible(db, org_id):
    org = db.get(Organization, org_id) if enabled() and org_id else None
    return bool(org and org.billing_test_enabled)


def plan_id(tier):
    return os.getenv("RAZORPAY_" + tier.upper() + "_PLAN_ID", "")


def configured():
    ids = {plan_id(tier) for tier in ("starter", "team", "business")}
    return bool(enabled() and os.getenv("RAZORPAY_KEY_ID", "").startswith("rzp_test_")
                and os.getenv("RAZORPAY_KEY_SECRET") and os.getenv("RAZORPAY_WEBHOOK_SECRET")
                and len(ids) == 3 and all(re.fullmatch(r"plan_[a-zA-Z0-9]+", x) for x in ids))


def provider(method, path, body=None):
    if not configured():
        raise HTTPException(503, "Razorpay test checkout is not configured.")
    try:
        response = httpx.request(method, "https://api.razorpay.com/v1/" + path,
                                 auth=(os.environ["RAZORPAY_KEY_ID"], os.environ["RAZORPAY_KEY_SECRET"]),
                                 json=body, timeout=8, follow_redirects=False)
        response.raise_for_status()
        result = response.json()
        if isinstance(result, dict):
            return result
    except (httpx.HTTPError, ValueError):
        pass
    raise HTTPException(502, "Razorpay could not confirm this request. Refresh billing before retrying.")


def verify_price(tier):
    pid = plan_id(tier)
    plan = provider("GET", "plans/" + pid)
    item = plan.get("item") or {}
    if (plan.get("id") != pid or plan.get("period") != "monthly" or plan.get("interval") != 1
            or item.get("currency") != "INR" or item.get("amount") != PLANS[tier]["price"] * 100):
        raise HTTPException(503, "The test plan does not match the displayed price or billing interval.")


def apply_snapshot(sub, data):
    status = data.get("status")
    if (data.get("id") != sub.provider_id or data.get("plan_id") != sub.plan_id
            or data.get("quantity") != 1 or status not in TERMINAL | {"created", "authenticated", "active", "pending", "halted", "paused"}):
        raise HTTPException(502, INVALID)
    end = data.get("current_end")
    if end is not None and not isinstance(end, int):
        raise HTTPException(502, INVALID)
    if sub.status in TERMINAL and status != sub.status:
        raise HTTPException(502, INVALID)
    sub.status = status
    if status == "active":
        sub.period_end = end if (data.get("paid_count") or 0) > 0 else None
    if status == "created":
        link = data.get("short_url") or ""
        if not re.fullmatch(r"https://(?:rzp\.io|rzp\.cx|razorpay\.com)/[a-zA-Z0-9_/-]+", link):
            raise HTTPException(502, "Razorpay did not return a supported checkout link.")
        sub.checkout_url = link
    else:
        sub.checkout_url = None


def effective(sub):
    if (enabled() and sub and sub.status in {"active", "pending", "completed"}
            and sub.period_end and sub.period_end > time.time()):
        return sub.tier
    return "free"


def lock_workspace(db, org_id):
    # Serialize changes on the workspace row, including SQLite's single-writer path.
    if db.get_bind().dialect.name == "sqlite":
        db.execute(update(Organization).where(Organization.id == org_id).values(name=Organization.name))
    else:
        db.execute(select(Organization.id).where(Organization.id == org_id).with_for_update())


def used(db, org_id):
    return db.query(User).filter_by(organization_id=org_id, is_active=True, status="ACTIVE").count()


def require_seat(db, org_id):
    if not eligible(db, org_id):
        return
    lock_workspace(db, org_id)
    tier = effective(db.get(Subscription, org_id))
    if used(db, org_id) >= PLANS[tier]["seats"]:
        raise HTTPException(409, "Workspace seat limit reached. Ask an administrator to review billing.")
