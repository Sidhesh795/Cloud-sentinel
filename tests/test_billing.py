import hashlib
import hmac
import json
import time

import pytest

from backend import billing
from backend.api import account_links
from backend.models import Organization, Subscription, User
from tests.conftest import TestingSessionLocal

BASE = "/api/billing"


@pytest.fixture
def admin(client, monkeypatch):
    monkeypatch.setattr(billing.config, "DEMO_MODE", False)
    monkeypatch.setattr(account_links, "DEMO_MODE", False)
    for key, value in dict(BILLING_MODE="razorpay_workspace_test", RAZORPAY_KEY_ID="rzp_test_mock",
                           RAZORPAY_KEY_SECRET="fake", RAZORPAY_WEBHOOK_SECRET="mock-hook",
                           RAZORPAY_STARTER_PLAN_ID="plan_starter", RAZORPAY_TEAM_PLAN_ID="plan_team", RAZORPAY_BUSINESS_PLAN_ID="plan_business").items():
        monkeypatch.setenv(key, value)
    with TestingSessionLocal() as db:
        user = db.query(User).one()
        user.role = "ADMIN"
        user.organization.billing_test_enabled = True
        db.commit()
    return client


@pytest.fixture
def gateway(monkeypatch):
    state = dict(id="sub_demo", plan_id="plan_team", quantity=1, status="created",
                 short_url="https://rzp.io/i/test", paid_count=0)
    calls = []

    def fake(method, path, body=None):
        calls.append((method, path, body))
        if path.startswith("plans/"):
            return dict(id="plan_team", interval=1, period="monthly", item=dict(currency="INR", amount=69900))
        return state.copy()

    monkeypatch.setattr(billing, "provider", fake)
    return state, calls


def test_privileges_and_test_mode(client):
    assert client.anon.get(BASE+"/plans").json()["free"]["price"] == 0
    assert client.anon.get(BASE).status_code == 401
    assert client.get(BASE).status_code == 403
    assert client.post(BASE+"/checkout", json={"tier":"team"}).status_code == 403
    assert client.post(BASE+"/cancel").status_code == 403


def test_disabled_and_tampering(admin, monkeypatch):
    assert admin.post(BASE+"/checkout", json=dict(tier="team", amount=1)).status_code == 422
    monkeypatch.setenv("RAZORPAY_KEY_ID", "rzp_live_invalid")
    assert not admin.get(BASE).json()["checkout_enabled"]
    assert admin.post(BASE+"/checkout", json=dict(tier="team")).status_code == 503


def test_test_checkout_and_signed_event(admin, gateway):
    state, calls = gateway
    for _ in range(2):
        response = admin.post(BASE+"/checkout", json=dict(tier="team")).json()
        assert response["tier"] == "free" and response["checkout_url"] == state["short_url"]
    assert len(calls) == 2 and calls[-1][2]["plan_id"] == "plan_team"
    assert admin.post(BASE+"/checkout", json=dict(tier="business")).status_code == 409
    raw = json.dumps(dict(event="subscription.charged",payload=dict(subscription=dict(entity=state)))).encode()
    signature = hmac.new(b"mock-hook", raw, hashlib.sha256).hexdigest()
    headers = {"X-Razorpay-Signature": signature}
    hook = BASE + "/webhook"
    assert admin.anon.post(hook, content=raw+b" ", headers=headers).status_code == 400
    state.update(status="active", paid_count=1, current_end=int(time.time())+3600)
    for _ in range(2):
        assert admin.anon.post(hook, content=raw, headers=headers).status_code == 200
    assert len(calls) == 3
    assert admin.get(BASE).json()["tier"] == "team"
    assert admin.post(BASE+"/cancel").json()["cancel_requested"]
    assert calls[-1][2] == {"cancel_at_cycle_end": True}
    assert admin.post(BASE+"/cancel").status_code == 409
    state.update(status="cancelled")
    assert admin.post(BASE+"/refresh").json()["tier"] == "free"


def test_no_access_without_payment_or_after_expiry(admin, gateway):
    state, _ = gateway
    admin.post(BASE+"/checkout", json=dict(tier="team"))
    state.update(status="active", current_end=int(time.time()) + 20)
    assert admin.post(BASE+"/refresh").json()["tier"] == "free"
    state.update(paid_count=1, current_end=int(time.time())-10)
    assert admin.post(BASE+"/refresh").json()["tier"] == "free"
    state.update(plan_id="plan_wrong")
    assert admin.post(BASE+"/refresh").status_code == 502


def test_workspace_boundary(admin, gateway):
    admin.post(BASE+"/checkout", json=dict(tier="team"))
    with TestingSessionLocal() as db:
        org = Organization(name="Other",slug="other")
        db.add(org)
        db.flush()
        db.query(User).one().organization_id = org.id
        db.commit()
    assert admin.get(BASE).json()["checkout_url"] is None
    assert not admin.get(BASE).json()["limits_enabled"]
    assert not admin.get(BASE).json()["checkout_enabled"]
    assert admin.post(BASE+"/checkout", json={"tier":"starter"}).status_code == 403
    assert admin.post(BASE+"/refresh").status_code == 403
    assert admin.post(BASE+"/cancel").status_code == 403


def test_seat_cap(admin, monkeypatch):
    sent = []
    monkeypatch.setattr(account_links, "send_email_link", lambda *args: sent.append(args))
    assert admin.post("/api/account/invite", json=dict(email="pending@example.com")).status_code == 202
    with TestingSessionLocal() as db:
        org_id = db.query(User).one().organization_id
        for i in range(5):
            db.add(User(organization_id=org_id, username=f"member{i}", email=f"member{i}@example.com",
                        display_name="Employee", password_hash="unused", role="EMPLOYEE",
                        is_active=i<4, status="ACTIVE" if i<4 else "DISABLED"))
        db.commit()
        disabled = db.query(User).filter_by(status="DISABLED").one().id
    assert admin.get(BASE).json()["used"] == 5
    assert admin.post("/api/account/invite", json=dict(email="new@example.com")).status_code == 409
    assert admin.anon.post("/api/account/accept", json=dict(token=sent[0][1],username="newuser",
                                                            password="test-only-secret")).status_code == 409
    assert admin.patch(f"/api/admin/users/{disabled}", json=dict(status="ACTIVE")).status_code == 409
    body = dict(username="member6", email="member6@example.com", display_name="Six",
                password="local-test-pass",role="EMPLOYEE",status="ACTIVE")
    assert admin.post("/api/admin/users", json=body).status_code == 409


def test_wrong_price_rejected(admin, monkeypatch):
    monkeypatch.setattr(billing, "provider", lambda *args: dict(id="plan_team",interval=1,period="monthly",
                                                               item=dict(currency="INR",amount=100)))
    assert admin.post(BASE+"/checkout", json=dict(tier="team")).status_code == 503
    with TestingSessionLocal() as db:
        assert db.query(Subscription).count() == 0


def test_business_test_transport(admin, monkeypatch):
    requests = []

    def request(method, url, **kwargs):
        assert kwargs["auth"][0].startswith("rzp_test_")
        assert not kwargs["follow_redirects"]
        requests.append(url)
        if method == "GET":
            result = dict(id="plan_business", interval=1, period="monthly", item=dict(currency="INR", amount=149900))
        else:
            assert kwargs["json"]["plan_id"] == "plan_business"
            assert kwargs["json"]["total_count"] == 12
            result = dict(id="sub_business", plan_id="plan_business", status="created",
                          quantity=1, short_url="https://rzp.io/i/example")
        return billing.httpx.Response(200, request=billing.httpx.Request(method, url), json=result)

    monkeypatch.setattr(billing.httpx, "request", request)
    out = admin.post(BASE+"/checkout", json={"tier":"business"})
    assert out.status_code == 200 and out.json()["tier"] == "free"
    assert requests == ["https://api.razorpay.com/v1/plans/plan_business", "https://api.razorpay.com/v1/subscriptions"]


def test_rejects_unexpected_checkout_host(admin, gateway):
    gateway[0]["short_url"] = "https://example.com/"
    assert admin.post(BASE+"/checkout", json={"tier":"team"}).status_code == 502
    with TestingSessionLocal() as db:
        assert db.query(Subscription).count() == 0
