from datetime import timedelta

import pytest
from fastapi import HTTPException

from backend.api import account_links as links
from backend.auth.auth import create_gateway_token, create_mfa_pending_token, username_from_pending_token
from backend.models import AccountLink, User, utcnow
from tests.conftest import TestingSessionLocal

BASE = "/api/account/"
EMAIL = "worker@example.com"
PASSWORD = "a-new-test-passphrase"


@pytest.fixture
def mail(client, monkeypatch):
    sent = []
    monkeypatch.setattr(links, "DEMO_MODE", False)
    monkeypatch.setattr(links, "send_email_link", lambda *args: sent.append(args))
    with TestingSessionLocal() as db:
        user = db.query(User).one()
        user.email = EMAIL
        db.commit()
    return sent


def test_reset(client, mail):
    anon = client.anon
    gateway = create_gateway_token("developer01")
    pending = create_mfa_pending_token("developer01")
    unknown = anon.post(BASE+"forgot", json={"email": "unknown@example.com"})
    assert not mail
    for _ in range(2):
        r = anon.post(BASE+"forgot", json={"email": EMAIL.upper()})
        assert r.status_code == unknown.status_code == 202 and r.json() == unknown.json()
    body = dict(token=mail[0][1], password=PASSWORD)
    assert anon.post(BASE+"reset", json={**body, "password": "short"}).status_code == 422
    assert anon.post(BASE+"reset", json=body).status_code == 200
    for item in mail:
        assert anon.post(BASE+"reset", json={**body, "token": item[1]}).status_code == 400
    assert client.get("/api/auth/me").status_code == 401
    assert anon.post("/api/enforce/session", headers={"Authorization": "Bearer "+gateway}).status_code == 401
    with TestingSessionLocal() as db:
        assert username_from_pending_token(pending, db) is None
    login = lambda pw: anon.post("/api/auth/login", json=dict(username="developer01", password=pw))
    assert login("CloudDemo123!").status_code == 401
    headers = {"Authorization": "Bearer "+login(PASSWORD).json()["access_token"]}
    assert anon.get("/api/auth/me", headers=headers).status_code == 200
    assert anon.post("/api/enforce/session", headers=headers).status_code == 204


def test_expiry_and_mfa(client, mail):
    with TestingSessionLocal() as db:
        db.query(User).one().mfa_enabled = True
        db.commit()
    for expired in (True, False):
        client.anon.post(BASE+"forgot", json={"email": EMAIL})
        if expired:
            with TestingSessionLocal() as db:
                db.query(AccountLink).one().expires_at = utcnow()-timedelta(seconds=1)
                db.commit()
        r = client.anon.post(BASE+"reset", json=dict(token=mail[-1][1], password=PASSWORD))
        assert r.status_code == (400 if expired else 200)
    assert client.anon.post("/api/auth/login", json=dict(username="developer01", password=PASSWORD)).json()["mfa_required"]


def test_invite(client, mail):
    address = {"email": "new@example.com"}
    assert client.post(BASE+"invite", json=address).status_code == 403
    with TestingSessionLocal() as db:
        admin = db.query(User).one()
        admin.role = "ADMIN"
        org = admin.organization_id
        db.commit()
    assert client.post(BASE+"invite", json=address).status_code == 202
    body = dict(token=mail[0][1], password=PASSWORD)
    assert client.anon.post(BASE+"reset", json=body).status_code == 400
    body["username"] = "new-person"
    assert client.anon.post(BASE+"accept", json={**body, "role":"ADMIN", "organization_id":999}).status_code == 422
    assert client.anon.post(BASE+"accept", json=body).status_code == 201
    assert client.anon.post(BASE+"accept", json=body).status_code == 400
    assert client.post(BASE+"invite", json=address).status_code == 409
    with TestingSessionLocal() as db:
        employee = db.query(User).filter_by(email=address["email"]).one()
        assert employee.role == "EMPLOYEE" and employee.organization_id == org
    assert client.anon.post("/api/auth/login", json=dict(username="new-person", password=PASSWORD)).status_code == 200


def test_revoked_admin_and_delivery_failure(client, mail, monkeypatch):
    with TestingSessionLocal() as db:
        db.query(User).one().role = "ADMIN"
        db.commit()
    address = {"email": "new@example.com"}
    assert client.post(BASE+"invite", json=address).status_code == 202

    def fail(*args):
        raise HTTPException(503, "Unavailable")

    monkeypatch.setattr(links, "send_email_link", fail)
    assert client.post(BASE+"invite", json=address).status_code == 503
    assert client.anon.post(BASE+"forgot", json={"email": EMAIL}).status_code == 202
    with TestingSessionLocal() as db:
        db.query(User).one().role = "EMPLOYEE"
        db.commit()
    body = dict(token=mail[0][1], username="someone", password=PASSWORD)
    assert client.anon.post(BASE+"accept", json=body).status_code == 400
