from datetime import datetime, timedelta, timezone

from tests.conftest import TestingSessionLocal
from backend.api import signup
from backend.models import Organization, SignupLink, User


def test_verified_signup_creates_one_isolated_workspace(client, monkeypatch):
    sent = []
    monkeypatch.setattr(signup, "DEMO_MODE", False)
    monkeypatch.setattr(signup, "send_link", lambda email, token: sent.append((email, token)))
    anon = client.anon
    assert anon.post("/api/signup/request", json={"email": "owner@example.com"}).status_code == 202
    email, token = sent.pop()
    with TestingSessionLocal() as db:
        assert db.query(User).filter_by(email=email).count() == 0
        assert db.query(SignupLink).one().digest != token
        before = db.query(Organization).count()
    body = dict(token=token, organization="Example Team", username="example-owner", password="private-test-pass")
    assert anon.post("/api/signup/complete", json={**body, "token": "x"*43}).status_code == 400
    assert anon.post("/api/signup/complete", json=body).status_code == 201
    assert anon.post("/api/signup/complete", json=body).status_code == 400
    login = anon.post("/api/auth/login", json={k: body[k] for k in ("username", "password")})
    assert login.status_code == 200
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    assert anon.get("/api/organization", headers=headers).json()["name"] == "Example Team"
    assert anon.get("/api/organization", headers=headers).json()["setup_step"] == "welcome"
    assert anon.get("/api/auth/me", headers=headers).json()["role"] == "ADMIN"
    assert anon.post("/api/signup/request", json={"email": email}).status_code == 202
    assert anon.post("/api/signup/complete", json={**body, "token": sent.pop()[1]}).status_code == 409
    with TestingSessionLocal() as db:
        assert db.query(Organization).count() == before + 1


def test_expired_link(client, monkeypatch):
    monkeypatch.setattr(signup, "DEMO_MODE", False)
    token = "z"*43
    import hashlib
    with TestingSessionLocal() as db:
        db.add(SignupLink(email="late@example.com", digest=hashlib.sha256(token.encode()).hexdigest(),
                          expires_at=datetime.now(timezone.utc)-timedelta(minutes=1)))
        db.commit()
    r = client.anon.post("/api/signup/complete", json=dict(token=token, organization="Late",
                         username="owner", password="private-test-pass"))
    assert r.status_code == 400
