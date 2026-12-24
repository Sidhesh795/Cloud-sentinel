from datetime import datetime, timedelta, timezone

import jwt

from backend.auth.auth import ALGORITHM, SECRET_KEY, create_access_token


def test_logout_revokes_only_this_session(client):
    other = create_access_token("developer01")
    assert client.anon.post("/api/auth/logout").status_code == 401
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/enforce/session").status_code == 401
    assert client.post("/api/auth/logout").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer " + other}).status_code == 200


def test_logout_legacy_token(client):
    token = jwt.encode({"sub": "developer01", "exp": datetime.now(timezone.utc) + timedelta(minutes=30)},
                       SECRET_KEY, algorithm=ALGORITHM)
    headers = {"Authorization": "Bearer " + token}
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/auth/me", headers=headers).status_code == 401
