from io import BytesIO
from zipfile import ZipFile

from agent import cli
from backend.models import Device, Organization, User
from backend.security.policy_engine import POLICY_MATRIX
from tests.conftest import TestingSessionLocal

PATH = "/api/organization/setup"


def test_setup_scope_and_resume(client):
    assert client.anon.get(PATH).status_code == 401
    for suffix in ("", "/agent"):
        assert client.get(PATH + suffix).status_code == 403
    assert client.patch(PATH, json={"step": "finished"}).status_code == 403
    app = dict(name="Internal wiki", sensitivity=35, provider="OTHER")
    assert client.post(PATH+"/applications", json=app).status_code == 403
    with TestingSessionLocal() as db:
        user = db.query(User).one()
        user.role = "ADMIN"
        owner = user.organization_id
        other = Organization(name="Other", slug="other")
        db.add(other)
        db.flush()
        foreign = other.id
        db.commit()
    assert client.get("/api/organization").json()["setup_step"] is None
    assert client.patch(PATH, json=dict(step="team", organization_id=foreign)).status_code == 422
    assert client.patch(PATH, json=dict(step="team", name="  ")).status_code == 422
    for step in ("profile", "team", "agent", "device", "application", "policy", "summary", "finished"):
        assert client.patch(PATH, json=dict(step=step, name="Company")).status_code == 200
        assert client.get("/api/organization").json()["setup_step"] == step
    assert client.post(PATH+"/applications", json={**app, "organization_id":foreign}).status_code == 422
    assert client.post(PATH+"/applications", json={**app, "sensitivity":101}).status_code == 422
    created = client.post(PATH+"/applications", json=app)
    assert created.status_code == 201 and created.json()["organization_id"] == owner
    assert client.post(PATH+"/applications", json=app).status_code == 409
    assert client.put("/api/enforce/applications/%s/host" % created.json()["id"],
                      json={"upstream_host":"wiki.example.test"}).status_code == 204
    assert client.get(PATH).json() == {"enrolled":0, "pending":0, "policy":POLICY_MATRIX}
    with TestingSessionLocal() as db:
        assert db.get(Organization, foreign).name == "Other"
        assert db.get(Organization, foreign).setup_step is None
        db.query(Device).one().credential_hash = "test"
        db.commit()
    assert client.get(PATH).json()["enrolled"] == 1
    package = client.get(PATH+"/agent")
    assert package.status_code == 200
    with ZipFile(BytesIO(package.content)) as z:
        assert set(z.namelist()) == {"agent/"+f for f in ("__init__.py","__main__.py","cli.py","collectors.py")}
        assert z.testzip() is None


def test_private_enrollment_prompt(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDSENTINEL_AGENT_CONFIG", str(tmp_path/"agent.json"))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "test-value")

    def send(server, path, body):
        assert body["token"] == "test-value"
        return dict(device_id="test", device_secret="dummy")

    monkeypatch.setattr(cli, "post", send)
    assert cli.main(["enroll", "--server", "https://example.com"]) == 0
