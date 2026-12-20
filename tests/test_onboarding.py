import subprocess
import sys
from io import BytesIO
from zipfile import ZipFile

from agent import cli
from backend.models import Application, Device, Organization, User
from backend.security.policy_engine import POLICY_MATRIX
from tests.conftest import TestingSessionLocal

PATH = "/api/organization/setup"


def test_setup_scope_and_resume(client, tmp_path):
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
        assert set(z.namelist()) == {"agent/"+f for f in ("__init__.py","__main__.py","cli.py","collectors.py","secure_store.py","service.py")}
        assert z.testzip() is None
        z.extractall(tmp_path)
    subprocess.run([sys.executable, "-E", "-m", "agent", "enroll", "--help"],
                   cwd=tmp_path, check=True, capture_output=True)


def test_private_enrollment_prompt(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDSENTINEL_AGENT_CONFIG", str(tmp_path/"agent.json"))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "test-value")

    def send(server, path, body):
        assert body["token"] == "test-value"
        return dict(device_id="test", device_secret="dummy")

    monkeypatch.setattr(cli, "post", send)
    assert cli.main(["enroll", "--server", "https://example.com"]) == 0


def test_workspace_application_visibility(client):
    with TestingSessionLocal() as db:
        user = db.query(User).one()
        org = Organization(name="Separate", slug="separate")
        db.add(org)
        db.flush()
        apps = db.query(Application).order_by(Application.id).all()
        apps[0].organization_id = org.id
        apps[1].organization_id = user.organization_id
        foreign, own, shared = [app.id for app in apps[:3]]
        uid = user.id
        db.commit()
    matrix = client.get(f"/api/users/{uid}/access-matrix")
    assert matrix.status_code == 200
    ids = {entry["application_id"] for entry in matrix.json()}
    assert foreign not in ids and {own, shared} <= ids
    payload = {"user_id": uid, "application_id": foreign, "action": "READ"}
    assert client.post("/api/access/check", json=payload).status_code == 404
