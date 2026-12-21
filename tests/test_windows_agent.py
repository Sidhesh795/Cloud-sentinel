import argparse
import ctypes
import json
import os
import subprocess
from pathlib import Path
import threading

import pytest

from agent import cli, collectors, secure_store as store


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors")
def test_private_dir_rejects_an_unprotected_directory(tmp_path):
    with pytest.raises(PermissionError):
        store.private_dir(tmp_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors")
def test_private_dir_accepts_its_own_protected_directory(tmp_path):
    if not ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("Creating a directory owned by Administrators requires elevation")
    directory = tmp_path / "private"
    store.private_dir(directory)
    store.private_dir(directory)
    assert directory.is_dir()


def test_portable_round_trip(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "WINDOWS", False)
    dest = tmp_path / "config.json"
    monkeypatch.setenv("CLOUDSENTINEL_AGENT_CONFIG", str(dest))
    cfg = {"server": "https://test.invalid", "device_id": "dev", "device_secret": "sample"}
    store.save(cfg)
    assert store.load() == json.loads(dest.read_bytes()) == cfg
    if store.os.name != "nt":
        assert dest.stat().st_mode & 0o777 == 0o600


def test_machine_store_migrates_and_verifies_before_erasing(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "WINDOWS", True)
    monkeypatch.setenv("ProgramData", str(tmp_path / "machine"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "user"))
    monkeypatch.delenv("CLOUDSENTINEL_AGENT_CONFIG", raising=False)
    monkeypatch.setattr(store, "private_dir", lambda path: path.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(store, "_crypt", lambda data, protect: bytes(b ^ 42 for b in data))
    legacy = store._legacy_path()
    legacy.parent.mkdir(parents=True)
    cfg = {"server": "https://test.invalid", "device_secret": "sensitive", "device_id": "dev"}
    legacy.write_text(json.dumps(cfg))
    assert store.load() == cfg
    assert not legacy.exists()
    assert b"sensitive" not in store.config_path().read_bytes()
    assert store.load() == cfg


@pytest.mark.parametrize("value,expected", [
    (0x041000, (True, True)), (0x061100, (True, True)), (0x041010, (True, False)),
    (0x040000, (False, True)), (0x042010, (False, False)), (0x043000, (False, True)),
    (None, (None, None)), (0x04FF00, (None, True)),
])
def test_product_state(value, expected):
    assert collectors.decode_product_state(value) == expected


def test_third_party_and_server_fallback():
    defender = {"active": True, "name": "Microsoft Defender", "signature_age": 3}
    client = collectors.antivirus({"av": defender, "products": [{"displayName": "Endpoint AV", "productState": 0x041000}]})
    assert client["name"] == "Endpoint AV" and len(client["products"]) == 2
    server = collectors.antivirus({"av": defender})
    assert server["active"] and server["signatures_current"] is False
    assert collectors.antivirus({})["active"] is None


@pytest.mark.parametrize("revoked", [True, False])
def test_agent_exits_on_revoke_or_stop(monkeypatch, revoked):
    stop = threading.Event()
    monkeypatch.setattr(cli, "load_config", lambda: {"server": "https://test.invalid", "device_secret": "test"})
    calls = []

    def post(server, path, payload, secret):
        calls.append(path)
        if revoked:
            raise cli.ApiError(401, "unauthorized")
        return {}

    monkeypatch.setattr(cli, "post", post)
    monkeypatch.setattr(cli, "collect", lambda: {})
    monkeypatch.setattr(stop, "wait", lambda delay: stop.set())
    assert cli.cmd_run(argparse.Namespace(posture_interval=300, max_loops=0), stop) == (2 if revoked else 0)
    assert calls == (["/agent/heartbeat"] if revoked else ["/agent/heartbeat", "/agent/posture"])

@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5 parser")
@pytest.mark.parametrize("name", ["build_agent.ps1", "test_agent_vm.ps1"])
def test_powershell_scripts_parse(name):
    path = Path(__file__).resolve().parents[1] / "scripts" / name
    script = (
        "$tokens=$null; $errors=$null; "
        "[void][Management.Automation.Language.Parser]::ParseFile($env:CS_TEST_PS,"
        "[ref]$tokens,[ref]$errors); if ($errors) { throw $errors[0] }"
    )
    subprocess.run([store.system_tool(r"WindowsPowerShell\v1.0\powershell.exe"),
                    "-NoProfile", "-NonInteractive", "-Command", script],
                   env={**os.environ, "CS_TEST_PS": str(path)}, check=True)
