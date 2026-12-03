"""Azure DevOps sign-in through the Azure CLI (`az login`), with `az` simulated."""

import base64
import json
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

import ddf_paw.azure_cli as azure_cli
import ddf_paw.server as server_mod
from ddf_paw.azure_cli import NOT_INSTALLED, NOT_SIGNED_IN, AzureCliCredential, AzureCliError, account_name
from ddf_paw.config import Settings


def fake_jwt(claims: dict) -> str:
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{part({'alg': 'none'})}.{part(claims)}.signature"


TOKEN = fake_jwt({"upn": "dev@contoso.example", "aud": azure_cli.ADO_RESOURCE_ID})


class FakeAz:
    """Stands in for subprocess.run of `az account get-access-token`."""

    def __init__(self, returncode=0, stdout=None, stderr=""):
        self.calls = []
        self.returncode = returncode
        self.stdout = stdout if stdout is not None else json.dumps(
            {"accessToken": TOKEN, "expires_on": int(time.time()) + 3600, "tokenType": "Bearer"})
        self.stderr = stderr

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout.encode(), self.stderr.encode())


@pytest.fixture
def az(monkeypatch):
    fake = FakeAz()
    monkeypatch.setattr(azure_cli.subprocess, "run", fake)
    monkeypatch.setattr(azure_cli.shutil, "which", lambda name: "/usr/bin/az")
    return fake


def test_token_is_cached_and_named(az):
    cred = AzureCliCredential("organizations")
    assert cred.token() == TOKEN and cred.token() == TOKEN
    assert len(az.calls) == 1  # cached until shortly before expiry
    cmd = az.calls[0]
    assert cmd[1:5] == ["account", "get-access-token", "--resource", azure_cli.ADO_RESOURCE_ID]
    assert "--tenant" not in cmd  # "organizations" is an authority, not a tenant
    assert cred.status() == {"signed_in": True, "error": None, "account": "dev@contoso.example"}

    AzureCliCredential("contoso.onmicrosoft.com").token()
    assert az.calls[-1][-2:] == ["--tenant", "contoso.onmicrosoft.com"]


def test_expiring_token_is_renewed(az):
    az.stdout = json.dumps({"accessToken": TOKEN, "expires_on": int(time.time()) + 60})
    cred = AzureCliCredential()
    cred.token()
    cred.token()
    assert len(az.calls) == 2  # within the refresh margin: asked again


def test_not_signed_in(az):
    az.returncode, az.stdout, az.stderr = 1, "", "ERROR: Please run 'az login' to setup account.\n"
    cred = AzureCliCredential()
    with pytest.raises(AzureCliError) as exc:
        cred.token()
    assert str(exc.value) == NOT_SIGNED_IN
    assert cred.try_token() is None
    assert len(az.calls) == 1  # the failure is reused briefly instead of running az on every request
    assert cred.status()["signed_in"] is False and "az login" in cred.status()["error"]


def test_not_installed(monkeypatch):
    monkeypatch.setattr(azure_cli.shutil, "which", lambda name: None)
    with pytest.raises(AzureCliError, match="not installed"):
        AzureCliCredential().token()
    assert NOT_INSTALLED.startswith("The Azure CLI (az) is not installed")


def test_account_name_for_display():
    assert account_name(fake_jwt({"unique_name": "live.com#someone@example.com"})) == "someone@example.com"
    assert account_name("not-a-jwt") is None


def test_server_uses_azure_cli_when_enabled(tmp_path, monkeypatch, az):
    seen = []

    class FakeCatalog:
        def __init__(self, org, token, timeout, verify):
            seen.append(token)

        def projects(self):
            return []

        def close(self):
            pass

    monkeypatch.setattr(server_mod, "AzureCatalog", FakeCatalog)
    monkeypatch.setattr(server_mod, "discover_organizations", lambda token, timeout, verify: seen.append(token) or ["contoso"])

    c = TestClient(server_mod.create_app(Settings(data_dir=tmp_path / "on", azure_cli=True)))
    meta = c.get("/api/meta").json()
    assert meta["azure_authenticated"] is True
    assert meta["azure_cli"] == {"enabled": True, "signed_in": True, "error": None, "account": "dev@contoso.example", "in_use": True}
    orgs = c.get("/api/azure/orgs").json()
    assert orgs["orgs"] == [{"name": "contoso", "source": "sso"}] and orgs["authenticated"] is True
    assert c.get("/api/azure/projects", params={"org": "contoso"}).status_code == 200
    assert seen == [TOKEN, TOKEN]
    # A browser sign-in, when present, wins over the server's Azure CLI sign-in.
    c.get("/api/azure/projects", params={"org": "contoso", "refresh": True}, headers={"X-Azure-DevOps-Token": "browser"})
    assert seen[-1] == "browser"
    assert c.get("/api/meta", headers={"X-Azure-DevOps-Token": "browser"}).json()["azure_cli"]["in_use"] is False

    az.returncode, az.stdout, az.stderr = 1, "", "ERROR: Please run 'az login' to setup account."
    c2 = TestClient(server_mod.create_app(Settings(data_dir=tmp_path / "out", azure_cli=True)))
    meta = c2.get("/api/meta").json()
    assert meta["azure_authenticated"] is False and meta["azure_cli"]["error"] == NOT_SIGNED_IN
    assert c2.get("/api/azure/orgs").json()["discovery_error"] == NOT_SIGNED_IN


def test_server_explains_how_to_connect_when_off(tmp_path, az):
    c = TestClient(server_mod.create_app(Settings(data_dir=tmp_path)))
    meta = c.get("/api/meta").json()
    assert meta["azure_cli"]["enabled"] is False and meta["azure_authenticated"] is False
    error = c.get("/api/azure/orgs").json()["discovery_error"]
    assert "az login" in error and "--azure-cli" in error
    assert az.calls == []  # off: the server never runs az
