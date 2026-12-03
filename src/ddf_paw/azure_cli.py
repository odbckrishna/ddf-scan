"""Azure DevOps access through the Azure CLI's sign-in (`az login`).

Single sign-on without a personal access token or an app registration of your own: the Azure CLI
signs you in with your Microsoft account in the browser (MFA and Conditional Access included) and
hands out short-lived Azure DevOps tokens for it. DDF-Paw asks for one when it needs it, keeps it
in memory only until shortly before it expires, and never writes it anywhere.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import threading
import time

# Azure DevOps' application ID in Microsoft Entra: the documented resource for Azure DevOps tokens.
ADO_RESOURCE_ID = "499b84ac-1321-427f-aa17-267ca6975798"
_REFRESH_MARGIN = 300  # seconds before expiry when a new token is requested
_RETRY_AFTER_FAILURE = 10  # seconds a failed lookup is reused (az is slow; the UI polls)

NOT_SIGNED_IN = "The Azure CLI is not signed in: run `az login` in a terminal on this computer (with the account you use for Azure DevOps)."
NOT_INSTALLED = "The Azure CLI (az) is not installed or not on PATH. Install it from https://aka.ms/installazurecli and run `az login`."


class AzureCliError(RuntimeError):
    pass


class AzureCliCredential:
    """Thread-safe, cached `az account get-access-token` for Azure DevOps."""

    def __init__(self, tenant: str | None = None, timeout: int = 60, az_path: str | None = None):
        self.tenant = tenant if tenant and tenant.lower() not in {"organizations", "common", "consumers"} else None
        self.timeout = timeout
        self._az = az_path
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires = 0.0
        self._error: str | None = None
        self._failed_at = 0.0

    def token(self) -> str:
        """A valid access token, or AzureCliError with a message fit for the user."""
        with self._lock:
            now = time.time()
            if self._token and now < self._expires - _REFRESH_MARGIN:
                return self._token
            if self._error and now - self._failed_at < _RETRY_AFTER_FAILURE:
                raise AzureCliError(self._error)
            try:
                self._token, self._expires = self._fetch()
                self._error = None
                return self._token
            except AzureCliError as exc:
                self._token, self._expires = None, 0.0
                self._error, self._failed_at = str(exc), now
                raise

    def try_token(self) -> str | None:
        try:
            return self.token()
        except AzureCliError:
            return None

    def status(self) -> dict:
        try:
            token = self.token()
        except AzureCliError as exc:
            return {"signed_in": False, "error": str(exc), "account": None}
        return {"signed_in": True, "error": None, "account": account_name(token)}

    def _fetch(self) -> tuple[str, float]:
        az = self._az or shutil.which("az")
        if not az:
            raise AzureCliError(NOT_INSTALLED)
        cmd = [az, "account", "get-access-token", "--resource", ADO_RESOURCE_ID, "--output", "json"]
        if self.tenant:
            cmd += ["--tenant", self.tenant]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=self.timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            raise AzureCliError(f"The Azure CLI did not answer within {self.timeout}s.") from exc
        except OSError as exc:
            raise AzureCliError(NOT_INSTALLED) from exc
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace")
            if "az login" in err or "AADSTS50076" in err or "AADSTS700082" in err or "refresh token" in err.lower():
                raise AzureCliError(NOT_SIGNED_IN)
            line = next((ln.strip() for ln in err.splitlines() if ln.strip().startswith("ERROR")), err.strip()[:300])
            raise AzureCliError(f"The Azure CLI could not get an Azure DevOps token: {line[:300]}")
        try:
            data = json.loads(proc.stdout.decode("utf-8", "replace"))
            token = data["accessToken"]
        except (ValueError, KeyError, TypeError) as exc:
            raise AzureCliError("The Azure CLI returned an unexpected answer.") from exc
        if not isinstance(token, str) or not token:
            raise AzureCliError("The Azure CLI returned an empty token.")
        try:
            expires = float(data["expires_on"])
        except (KeyError, TypeError, ValueError):
            expires = time.time() + 30 * 60
        return token, expires


def account_name(token: str) -> str | None:
    """The signed-in user's name from the token, for display only (the token is not verified here)."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return None
    for key in ("upn", "unique_name", "preferred_username", "email", "name"):
        value = claims.get(key)
        if isinstance(value, str) and value:
            return value.split("#")[-1][:120]  # live.com#user@example.com -> user@example.com
    return None
