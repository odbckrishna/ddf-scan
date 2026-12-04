"""GitHub sign-in for DDF-Paw.

* ``GitHubCliCredential``: the GitHub CLI's sign-in (`gh auth login`). Single sign-on without a
  personal access token or an app of your own: gh signs you in with your GitHub account in the
  browser (two-factor and SAML single sign-on included). DDF-Paw asks gh for the token when it
  needs it, keeps it in memory only and never writes it anywhere.
* The OAuth device flow (``start_device_flow`` / ``poll_device_flow``): "Sign in with GitHub" for an
  OAuth app whose client ID is set in DDF_GITHUB_CLIENT_ID (Device Flow enabled in the app's
  settings). No client secret is involved; the token goes to the browser that signed in, which
  sends it with its own requests, as with the Microsoft sign-in.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import threading
import time
from typing import Callable

import httpx

from ddf_paw.github import account_login

GITHUB_HOST = "github.com"
DEVICE_CODE_URL = "https://github.com/login/device/code"
TOKEN_URL = "https://github.com/login/oauth/access_token"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_SCOPES_RE = re.compile(r"^[A-Za-z0-9:_ ,-]{0,300}$")
_RECHECK = 600  # seconds a token from gh is reused before gh is asked again (notices `gh auth logout`)
_RETRY_AFTER_FAILURE = 10

NOT_INSTALLED = "The GitHub CLI (gh) is not installed or not on PATH. Install it from https://cli.github.com and run `gh auth login`."
NOT_SIGNED_IN = "The GitHub CLI is not signed in: run `gh auth login` in a terminal on this computer (with the account you use for GitHub)."


class GitHubAuthError(RuntimeError):
    pass


class GitHubCliCredential:
    """Thread-safe, cached `gh auth token`."""

    def __init__(self, host: str = GITHUB_HOST, timeout: int = 30, gh_path: str | None = None):
        self.host = host
        self.timeout = timeout
        self._gh = gh_path
        self._lock = threading.Lock()
        self._token: str | None = None
        self._fetched = 0.0
        self._error: str | None = None
        self._failed_at = 0.0
        self._logins: dict[str, str | None] = {}

    def token(self) -> str:
        """The signed-in account's token, or GitHubAuthError with a message fit for the user."""
        with self._lock:
            now = time.time()
            if self._token and now - self._fetched < _RECHECK:
                return self._token
            if self._error and now - self._failed_at < _RETRY_AFTER_FAILURE:
                raise GitHubAuthError(self._error)
            try:
                self._token, self._fetched, self._error = self._fetch(), now, None
                return self._token
            except GitHubAuthError as exc:
                self._token, self._error, self._failed_at = None, str(exc), now
                raise

    def try_token(self) -> str | None:
        try:
            return self.token()
        except GitHubAuthError:
            return None

    def status(self) -> dict:
        try:
            token = self.token()
        except GitHubAuthError as exc:
            return {"signed_in": False, "error": str(exc), "account": None}
        key = hashlib.sha256(token.encode()).hexdigest()
        if key not in self._logins:
            self._logins[key] = account_login(token)
        return {"signed_in": True, "error": None, "account": self._logins[key]}

    def _fetch(self) -> str:
        gh = self._gh or shutil.which("gh")
        if not gh:
            raise GitHubAuthError(NOT_INSTALLED)
        try:
            proc = subprocess.run([gh, "auth", "token", "--hostname", self.host], capture_output=True,
                                  timeout=self.timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            raise GitHubAuthError(f"The GitHub CLI did not answer within {self.timeout}s.") from exc
        except OSError as exc:
            raise GitHubAuthError(NOT_INSTALLED) from exc
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()
            if "no oauth token" in err.lower() or "not logged" in err.lower() or "gh auth login" in err:
                raise GitHubAuthError(NOT_SIGNED_IN)
            raise GitHubAuthError(f"The GitHub CLI could not provide a token: {err[:300]}")
        token = proc.stdout.decode("utf-8", "replace").strip()
        if not token or len(token) > 1000 or any(ch.isspace() for ch in token):
            raise GitHubAuthError("The GitHub CLI returned an unexpected answer.")
        return token


# ---------------------------------------------------------------------------- device flow


def _validate(client_id: str, scopes: str) -> None:
    if not _CLIENT_ID_RE.fullmatch(client_id or ""):
        raise GitHubAuthError("Invalid GitHub OAuth client ID (DDF_GITHUB_CLIENT_ID).")
    if not _SCOPES_RE.fullmatch(scopes or ""):
        raise GitHubAuthError("Invalid GitHub OAuth scopes (DDF_GITHUB_SCOPES).")


def _post(url: str, data: dict[str, str], transport: httpx.BaseTransport | None) -> dict:
    try:
        with httpx.Client(timeout=30, follow_redirects=False, transport=transport,
                          headers={"Accept": "application/json"}) as client:
            resp = client.post(url, data=data)
    except httpx.HTTPError as exc:
        raise GitHubAuthError(f"GitHub sign-in request failed: {exc.__class__.__name__}") from exc
    try:
        body = resp.json()
    except ValueError as exc:
        raise GitHubAuthError(f"GitHub sign-in returned HTTP {resp.status_code}.") from exc
    if not isinstance(body, dict):
        raise GitHubAuthError("GitHub sign-in returned an unexpected answer.")
    return body


def start_device_flow(client_id: str, scopes: str, transport: httpx.BaseTransport | None = None) -> dict:
    """Ask GitHub for a device code: the user enters `user_code` at `verification_uri`."""
    _validate(client_id, scopes)
    body = _post(DEVICE_CODE_URL, {"client_id": client_id, "scope": scopes}, transport)
    if body.get("error"):
        detail = str(body.get("error_description") or body["error"])[:300]
        if body["error"] == "device_flow_disabled":
            detail = "Device Flow is not enabled for this OAuth app (GitHub > Settings > Developer settings > OAuth Apps)."
        raise GitHubAuthError(f"GitHub sign-in could not start: {detail}")
    needed = ("device_code", "user_code", "verification_uri")
    if not all(isinstance(body.get(k), str) and body[k] for k in needed):
        raise GitHubAuthError("GitHub sign-in returned an incomplete answer.")
    if not body["verification_uri"].startswith("https://github.com/"):
        raise GitHubAuthError("GitHub sign-in returned an unexpected verification address.")
    return {
        "device_code": body["device_code"],
        "user_code": body["user_code"],
        "verification_uri": body["verification_uri"],
        "expires_in": int(body.get("expires_in") or 900),
        "interval": max(5, int(body.get("interval") or 5)),
    }


def poll_device_flow(client_id: str, device_code: str, transport: httpx.BaseTransport | None = None) -> dict:
    """One poll: {"status": "pending" | "slow_down" | "done" | "denied" | "expired" | "error", ...}."""
    _validate(client_id, "")
    body = _post(TOKEN_URL, {"client_id": client_id, "device_code": device_code, "grant_type": DEVICE_GRANT}, transport)
    token = body.get("access_token")
    if isinstance(token, str) and token:
        return {"status": "done", "access_token": token, "scope": body.get("scope") or ""}
    error = body.get("error") or "error"
    if error == "authorization_pending":
        return {"status": "pending"}
    if error == "slow_down":
        return {"status": "slow_down", "interval": int(body.get("interval") or 10)}
    if error == "access_denied":
        return {"status": "denied", "detail": "GitHub sign-in was cancelled."}
    if error in ("expired_token", "token_expired"):
        return {"status": "expired", "detail": "The sign-in code expired. Start again."}
    return {"status": "error", "detail": str(body.get("error_description") or error)[:300]}


def device_flow_token(client_id: str, scopes: str, announce: Callable[[str, str], None],
                      transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] = time.sleep) -> str:
    """Command line: show the code, wait until the user has signed in, return the token."""
    start = start_device_flow(client_id, scopes, transport)
    announce(start["user_code"], start["verification_uri"])
    interval, deadline = start["interval"], time.monotonic() + start["expires_in"]
    while time.monotonic() < deadline:
        sleep(interval)
        result = poll_device_flow(client_id, start["device_code"], transport)
        if result["status"] == "done":
            return result["access_token"]
        if result["status"] == "slow_down":
            interval = max(interval + 5, result.get("interval", 0))
        elif result["status"] != "pending":
            raise GitHubAuthError(result.get("detail") or "GitHub sign-in failed.")
    raise GitHubAuthError("The sign-in code expired. Start again.")
