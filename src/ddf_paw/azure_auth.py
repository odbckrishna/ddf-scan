"""Microsoft Entra OAuth helpers for delegated Azure DevOps access."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

ADO_RESOURCE = "https://app.vssps.visualstudio.com"
ADO_SCOPE = f"{ADO_RESOURCE}/.default"
_TENANT_RE = re.compile(r"^[A-Za-z0-9.-]{1,128}$")


class AzureOAuthError(RuntimeError):
    pass


def validate_tenant(tenant: str) -> str:
    if not _TENANT_RE.fullmatch(tenant):
        raise ValueError("Invalid Microsoft Entra tenant.")
    return tenant


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def authorization_url(client_id: str, tenant: str, redirect_uri: str, state: str,
                      challenge: str) -> str:
    tenant = validate_tenant(tenant)
    query = urlencode({
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": f"{ADO_SCOPE} offline_access",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize?{query}"


def exchange_code(client_id: str, tenant: str, redirect_uri: str, code: str,
                  verifier: str, transport: httpx.BaseTransport | None = None) -> dict:
    return _token_request(
        client_id,
        tenant,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
        transport,
    )


def refresh_token(client_id: str, tenant: str, refresh: str,
                  transport: httpx.BaseTransport | None = None) -> dict:
    return _token_request(
        client_id,
        tenant,
        {"grant_type": "refresh_token", "refresh_token": refresh},
        transport,
    )


def interactive_access_token(client_id: str, tenant: str, timeout: int = 300) -> str:
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(32)
    result: dict[str, str] = {}

    class CallbackHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            query = parse_qs(parsed.query)
            received_state = query.get("state", [""])[0]
            code = query.get("code", [""])[0]
            if parsed.path == "/" and secrets.compare_digest(received_state, state):
                if code:
                    result["code"] = code
                elif query.get("error"):
                    result["error"] = "denied"
            authenticated = "code" in result
            self.send_response(200 if authenticated else 400)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            message = b"Sign-in complete. You can close this tab." if authenticated else b"Sign-in failed. Return to the command line for details."
            self.wfile.write(message)

        def log_message(self, format: str, *args: object) -> None:
            _ = format, args

    server = HTTPServer(("localhost", 0), CallbackHandler)
    server.timeout = timeout
    redirect_uri = f"http://localhost:{server.server_port}"
    url = authorization_url(client_id, tenant, redirect_uri, state, challenge)
    try:
        if not webbrowser.open(url):
            raise AzureOAuthError("Could not open a browser for Microsoft sign-in.")
        server.handle_request()
    finally:
        server.server_close()
    if "code" not in result:
        if result.get("error"):
            raise AzureOAuthError("Microsoft sign-in was cancelled or denied.")
        raise AzureOAuthError("Microsoft sign-in timed out or was cancelled.")
    tokens = exchange_code(client_id, tenant, redirect_uri, result["code"], verifier)
    return tokens["access_token"]


def _token_request(client_id: str, tenant: str, fields: dict[str, str],
                   transport: httpx.BaseTransport | None) -> dict:
    tenant = validate_tenant(tenant)
    data = {
        "client_id": client_id,
        "scope": f"{ADO_SCOPE} offline_access",
        **fields,
    }
    url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    try:
        with httpx.Client(timeout=30, follow_redirects=False, transport=transport) as client:
            response = client.post(url, data=data)
    except httpx.HTTPError as exc:
        raise AzureOAuthError(f"Microsoft sign-in token request failed: {exc.__class__.__name__}") from exc
    try:
        result = response.json()
    except ValueError as exc:
        raise AzureOAuthError(f"Microsoft sign-in returned HTTP {response.status_code}.") from exc
    if (response.status_code >= 400 or not isinstance(result, dict)
            or not isinstance(result.get("access_token"), str) or not result["access_token"]):
        error = result.get("error_description") if isinstance(result, dict) else None
        detail = str(error or f"HTTP {response.status_code}").replace("\r", " ").replace("\n", " ")[:300]
        raise AzureOAuthError(f"Microsoft sign-in failed: {detail}")
    try:
        if int(result["expires_in"]) <= 0:
            raise ValueError
    except (KeyError, TypeError, ValueError) as exc:
        raise AzureOAuthError("Microsoft sign-in returned an invalid token lifetime.") from exc
    return result
