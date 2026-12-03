from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from ddf_paw.azure import AzureDevOpsClient
from ddf_paw.azure_auth import (
    ADO_SCOPE,
    AzureOAuthError,
    authorization_url,
    exchange_code,
    pkce_pair,
)
from ddf_paw.config import Settings
from ddf_paw.repo_url import parse_repo_url


def test_authorization_uses_pkce_and_azure_devops_delegated_scope():
    verifier, challenge = pkce_pair()
    query = parse_qs(urlsplit(authorization_url(
        "client-id", "organizations", "http://localhost:8080/", "state", challenge
    )).query)
    assert query["response_type"] == ["code"]
    assert query["state"] == ["state"]
    assert query["code_challenge"] == [challenge]
    assert query["code_challenge_method"] == ["S256"]
    assert query["scope"] == [f"{ADO_SCOPE} offline_access"]
    assert len(verifier) >= 43


def test_exchange_code_uses_pkce_without_a_client_secret():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"access_token": "access", "expires_in": 3600})

    result = exchange_code(
        "client-id", "contoso.onmicrosoft.com", "http://localhost/callback", "auth-code", "verifier",
        transport=httpx.MockTransport(handler),
    )
    assert result["access_token"] == "access"
    assert len(requests) == 1
    assert requests[0].method == "POST"
    assert requests[0].url.host == "login.microsoftonline.com"
    body = parse_qs(requests[0].content.decode())
    assert body["code_verifier"] == ["verifier"]
    assert "client_secret" not in body


def test_invalid_tenant_and_failed_token_exchange_are_explicit():
    with pytest.raises(ValueError):
        authorization_url("client", "../other", "http://localhost", "state", "challenge")
    with pytest.raises(AzureOAuthError, match="Microsoft sign-in failed"):
        exchange_code(
            "client-id", "organizations", "http://localhost", "code", "verifier",
            transport=httpx.MockTransport(lambda _: httpx.Response(400, json={"error": "invalid_grant"})),
        )


def test_ddf_paw_azure_api_client_uses_bearer_auth():
    ref = parse_repo_url("https://dev.azure.com/contoso/project/_git/repo", Settings())
    client = AzureDevOpsClient(ref, "entra-access-token")
    try:
        assert client.http.headers["authorization"] == "Bearer entra-access-token"
    finally:
        client.close()
