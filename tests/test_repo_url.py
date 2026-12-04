import pytest

from ddf_paw.config import Settings
from ddf_paw.repo_url import RepoUrlError, parse_repo_url

S = Settings()


@pytest.mark.parametrize(
    "url, org, project, repo, clone",
    [
        ("https://dev.azure.com/contoso/Payments/_git/payments-api", "contoso", "Payments", "payments-api",
         "https://dev.azure.com/contoso/Payments/_git/payments-api"),
        ("https://contoso@dev.azure.com/contoso/Payments/_git/payments-api", "contoso", "Payments", "payments-api",
         "https://dev.azure.com/contoso/Payments/_git/payments-api"),
        ("https://dev.azure.com/contoso/My%20Project/_git/My%20Repo?path=/src&version=GBmain", "contoso", "My Project", "My Repo",
         "https://dev.azure.com/contoso/My%20Project/_git/My%20Repo"),
        ("https://dev.azure.com/contoso/_git/solo", "contoso", "solo", "solo", "https://dev.azure.com/contoso/solo/_git/solo"),
        ("https://contoso.visualstudio.com/Payments/_git/api", "contoso", "Payments", "api", "https://contoso.visualstudio.com/Payments/_git/api"),
        ("https://contoso.visualstudio.com/DefaultCollection/Payments/_git/api.git", "contoso", "Payments", "api",
         "https://contoso.visualstudio.com/DefaultCollection/Payments/_git/api"),
        ("https://tfs.corp.example/tfs/Main/Payments/_git/api", "Main", "Payments", "api", "https://tfs.corp.example/tfs/Main/Payments/_git/api"),
        ("https://dev.azure.com/contoso/Payments/_git/payments-api/pullrequest/42", "contoso", "Payments", "payments-api",
         "https://dev.azure.com/contoso/Payments/_git/payments-api"),
    ],
)
def test_azure_urls(url, org, project, repo, clone):
    ref = parse_repo_url(url, S, check_host=False)
    assert ref.provider == "azure"
    assert (ref.organization, ref.project, ref.repository) == (org, project, repo)
    assert ref.clone_url == clone


def test_credentials_are_stripped():
    ref = parse_repo_url("https://user:secret@dev.azure.com/o/p/_git/r", S, check_host=False)
    assert "secret" not in ref.clone_url and ref.credentials_stripped


def test_generic_github():
    ref = parse_repo_url("https://github.com/owner/repo/tree/main/src", S, check_host=False)
    assert ref.provider == "github"
    assert ref.clone_url == "https://github.com/owner/repo.git"
    assert ref.url == "https://github.com/owner/repo"
    assert (ref.organization, ref.repository, ref.display_name) == ("owner", "repo", "owner/repo")
    assert ref.api_base == "https://api.github.com"


def test_github_rejects_bad_names_and_other_hosts():
    assert parse_repo_url("https://gitlab.com/owner/repo", S, check_host=False).provider == "generic"
    with pytest.raises(ValueError):
        parse_repo_url("https://github.com/-bad/repo", S, check_host=False)
    with pytest.raises(ValueError):
        parse_repo_url("https://github.com/owner/..", S, check_host=False)


@pytest.mark.parametrize(
    "url",
    ["", "http://dev.azure.com/o/p/_git/r", "git@ssh.dev.azure.com:v3/o/p/r", "file:///etc/passwd",
     "ssh://dev.azure.com/o/p/_git/r", "https://dev.azure.com/o/p/_git/", "https://dev.azure.com/o/../_git/r", "https://github.com/onlyowner"],
)
def test_rejected(url):
    with pytest.raises(RepoUrlError):
        parse_repo_url(url, S, check_host=False)


def test_host_allowlist_blocks_unlisted_hosts():
    with pytest.raises(RepoUrlError, match="not allowed"):
        parse_repo_url("https://evil.example.net/o/p/_git/r", S)


def test_private_addresses_blocked():
    s = Settings(allowed_hosts=["*"])
    with pytest.raises(RepoUrlError, match="private address"):
        parse_repo_url("https://127.0.0.1/o/p/_git/r", s)


def test_local_paths_disabled_by_default(tmp_path):
    with pytest.raises(RepoUrlError):
        parse_repo_url(str(tmp_path), S)
