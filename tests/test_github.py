"""GitHub support: the read-only API client, the data mapping, sign-in and the CLI token order."""

import json
from datetime import datetime, timezone

import httpx
import pytest

from ddf_paw import cli
from ddf_paw.collect_github import map_comments, map_pull_request, protection_policies, rule_policies
from ddf_paw.config import Settings
from ddf_paw.github import GitHubApiError, GitHubCatalog, GitHubClient
from ddf_paw.github_auth import (
    NOT_INSTALLED,
    GitHubAuthError,
    GitHubCliCredential,
    device_flow_token,
    poll_device_flow,
    start_device_flow,
)
from ddf_paw.repo_url import parse_repo_url

API = "https://api.github.com"
REPO = f"{API}/repos/octo/widgets"


def gh_client(handler, token="tkn"):
    ref = parse_repo_url("https://github.com/octo/widgets", Settings(), check_host=False)
    return GitHubClient(ref, token, transport=httpx.MockTransport(handler))


def js(data, status=200, headers=None):
    return httpx.Response(status, json=data, headers=headers)


# ---------------------------------------------------------------------------- REST client


def test_activity_follows_link_paging_and_stops_at_since():
    seen = []

    def handler(req: httpx.Request):
        seen.append(str(req.url))
        assert req.method == "GET" and req.headers["authorization"] == "Bearer tkn"
        if req.url.params.get("page") == "2":
            return js([{"id": 3, "timestamp": "2026-03-01T00:00:00Z"}])
        return js([{"id": 1, "timestamp": "2026-05-02T00:00:00Z"}, {"id": 2, "timestamp": "2026-04-01T00:00:00Z"}],
                  headers={"link": f'<{REPO}/activity?page=2>; rel="next"'})

    c = gh_client(handler)
    assert [a["id"] for a in c.activity(100)] == [1, 2, 3]
    assert [a["id"] for a in c.activity(100, since=datetime(2026, 4, 15, tzinfo=timezone.utc))] == [1]
    assert seen[0].startswith(f"{REPO}/activity?") and "per_page=100" in seen[0]


def test_paging_never_leaves_the_api_host():
    calls = []

    def handler(req: httpx.Request):
        calls.append(req.url.host)
        return js([{"id": 1}], headers={"link": '<https://evil.example/next>; rel="next"'})

    assert len(gh_client(handler).activity(100)) == 1
    assert calls == ["api.github.com"]
    with pytest.raises(GitHubApiError, match="other than the GitHub API"):
        gh_client(handler)._get("https://evil.example/repos/octo/widgets")


def test_saml_sso_and_rate_limit_errors_are_explained():
    def sso(req):
        return js({"message": "Resource protected by organization SAML enforcement."}, 403,
                  {"x-github-sso": "required; url=https://github.com/orgs/octo/sso?authorization_request=abc"})

    with pytest.raises(GitHubApiError, match=r"SAML single sign-on.*https://github.com/orgs/octo/sso") as exc:
        gh_client(sso).repository()
    assert exc.value.status == 403

    def limited(req):
        return js({"message": "API rate limit exceeded"}, 403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1780000000"})

    with pytest.raises(GitHubApiError, match=r"rate limit reached\. It resets at \d\d:\d\d UTC\. Sign in") as exc:
        gh_client(limited, token=None).repository()
    assert exc.value.status == 429


def test_branch_protection_missing_vs_unreadable():
    def handler(req):
        if req.url.path.endswith("/branches/main/protection"):
            return js({"message": "Branch not protected"}, 404)
        return js({"message": "Not Found"}, 404)

    c = gh_client(handler)
    assert c.branch_protection("main") is None
    with pytest.raises(GitHubApiError) as exc:
        c.branch_protection("dev")
    assert exc.value.status == 404


def test_renamed_repository_redirect_is_followed_on_the_api_host_only():
    def handler(req):
        if req.url.path == "/repos/octo/widgets":
            return httpx.Response(301, headers={"location": f"{API}/repositories/42"})
        return js({"id": 42, "name": "gadgets"})

    assert gh_client(handler).repository()["name"] == "gadgets"

    def elsewhere(req):
        return httpx.Response(301, headers={"location": "https://evil.example/x"})

    with pytest.raises(GitHubApiError, match="redirect"):
        gh_client(elsewhere).repository()


def test_commit_changes_validates_the_sha():
    def handler(req):
        return js({"files": [{"filename": "a.py"}, {"filename": "b/c.yml"}]})

    c = gh_client(handler)
    assert c.commit_changes("abc1234") == ["a.py", "b/c.yml"]
    assert c.commit_changes("../../user") == []


# ---------------------------------------------------------------------------- GraphQL


def test_graphql_refuses_mutations_and_needs_a_token():
    c = gh_client(lambda req: pytest.fail("no request expected"))
    for q in ("mutation { addStar(input: {}) { clientMutationId } }",
              "query { x } mutation { y }",
              "subscription { z }"):
        with pytest.raises(GitHubApiError, match="read-only"):
            c.graphql(q)
    with pytest.raises(GitHubApiError, match="need a GitHub sign-in") as exc:
        gh_client(lambda req: pytest.fail("no request expected"), token=None).pull_requests(10)
    assert exc.value.status == 401


def test_pull_requests_page_and_stop_at_since():
    pages = {
        None: {"pageInfo": {"hasNextPage": True, "endCursor": "c1"},
               "nodes": [{"number": 9, "updatedAt": "2026-05-01T00:00:00Z"}, {"number": 8, "updatedAt": "2026-04-20T00:00:00Z"}]},
        "c1": {"pageInfo": {"hasNextPage": False, "endCursor": None},
               "nodes": [{"number": 7, "updatedAt": "2026-03-01T00:00:00Z"}]},
    }
    orders = []

    def handler(req):
        assert req.method == "POST" and req.url == f"{API}/graphql"
        body = json.loads(req.content)
        assert body["query"].lstrip().startswith("query")
        orders.append(body["variables"]["order"])
        return js({"data": {"repository": {"pullRequests": pages[body["variables"]["after"]]}}})

    c = gh_client(handler)
    assert [n["number"] for n in c.pull_requests(100)] == [9, 8, 7]
    assert [n["number"] for n in c.pull_requests(100, since=datetime(2026, 4, 1, tzinfo=timezone.utc))] == [9, 8]
    assert orders[0] == "CREATED_AT" and orders[-1] == "UPDATED_AT"


def test_comments_are_fetched_in_aliased_batches():
    queries = []

    def handler(req):
        body = json.loads(req.content)
        queries.append(body["query"])
        nums = [int(x) for x in __import__("re").findall(r"pullRequest\(number: (\d+)\)", body["query"])]
        return js({"data": {"repository": {f"p{n}": {"comments": {"nodes": []}} for n in nums}}})

    got = gh_client(handler).pull_request_comments(list(range(1, 24)), batch=10)
    assert sorted(got) == list(range(1, 24)) and len(queries) == 3
    assert all("fragment PrComments on PullRequest" in q and "mutation" not in q for q in queries)


def test_graphql_errors_map_to_statuses():
    def handler(req):
        return js({"errors": [{"type": "NOT_FOUND", "message": "Could not resolve to a Repository"}]})

    with pytest.raises(GitHubApiError) as exc:
        gh_client(handler).pull_requests(5)
    assert exc.value.status == 404


def test_catalog_falls_back_to_user_repositories():
    def handler(req):
        if req.url.path == "/orgs/someone/repos":
            return js({"message": "Not Found"}, 404)
        if req.url.path == "/users/someone/repos":
            return js([{"id": 1, "name": "zeta", "owner": {"login": "someone"}, "size": 2, "private": False,
                        "created_at": "2026-01-01T00:00:00Z", "pushed_at": "2026-02-01T00:00:00Z"},
                       {"id": 2, "name": "Alpha", "owner": {"login": "someone"}, "size": 0, "archived": True,
                        "created_at": "2026-01-01T00:00:00Z", "pushed_at": "2026-01-01T00:00:00Z"}])
        return pytest.fail(str(req.url))

    rows = GitHubCatalog("tkn", transport=httpx.MockTransport(handler)).repositories("someone")
    assert [r["name"] for r in rows] == ["Alpha", "zeta"]
    assert rows[0]["archived"] and rows[0]["empty"] and not rows[1]["empty"]
    assert rows[1]["size"] == 2048 and rows[1]["scan_url"] == "https://github.com/someone/zeta"
    with pytest.raises(ValueError):
        GitHubCatalog("tkn", transport=httpx.MockTransport(handler)).repositories("bad/owner")


# ---------------------------------------------------------------------------- mapping


def test_map_pull_request_uses_latest_decisive_review():
    pr = map_pull_request({
        "number": 12, "title": "Add retries", "state": "MERGED", "body": "desc",
        "author": {"login": "ana"}, "mergedBy": {"login": "bo"},
        "createdAt": "2026-05-01T10:00:00Z", "mergedAt": "2026-05-02T10:00:00Z",
        "headRefName": "feature/x", "baseRefName": "main", "mergeCommit": {"oid": "f" * 40},
        "url": "https://github.com/octo/widgets/pull/12",
        "reviews": {"nodes": [
            {"author": {"login": "cy"}, "state": "CHANGES_REQUESTED", "submittedAt": "2026-05-01T11:00:00Z"},
            {"author": {"login": "cy"}, "state": "APPROVED", "submittedAt": "2026-05-01T12:00:00Z"},
            {"author": {"login": "cy"}, "state": "COMMENTED", "submittedAt": "2026-05-01T13:00:00Z"},
            {"author": {"login": "di"}, "state": "COMMENTED", "submittedAt": "2026-05-01T12:00:00Z"},
            {"author": {"login": "ed"}, "state": "PENDING", "submittedAt": None},
        ]},
        "reviewRequests": {"nodes": [{"requestedReviewer": {"login": "fa"}},
                                     {"requestedReviewer": {"slug": "sec", "name": "Security"}}]},
    })
    assert (pr.label, pr.status, pr.closed_by, pr.merge_commit) == ("#12", "completed", "bo", "f" * 40)
    assert (pr.source, pr.target) == ("refs/heads/feature/x", "refs/heads/main")
    votes = {r.unique: r.vote for r in pr.reviewers}
    assert votes == {"cy": 10, "di": 0, "fa": 0, "team:sec": 0}
    assert [r.name for r in pr.approvers] == ["cy"]
    assert next(r for r in pr.reviewers if r.unique == "team:sec").is_container
    closed = map_pull_request({"number": 3, "state": "CLOSED", "mergeCommit": {"oid": "a" * 40}, "mergedBy": {"login": "x"}})
    assert (closed.status, closed.merge_commit, closed.closed_by) == ("abandoned", None, None)
    assert map_pull_request({"number": 4, "state": "OPEN"}).status == "active"


def test_map_comments_keeps_links_threads_and_paths():
    data = {
        "comments": {"nodes": [{"databaseId": 5, "url": "https://github.com/o/r/pull/1#issuecomment-5", "body": "hi",
                                "createdAt": "2026-05-01T00:00:00Z", "author": {"login": "ana"}},
                               {"databaseId": 6, "body": ""}]},
        "reviews": {"nodes": [{"databaseId": 7, "url": "u7", "body": "LGTM", "submittedAt": "2026-05-02T00:00:00Z",
                               "author": {"login": "bo"}}]},
        "reviewThreads": {"nodes": [{"path": "/src/a.py", "comments": {"nodes": [
            {"databaseId": 8, "url": "u8", "body": "nit", "author": {"login": "cy"}},
            {"databaseId": 9, "url": "u9", "body": "done", "author": {"login": "ana"}}]}}]},
    }
    got = map_comments(data)
    assert [(c.comment_id, c.thread_id, c.kind, c.path, c.url) for c in got] == [
        (5, 5, "text", None, "https://github.com/o/r/pull/1#issuecomment-5"),
        (7, 7, "review", None, "u7"),
        (8, 8, "text", "src/a.py", "u8"),
        (9, 8, "text", "src/a.py", "u9"),
    ]
    assert got[1].when == datetime(2026, 5, 2, tzinfo=timezone.utc)


def test_branch_protection_and_rulesets_become_policies():
    prot = {
        "required_pull_request_reviews": {"required_approving_review_count": 2, "dismiss_stale_reviews": True,
                                          "require_last_push_approval": True},
        "required_status_checks": {"strict": True, "contexts": ["ci/build"]},
        "required_conversation_resolution": {"enabled": True},
        "required_signatures": {"enabled": False},
        "allow_force_pushes": {"enabled": False},
        "enforce_admins": {"enabled": False},
    }
    pols = {p.type_name: p for p in protection_policies(prot, "main")}
    assert set(pols) == {"Minimum number of reviewers", "Build", "Comment requirements", "Block force pushes"}
    rev = pols["Minimum number of reviewers"].settings
    assert rev["minimumApproverCount"] == 2 and rev["resetOnSourcePush"] and rev["blockLastPusherVote"]
    assert rev["creatorVoteCounts"] is False and rev["adminsCanBypass"] is True
    assert pols["Build"].settings["requiredChecks"] == ["ci/build"]
    assert all(p.scope == [{"refName": "refs/heads/main", "matchKind": "exact"}] and p.enabled and p.blocking for p in pols.values())

    rules = [{"type": "pull_request", "ruleset_id": 7, "parameters": {"required_approving_review_count": 1,
                                                                      "required_review_thread_resolution": True}},
             {"type": "required_status_checks", "ruleset_id": 7,
              "parameters": {"required_status_checks": [{"context": "test"}]}},
             {"type": "required_signatures", "ruleset_id": 8},
             {"type": "non_fast_forward", "ruleset_id": 8},
             {"type": "deletion", "ruleset_id": 8}]
    names = [p.type_name for p in rule_policies(rules, "main")]
    assert names == ["Minimum number of reviewers", "Comment requirements", "Build", "Require signed commits", "Block force pushes"]


# ---------------------------------------------------------------------------- sign-in


def device_transport(answers, posted):
    def handler(req: httpx.Request):
        posted.append((str(req.url), dict(httpx.QueryParams(req.content.decode()))))
        assert req.method == "POST" and req.headers["accept"] == "application/json"
        return js(answers.pop(0))

    return httpx.MockTransport(handler)


def test_device_flow_end_to_end():
    posted = []
    answers = [
        {"device_code": "dc", "user_code": "ABCD-1234", "verification_uri": "https://github.com/login/device",
         "expires_in": 900, "interval": 5},
        {"error": "authorization_pending"},
        {"error": "slow_down", "interval": 10},
        {"access_token": "gho_x", "scope": "repo,read:org"},
    ]
    shown, waits = [], []
    token = device_flow_token("Iv1.abc", "repo read:org", lambda code, uri: shown.append((code, uri)),
                              transport=device_transport(answers, posted), sleep=waits.append)
    assert token == "gho_x" and shown == [("ABCD-1234", "https://github.com/login/device")]
    assert waits == [5, 5, 10]
    assert posted[0] == ("https://github.com/login/device/code", {"client_id": "Iv1.abc", "scope": "repo read:org"})
    assert all("client_secret" not in body for _, body in posted)
    assert posted[1][1]["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"


def test_device_flow_refuses_foreign_verification_page_and_bad_ids():
    bad = [{"device_code": "dc", "user_code": "X", "verification_uri": "https://evil.example/login/device"}]
    with pytest.raises(GitHubAuthError, match="unexpected verification address"):
        start_device_flow("Iv1.abc", "repo", device_transport(bad, []))
    with pytest.raises(GitHubAuthError, match="not enabled"):
        start_device_flow("Iv1.abc", "repo", device_transport([{"error": "device_flow_disabled"}], []))
    with pytest.raises(GitHubAuthError, match="client ID"):
        start_device_flow("bad id\n", "repo", device_transport([], []))
    assert poll_device_flow("Iv1.abc", "dc", device_transport([{"error": "access_denied"}], []))["status"] == "denied"
    assert poll_device_flow("Iv1.abc", "dc", device_transport([{"error": "expired_token"}], []))["status"] == "expired"


def test_cli_credential_messages_and_cache(monkeypatch):
    monkeypatch.setattr("ddf_paw.github_auth.shutil.which", lambda name: None)
    with pytest.raises(GitHubAuthError) as exc:
        GitHubCliCredential().token()
    assert str(exc.value) == NOT_INSTALLED

    calls = []

    class Proc:
        def __init__(self, rc, out=b"", err=b""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    def fake_run(args, **kw):
        calls.append(args)
        assert kw.get("stdin") is not None and "shell" not in kw
        return Proc(0, b"gho_token\n")

    monkeypatch.setattr("ddf_paw.github_auth.subprocess.run", fake_run)
    cred = GitHubCliCredential(gh_path="gh")
    assert cred.token() == "gho_token" and cred.token() == "gho_token"
    assert calls == [["gh", "auth", "token", "--hostname", "github.com"]]

    monkeypatch.setattr("ddf_paw.github_auth.subprocess.run",
                        lambda args, **kw: Proc(1, err=b"no oauth token found for github.com. To log in, run: gh auth login"))
    with pytest.raises(GitHubAuthError, match="gh auth login"):
        GitHubCliCredential(gh_path="gh").token()


def test_cli_scan_token_order(monkeypatch):
    class Boom:
        def token(self):
            raise AssertionError("the GitHub CLI must not be asked when GITHUB_TOKEN is set")

    monkeypatch.setattr("ddf_paw.github_auth.GitHubCliCredential", Boom)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "  ghp_env  ")
    assert cli._github_token(Settings()) == "ghp_env"
    monkeypatch.delenv("GITHUB_TOKEN")
    monkeypatch.setenv("GH_TOKEN", "ghp_two")
    assert cli._github_token(Settings()) == "ghp_two"

    monkeypatch.delenv("GH_TOKEN")

    class NoCli:
        def token(self):
            raise GitHubAuthError("not signed in")

    monkeypatch.setattr("ddf_paw.github_auth.GitHubCliCredential", NoCli)
    assert cli._github_token(Settings(github_client_id=None)) is None


# ---------------------------------------------------------------------------- GitHub demo, end to end


@pytest.fixture(scope="module")
def gh_report(tmp_path_factory):
    from ddf_paw.demo import build_demo, cleanup_demo
    from ddf_paw.engine import run_scan

    ref, client, path = build_demo(platform="github")  # slow (many git commands): built once for this module
    try:
        yield run_scan(ref, Settings(data_dir=tmp_path_factory.mktemp("data")), github_client=client)
    finally:
        cleanup_demo(path)


def test_github_demo_runs_every_check(gh_report):
    r = gh_report
    assert r["platform"] == "github" and r["repo"]["display_name"] == "acme-demo/payments-api"
    assert r["gaps"] == [] and {"github", "prs", "pr_threads", "pushes", "policies", "audit"} <= set(r["capabilities"])
    status = {c["id"]: c["status"] for c in r["checklist"]}
    assert not [cid for cid, s in status.items() if s == "na"]
    for cid in ("PR-002", "PR-004", "PU-001", "PO-002", "PO-003", "PO-005", "AU-001", "WFX-016"):
        assert status[cid] == "fail", cid


def test_github_demo_speaks_github(gh_report):
    findings = gh_report["findings"]
    pr_ev = [f["evidence"]["pull_request"] for f in findings if f["check_id"].startswith("PR-") and "pull_request" in f["evidence"]]
    assert pr_ev and all(str(x).startswith("#") for x in pr_ev)
    assert any(f["title"] == "PR #124 completed with policy bypass" for f in findings if f["check_id"] == "PR-002")
    wfx = [f for f in findings if f["check_id"] == "WFX-016"]
    assert any(f["title"].startswith("Probe pull request #143") for f in wfx)
    marker = next(f for f in wfx if "loot summary marker" in f["title"])
    assert marker["location"].startswith("https://github.com/acme-demo/payments-api/pull/143#issuecomment-")
    assert any(f["title"] == "Branch 'nnps-sync' contains watch-list word 'nnps'" for f in wfx)
    assert all(p["url"].startswith("https://github.com/acme-demo/payments-api/pull/") for p in gh_report["pull_requests"])
    blob = json.dumps(gh_report)
    assert "!143" not in blob and "Azure DevOps API access" not in blob


# ---------------------------------------------------------------------------- server, demo mode


@pytest.fixture()
def gh_app(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    import ddf_paw.demo as demo_mod
    import ddf_paw.server as server_mod

    calls = []

    def fake_build_demo(base_dir=None, repo="payments-api", project="Payments", profile=None, platform="azure"):
        calls.append((repo, platform))
        url = f"https://github.com/acme-demo/{repo}" if platform == "github" else f"https://dev.azure.com/acme-demo/{project}/_git/{repo}"
        return parse_repo_url(url, Settings(), check_host=False), object(), None

    def fake_run_scan(target, settings, progress=None, azure_client=None, scan_id=None, window=None, github_client=None):
        assert github_client is not None and azure_client is None
        return {"repo": {"repository": target.repository, "project": "", "display_name": target.display_name, "url": target.url},
                "platform": "github", "scan": {"mode": "deep"}, "score": 70, "grade": "C", "totals": {}, "checklist": [],
                "findings": [], "top_anomalies": [], "threat_packs": [], "stats": {}, "capabilities": [], "gaps": [],
                "checks_summary": {}}

    monkeypatch.setattr(demo_mod, "build_demo", fake_build_demo)
    monkeypatch.setattr(demo_mod, "cleanup_demo", lambda path: None)
    monkeypatch.setattr(server_mod, "run_scan", fake_run_scan)
    c = TestClient(server_mod.create_app(Settings(data_dir=tmp_path, demo=True, github_orgs=["acme-demo", "octo"])))
    c.calls = calls
    return c


def wait(c, path, timeout=20):
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        body = c.get(path).json()
        if body["status"] in ("done", "failed"):
            return body
        time.sleep(0.05)
    raise AssertionError(f"{path} did not finish")


def test_github_meta_owners_and_repos(gh_app):
    c = gh_app
    meta = c.get("/api/meta").json()["github"]
    assert meta["sso_configured"] is False and meta["authenticated"] is False and meta["browse"]["demo"]
    owners = c.get("/api/github/owners").json()
    assert [o["name"] for o in owners["owners"]] == ["acme-demo", "octo"] and owners["restricted"]
    repos = {r["name"]: r for r in c.get("/api/github/repos", params={"owner": "acme-demo"}).json()["repos"]}
    assert repos["payments-api"]["scan_url"] == "https://github.com/acme-demo/payments-api"
    assert repos["billing-v1"]["archived"] and repos["sandbox"]["empty"]
    assert c.get("/api/github/repos", params={"owner": "-bad-"}).status_code == 400
    assert c.get("/api/github/repos", params={"owner": "someone-else"}).status_code == 403  # not in DDF_GITHUB_ORGS
    assert c.get("/api/github/owners", headers={"X-GitHub-Token": "a b"}).status_code == 400


def test_github_device_endpoints_without_configuration(gh_app):
    assert gh_app.post("/api/github/device").status_code == 400
    assert gh_app.post("/api/github/device/unknown-handle").status_code == 404


def test_github_batch_and_single_scan_in_demo_mode(gh_app):
    c = gh_app
    bad = c.post("/api/batches", json={"platform": "github", "org": "acme-demo", "repos": [{"name": "billing-v1"}]})
    assert bad.status_code == 400
    body = {"platform": "github", "org": "acme-demo",
            "repos": [{"name": "payments-api"}, {"name": "docs-site"}, {"name": "PAYMENTS-API"}]}
    created = c.post("/api/batches", json=body).json()
    assert created["name"] == "acme-demo (GitHub) - 2 repositories" and len(created["scan_ids"]) == 2
    assert wait(c, f"/api/batches/{created['id']}")["status"] == "done"
    rep = c.get(f"/api/batches/{created['id']}/report").json()
    assert [r["url"] for r in rep["repos"]] == ["https://github.com/acme-demo/payments-api", "https://github.com/acme-demo/docs-site"]
    assert {p for _, p in c.calls} == {"github"}

    single = c.post("/api/scans", json={"url": "https://github.com/acme-demo/web-portal"}).json()
    scan = wait(c, f"/api/scans/{single['id']}")
    assert scan["status"] == "done" and scan["provider"] == "github"
    assert c.calls[-1] == ("web-portal", "github")
