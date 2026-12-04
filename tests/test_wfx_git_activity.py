"""The wfx campaign's git footprint in DDF-Paw: content rules for the IOC table, pull-request comment threads
(budget, priority, errors) and the Azure DevOps threads endpoint. WFX-016 itself is exercised end to end in
test_end_to_end.py (demo with API) and test_wfx_loot.py (git only)."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from ddf_paw.azure import AzureApiError, AzureDevOpsClient
from ddf_paw.collectors import Collector
from ddf_paw.config import Settings
from ddf_paw.content import _applies
from ddf_paw.models import PullRequest
from ddf_paw.registry import CONTENT_RULES, load_all
from ddf_paw.repo_url import parse_repo_url

load_all()
REF = parse_repo_url("https://dev.azure.com/acme/Core/_git/svc", Settings(), check_host=False)
NOW = datetime.now(timezone.utc)


def fires(rule_id: str, text: str, path: str) -> bool:
    rule = next(r for r in CONTENT_RULES if r.id == rule_id)
    return _applies(rule, path) and bool(rule.pattern.search(text))


def test_campaign_content_rules():
    # Exfiltration artifact wfx-loot-<run id>: the concrete name or the expression that builds it.
    assert fires("wfx.campaign-artifact", "- publish: out\n  artifact: wfx-loot-$(Build.BuildId)\n", "azure-pipelines.yml")
    assert fires("wfx.campaign-artifact", "name: wfx-loot-${{ github.run_id }}\n", ".github/workflows/ci.yml")
    assert fires("wfx.campaign-artifact", "az pipelines runs artifact download --artifact-name wfx-loot-4821", "scripts/get.sh")
    assert not fires("wfx.campaign-artifact", "cp wfx-loot-report.json out/\n", "scripts/copy.sh")
    # Exfiltration cache entry: a cache key starting wfx-.
    assert fires("wfx.campaign-cache-key", "- task: Cache@2\n  inputs:\n    key: 'wfx-$(Agent.OS)'\n", "azure-pipelines.yml")
    assert not fires("wfx.campaign-cache-key", "    key: npm | package-lock.json | wfx\n", "azure-pipelines.yml")
    # Persistence: federated identity credential wfx-ci-*.
    assert fires("wfx.campaign-fic", 'resource "azurerm_federated_identity_credential" "x" {\n  name = "wfx-ci-prod"\n}\n', "infra/main.tf")
    assert fires("wfx.campaign-fic", "az identity federated-credential create --name wfx-ci-7 --identity-name ci", "scripts/p.sh")
    assert not fires("wfx.campaign-fic", "url: https://example.test/wfx-ci-docs\n", "README.md")  # documentation is not scanned


class FakeThreads:
    def __init__(self, fail=()):
        self.calls: list[int] = []
        self.fail = set(fail)

    def pull_request_threads(self, pr_id: int) -> list[dict]:
        self.calls.append(pr_id)
        if pr_id in self.fail:
            raise AzureApiError("Azure DevOps API refused the request", 403)
        return [
            {"id": 1, "threadContext": {"filePath": "/src/a.py"}, "comments": [
                {"id": 1, "author": {"displayName": "Dev"}, "publishedDate": "2026-11-20T10:00:00Z", "content": f"comment {pr_id}"},
                {"id": 2, "isDeleted": True, "content": "deleted comment"},
                {"id": 3, "content": ""}]},
            {"id": 2, "isDeleted": True, "comments": [{"id": 1, "content": "deleted thread"}]},
        ]


def collector(tmp_path, **kw) -> Collector:
    return Collector(REF, Settings(data_dir=tmp_path, **kw), tmp_path)


def test_comment_threads_budget_and_priority(tmp_path):
    c = collector(tmp_path, max_pr_threads=2)
    c.snap.pull_requests = [PullRequest(id=i, title=f"Change {i}", status="completed", created=NOW - timedelta(days=i),
                                        source=f"refs/heads/feature/f{i}") for i in range(1, 5)]
    c.snap.pull_requests.append(PullRequest(id=9, title="docs: dependency audit notes", status="abandoned",
                                            created=NOW - timedelta(days=60), source="refs/heads/wfx-docs"))
    client = FakeThreads()
    c._azure_threads(client)
    assert sorted(client.calls) == [1, 9]  # the campaign-looking PR first, then the newest
    pr = {p.id: p for p in c.snap.pull_requests}
    assert [(x.text, x.author, x.path, x.thread_id) for x in pr[9].comments] == [("comment 9", "Dev", "src/a.py", 1)]
    assert pr[4].comments is None  # not read: not "no comments"
    assert any("Comments were read for 2 of 5 pull requests" in g for g in c.snap.gaps)


def test_comment_thread_errors(tmp_path):
    c = collector(tmp_path)
    c.snap.pull_requests = [PullRequest(id=1, title="a", status="active"), PullRequest(id=2, title="b", status="active")]
    c._azure_threads(FakeThreads(fail={2}))
    assert any(g.startswith("Comments of 1 pull request(s) could not be read") for g in c.snap.gaps)
    assert {p.id: p.comments is not None for p in c.snap.pull_requests} == {1: True, 2: False}
    c = collector(tmp_path)
    c.snap.pull_requests = [PullRequest(id=1, title="a", status="active")]
    with pytest.raises(AzureApiError):  # nothing readable: the step is reported as a gap by the caller
        c._azure_threads(FakeThreads(fail={1}))


def test_threads_endpoint():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        return httpx.Response(200, json={"value": [{"id": 1, "comments": []}]})

    client = AzureDevOpsClient(REF, "token")
    client.http = httpx.Client(transport=httpx.MockTransport(handler))
    assert client.pull_request_threads(7) == [{"id": 1, "comments": []}]
    assert seen == [("GET", "/acme/Core/_apis/git/repositories/svc/pullRequests/7/threads")]
