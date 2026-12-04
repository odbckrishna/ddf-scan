"""Full pipeline against the synthetic demo repository + simulated Azure DevOps API."""

import json

import pytest
from fastapi.testclient import TestClient

from ddf_paw.config import Settings
from ddf_paw.demo import build_demo, cleanup_demo
from ddf_paw.engine import run_scan


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    data = tmp_path_factory.mktemp("data")
    settings = Settings(data_dir=data)
    ref, client, path = build_demo()
    try:
        yield run_scan(ref, settings, azure_client=client)
    finally:
        cleanup_demo(path)


def status(report, check_id):
    return next(c for c in report["checklist"] if c["id"] == check_id)["status"]


def titles(report, check_id):
    return [f["title"] for f in report["findings"] if f["check_id"] == check_id]


@pytest.mark.parametrize(
    "check_id",
    ["BR-002", "BR-003", "BR-005", "BR-009", "PR-002", "PR-003", "PR-004", "PR-005", "PR-006", "PR-008", "PU-001",
     "CM-001", "CM-004", "SE-001", "PO-002", "PO-003", "PO-005", "AU-001",
     "WFX-001", "WFX-003", "WFX-006", "WFX-009", "WFX-010", "WFX-011", "WFX-012", "WFX-013", "WFX-014", "WFX-015", "WFX-016"],
)
def test_planted_anomalies_fail(report, check_id):
    assert status(report, check_id) == "fail", check_id


@pytest.mark.parametrize("check_id", ["CM-002", "CM-003", "WFX-007", "WFX-008", "PO-001"])
def test_clean_areas_pass(report, check_id):
    assert status(report, check_id) == "pass", check_id


def test_specifics(report):
    assert any("ci-test-7731" in t for t in titles(report, "WFX-011"))
    assert [t for t in titles(report, "BR-003") if "'main' force-pushed" in t] and len(titles(report, "BR-003")) == 2
    assert len(titles(report, "PU-001")) == 2
    assert any("mаin" in t for t in titles(report, "BR-009"))
    secrets = [f for f in report["findings"] if f["check_id"] == "SE-001"]
    assert {f["evidence"]["rule"] for f in secrets} >= {"azure-storage-key", "aws-access-key", "env-assignment"}
    # secret values are never stored, only previews
    for f in secrets:
        assert "chars]" in f["evidence"]["secret_preview"]
    deleted = {d["name"]: d for d in report["deleted_branches"]}
    assert deleted["release/0.9"]["deleted_by"] == "Marco Bianchi"
    assert deleted["ci-test-7731"]["lifetime_hours"] < 1
    assert sum(1 for d in deleted.values() if d["via_pr"]) >= 30
    assert report["stats"]["prs_total"] == 43
    assert 0 <= report["score"] <= 100 and report["grade"] in "ABCDF"


def test_wfx_campaign_git_activity(report):
    """Branch names, the probe PR (title, description), PR comments and commit subjects of the wfx campaign."""
    f16 = {f["title"]: f for f in report["findings"] if f["check_id"] == "WFX-016"}
    probe = next(f for t, f in f16.items() if t.startswith("Probe pull request !"))
    assert probe["severity"] == "high" and probe["evidence"]["source_branch"] == "wfx-docs" and probe["actor"] == "Jordan Lee"
    marker = next(f for t, f in f16.items() if "loot summary marker" in t)
    assert marker["severity"] == "critical" and "?discussionId=" in marker["location"] and marker["actor"] == "Jordan Lee"
    assert "demo placeholder" not in json.dumps(report, default=str)  # what follows a loot marker never reaches the report
    named = next(f for t, f in f16.items() if "federated credential wfx-ci-payments" in t)
    assert "loot artifact wfx-loot-48213" in named["evidence"]["indicators"] and named["actor"] == "Marco Bianchi"
    assert {"Campaign branch 'wfx-docs' (probe pull request branch)", "Campaign branch 'ci-check-4821' (attacker branch)"} <= set(f16)
    sandwich = next(f for t, f in f16.items() if t.startswith("Sandwich commit"))
    assert sandwich["severity"] == "critical" and sandwich["evidence"]["seconds"] == 38
    assert not any("Checkout redesign" in f["description"] for f in f16.values())  # ordinary review comments stay quiet
    # Watch-list word 'nnps' (git.keywords): in a commit body, a branch only the push log remembers, and a PR comment.
    worded = next(f for t, f in f16.items() if t.startswith("Commit ") and t.endswith("(message): watch-list word 'nnps'"))
    assert worded["evidence"]["commit"] == sandwich["evidence"]["payload_commit"]  # subject 'ci: refresh build cache', word in the body
    assert "nnps" in worded["evidence"]["excerpt"] and worded["severity"] == "high"
    branch = f16["Branch 'nnps-sync' contains watch-list word 'nnps'"]
    assert branch["evidence"]["keywords"] == ["nnps"] and "deleted branch" in branch["evidence"]["seen_as"]
    assert branch["actor"] == "Jordan Lee"
    assert any(t.startswith("PR !") and t.endswith("comment: watch-list word 'nnps'") for t in f16)
    assert "pr_threads" in report["capabilities"]


def test_api_flow(tmp_path, report):
    from ddf_paw.server import create_app
    from ddf_paw.store import Store

    settings = Settings(data_dir=tmp_path)
    store = Store(settings.db_path)
    store.create("abc123abc123", report["repo"]["url"], "demo", "azure")
    store.finish("abc123abc123", report)
    client = TestClient(create_app(settings))

    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/").status_code == 200
    r = client.get("/api/scans/abc123abc123")
    assert r.status_code == 200 and r.json()["status"] == "done"
    assert "default-src 'self'" in r.headers["content-security-policy"]

    assert client.put("/api/scans/abc123abc123/verdicts/BR-002", json={"verdict": "right", "note": "ok"}).status_code == 200
    assert client.put("/api/scans/abc123abc123/verdicts/BR-003", json={"verdict": "bogus"}).status_code == 422
    assert client.get("/api/scans/abc123abc123").json()["verdicts"]["BR-002"]["verdict"] == "right"

    csv_text = client.get("/api/scans/abc123abc123/checklist.csv").text
    assert "BR-002" in csv_text and "RIGHT" in csv_text

    bad = client.post("/api/scans", json={"url": "file:///etc/passwd"})
    assert bad.status_code == 400
    assert client.post("/api/scans", json={"url": "https://169.254.169.254/o/p/_git/r"}).status_code == 400


def test_basic_auth(tmp_path):
    from ddf_paw.server import create_app

    client = TestClient(create_app(Settings(data_dir=tmp_path, basic_auth="admin:pw")))
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/scans", auth=("admin", "pw")).status_code == 200
    assert client.get("/api/health").status_code == 200
