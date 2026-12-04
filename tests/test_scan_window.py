"""Scan modes: deep scan (whole history) and date range (only activity from a start date onwards)."""

import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

import ddf_paw.server as server_mod
from ddf_paw.azure import AzureDevOpsClient
from ddf_paw.cli import _window
from ddf_paw.config import Settings
from ddf_paw.demo import build_demo, cleanup_demo
from ddf_paw.engine import run_scan
from ddf_paw.models import ScanWindow
from ddf_paw.repo_url import parse_repo_url

NOW = datetime.now(timezone.utc)


def test_window_type():
    w = ScanWindow(NOW - timedelta(days=7), NOW)
    assert w.contains(NOW - timedelta(days=1)) and not w.contains(NOW - timedelta(days=8)) and not w.contains(None)
    assert w.contains((NOW - timedelta(days=1)).replace(tzinfo=None))  # naive means UTC
    with pytest.raises(ValueError, match="after the end"):
        ScanWindow(NOW, NOW - timedelta(days=1))
    assert w.to_dict()["mode"] == "range" and w.to_dict()["until_now"] is True


@pytest.fixture(scope="module")
def demo_repo():
    ref, client, path = build_demo()  # slow (many git commands): built once for this module
    yield ref, client
    cleanup_demo(path)


@pytest.fixture(scope="module")
def reports(demo_repo, tmp_path_factory):
    """The same synthetic repository and simulated Azure DevOps API, scanned deep and for the last 30 days."""
    ref, client = demo_repo
    settings = Settings(data_dir=tmp_path_factory.mktemp("data"))
    window = ScanWindow(NOW - timedelta(days=30), NOW)
    return {"deep": run_scan(ref, settings, azure_client=client), "range": run_scan(ref, settings, azure_client=client, window=window),
            "window": window}


def test_deep_scan_is_unchanged(reports):
    deep = reports["deep"]
    assert deep["scan"] == {"mode": "deep"}
    assert not any(g.startswith("Date-range scan") for g in deep["gaps"])
    assert "commits_in_range" not in deep["stats"]


def test_date_range_scan(reports):
    deep, rng, window = reports["deep"], reports["range"], reports["window"]
    assert rng["scan"]["mode"] == "range" and rng["scan"]["until_now"] is True
    assert rng["gaps"][0].startswith("Date-range scan: only activity from")
    # Every commit is still known (branch and merge analysis), but only the range was examined in depth.
    assert rng["stats"]["commits"] == deep["stats"]["commits"]
    assert 0 < rng["stats"]["commits_in_range"] < rng["stats"]["commits"]
    assert 0 < rng["stats"]["blobs_scanned"] < deep["stats"]["blobs_scanned"]
    assert rng["stats"]["prs_total"] < deep["stats"]["prs_total"]
    # No dated finding from before the range; undated findings describe the repository as it is now.
    for f in rng["findings"]:
        if f["when"]:
            assert window.since <= datetime.fromisoformat(f["when"]) <= window.until, f["title"]
    assert rng["stats"]["findings"] < deep["stats"]["findings"]
    hidden = [c for c in rng["checklist"] if "outside it not shown" in c["summary"]]
    assert all(c["status"] in ("pass", "warn", "fail", "na") for c in hidden)
    # Current-state checks are still evaluated.
    po = {c["id"]: c["status"] for c in rng["checklist"] if c["id"].startswith("PO-")}
    assert po == {c["id"]: c["status"] for c in deep["checklist"] if c["id"].startswith("PO-")}


def test_log_reads_file_changes_only_inside_the_range(demo_repo, tmp_path):
    from ddf_paw.gitlocal import build_env, clone_mirror

    ref, _ = demo_repo
    env = build_env(tmp_path, None, allow_file=True)
    git = clone_mirror(ref.clone_url, tmp_path / "m.git", env, 120, [])
    full, _ = git.log_all(10_000)
    window = ScanWindow(NOW - timedelta(days=14), NOW)
    part, _ = git.log_all(10_000, window)
    assert [c.sha for c in part] == [c.sha for c in full]
    by_sha = {c.sha: c for c in full}
    for c in part:
        inside = window.contains(c.commit_time) or window.contains(c.author_time)
        assert [f.path for f in c.files] == ([f.path for f in by_sha[c.sha].files] if inside else [])
    assert any(c.files for c in part)


def test_azure_queries_carry_the_range():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((urlsplit(str(request.url)).path, parse_qs(urlsplit(str(request.url)).query)))
        return httpx.Response(200, json={"value": []})

    ref = parse_repo_url("https://dev.azure.com/acme/Core/_git/svc", Settings(), check_host=False)
    client = AzureDevOpsClient(ref, "token")
    client.http = httpx.Client(transport=httpx.MockTransport(handler))
    since = datetime(2026, 11, 1, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    until = datetime(2026, 12, 1, 23, 59, 59, tzinfo=timezone.utc)
    client.pull_requests(100, since=since, until=until, time_range="closed")
    client.pushes(100, since=since, until=until)
    client.pull_requests(100)
    (_, prs), (_, pushes), (_, all_prs) = seen
    assert prs["searchCriteria.minTime"] == ["2026-10-31T18:30:00Z"] and prs["searchCriteria.maxTime"] == ["2026-12-01T23:59:59Z"]
    assert prs["searchCriteria.queryTimeRangeType"] == ["closed"]
    assert pushes["searchCriteria.fromDate"] == ["2026-10-31T18:30:00Z"] and pushes["searchCriteria.toDate"] == ["2026-12-01T23:59:59Z"]
    assert "searchCriteria.minTime" not in all_prs  # deep scan: no filter


def test_cli_dates():
    assert _window(None, None) is None
    w = _window("2026-11-01", None)
    assert w.until_now and w.since.date().isoformat() == "2026-11-01"
    past = _window("2026-11-01", "2026-11-15")
    assert not past.until_now and past.until.date().isoformat() == "2026-11-15" and past.until.hour == 23
    for bad in (("2026-13-01", None), (None, "2026-11-01"), ("2999-01-01", None), ("2026-11-15", "2026-11-01")):
        with pytest.raises(ValueError):
            _window(*bad)


@pytest.fixture
def demo_client(tmp_path, monkeypatch):
    """Demo organization with a stand-in scanner that records the window each scan was given."""
    import ddf_paw.demo as demo_mod

    windows = []

    def fake_build_demo(work=None, repo="payments-api", project="Payments", platform="azure"):
        ref = parse_repo_url(f"https://dev.azure.com/acme-demo/{project}/_git/{repo}", Settings(), check_host=False)
        return ref, None, None

    def fake_run_scan(target, settings, progress=None, azure_client=None, scan_id=None, window=None):
        windows.append(window)
        return {"repo": {"repository": target.repository, "project": target.project, "display_name": target.display_name,
                         "url": target.url}, "scan": window.to_dict() if window else {"mode": "deep"}, "score": 90, "grade": "A",
                "totals": {}, "checklist": [], "findings": [], "top_anomalies": [], "threat_packs": [], "stats": {},
                "capabilities": [], "gaps": [], "checks_summary": {}}

    monkeypatch.setattr(demo_mod, "build_demo", fake_build_demo)
    monkeypatch.setattr(demo_mod, "cleanup_demo", lambda path: None)
    monkeypatch.setattr(server_mod, "run_scan", fake_run_scan)
    client = TestClient(server_mod.create_app(Settings(data_dir=tmp_path, demo=True)))
    client.windows = windows
    return client


def _wait(client, path, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        body = client.get(path).json()
        if body["status"] in ("done", "failed"):
            return body
        time.sleep(0.05)
    raise AssertionError(f"{path} did not finish")


def test_api_validation(demo_client):
    url = "https://dev.azure.com/acme-demo/Web/_git/docs-site"
    future = (NOW + timedelta(days=2)).isoformat()
    for body, message in (({"url": url, "until": NOW.isoformat()}, "start date"),
                          ({"url": url, "since": future}, "future"),
                          ({"url": url, "since": (NOW - timedelta(days=2)).isoformat(), "until": (NOW - timedelta(days=5)).isoformat()}, "after the end")):
        r = demo_client.post("/api/scans", json=body)
        assert r.status_code == 400 and message in r.json()["detail"], r.json()


def test_api_single_and_batch(demo_client):
    since = (NOW - timedelta(days=30)).isoformat()
    r = demo_client.post("/api/scans", json={"url": "https://dev.azure.com/acme-demo/Payments/_git/payments-api", "since": since})
    assert r.status_code == 202
    scan = _wait(demo_client, f"/api/scans/{r.json()['id']}")
    assert scan["status"] == "done", scan.get("error")
    assert scan["report"]["scan"]["mode"] == "range" and scan["report"]["scan"]["until_now"] is True
    w = demo_client.windows[-1]
    assert w.since == datetime.fromisoformat(since) and NOW <= w.until <= datetime.now(timezone.utc)

    # A deep scan of the same repository is not merged into a running date-range scan.
    deep = demo_client.post("/api/scans", json={"url": "https://dev.azure.com/acme-demo/Payments/_git/payments-api"}).json()
    assert deep["id"] != r.json()["id"]
    assert _wait(demo_client, f"/api/scans/{deep['id']}")["report"]["scan"] == {"mode": "deep"}

    until = (NOW - timedelta(days=3)).isoformat()
    b = demo_client.post("/api/batches", json={"org": "acme-demo", "since": since, "until": until,
                                               "repos": [{"project": "Web", "name": "web-portal"}, {"project": "Web", "name": "docs-site"}]})
    assert b.status_code == 202
    assert _wait(demo_client, f"/api/batches/{b.json()['id']}")["status"] == "done"
    rep = demo_client.get(f"/api/batches/{b.json()['id']}/report").json()
    assert rep["scan"]["mode"] == "range" and rep["scan"]["until_now"] is False
    assert [w.until for w in demo_client.windows[-2:]] == [datetime.fromisoformat(until)] * 2
    assert all(r["scan"]["mode"] == "range" for r in rep["repos"])
