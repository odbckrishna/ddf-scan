"""Consolidated (multi-repository) reports and the Azure DevOps browse/batch API."""

import time

import pytest
from fastapi.testclient import TestClient

import ddf_paw.demo as demo_mod
import ddf_paw.server as server_mod
from ddf_paw.azure import AzureApiError, repo_url_for
from ddf_paw.config import Settings
from ddf_paw.consolidate import batch_status, consolidate
from ddf_paw.repo_url import RepoRef


def fake_report(name: str, project: str, score: int, statuses: dict[str, str], findings: list[dict]) -> dict:
    checklist = [
        {"id": cid, "title": f"Check {cid}", "category": "Threat: WFX Loot" if cid.startswith("WFX") else "Branches",
         "status": st, "severity": "high" if st == "fail" else "low", "summary": f"{cid} {st}",
         "description": "", "recommendation": "", "threat": "wfx_loot" if cid.startswith("WFX") else None,
         "total_findings": sum(1 for f in findings if f["check_id"] == cid),
         "finding_ids": [f["id"] for f in findings if f["check_id"] == cid]}
        for cid, st in statuses.items()
    ]
    totals = {k: sum(1 for f in findings if f["severity"] == k) for k in ("critical", "high", "medium", "low", "info")}
    return {
        "repo": {"repository": name, "project": project, "display_name": f"acme/{project}/{name}", "default_branch": "main"},
        "score": score,
        "grade": "A" if score >= 90 else "F",
        "totals": totals,
        "checklist": checklist,
        "findings": findings,
        "top_anomalies": [f["id"] for f in findings],
        "threat_packs": [{"id": "wfx_loot", "name": "WFX Loot", "tagline": "t", "description": "d", "references": [],
                          "checks": [c for c in statuses if c.startswith("WFX")],
                          "findings": sum(1 for f in findings if f.get("threat") == "wfx_loot"), "techniques": []}],
        "stats": {"commits": 10},
        "capabilities": ["prs"],
        "gaps": [],
        "checks_summary": {},
    }


def finding(fid: str, check_id: str, severity: str, threat: str | None = None, mitre: list[str] | None = None) -> dict:
    return {"id": fid, "check_id": check_id, "title": f"{check_id} finding {fid}", "severity": severity,
            "category": "Threat: WFX Loot" if threat else "Branches", "description": "", "location": "x",
            "actor": None, "when": None, "evidence": {}, "recommendation": "", "threat": threat, "mitre": mitre or []}


def test_consolidate_merges_reports_and_verdicts():
    scans = [
        {"id": "s1", "url": "u1", "display_name": "acme/Pay/api", "status": "done", "progress": 1},
        {"id": "s2", "url": "u2", "display_name": "acme/Web/portal", "status": "done", "progress": 1},
        {"id": "s3", "url": "u3", "display_name": "acme/Web/broken", "status": "failed", "progress": 0.3, "error": "boom"},
    ]
    reports = {
        "s1": fake_report("api", "Pay", 20, {"BR-002": "fail", "WFX-001": "fail"},
                          [finding("F-1", "BR-002", "high"), finding("F-2", "WFX-001", "critical", "wfx_loot", ["T1567"])]),
        "s2": fake_report("portal", "Web", 96, {"BR-002": "pass", "WFX-001": "warn"},
                          [finding("F-1", "WFX-001", "low", "wfx_loot", ["T1567"])]),
    }
    verdicts = {"s1": {"BR-002": {"verdict": "right", "note": "Confirmed with Marco", "updated_at": "2026-12-01T00:00:00Z"},
                       "F-2": {"verdict": "wrong", "note": None, "updated_at": "2026-12-02T00:00:00Z"}},
                "s2": {}}
    batch = {"id": "b1", "name": "acme", "org": "acme", "created_at": "2026-12-01T00:00:00Z"}
    rep = consolidate(batch, scans, reports, verdicts)

    assert rep["batch"]["status"] == "done" and rep["batch"]["failed"] == 1
    assert rep["score"] == {**rep["score"], "avg": 58, "min": 20, "max": 96, "worst": "s1", "best": "s2"}
    assert rep["totals"]["critical"] == 1 and rep["totals"]["high"] == 1 and rep["totals"]["low"] == 1
    # Finding ids collide across repositories (F-1); keys must not.
    keys = [f["key"] for f in rep["findings"]]
    assert len(keys) == len(set(keys)) == 3
    assert rep["findings"][0]["severity"] == "critical" and rep["findings"][0]["repo"] == "api"
    matrix = {c["id"]: c for c in rep["checks"]}
    assert matrix["BR-002"]["cells"]["s1"]["status"] == "fail" and matrix["BR-002"]["cells"]["s2"]["status"] == "pass"
    assert matrix["BR-002"]["cells"]["s1"]["verdict"] == "right"
    assert matrix["BR-002"]["fail"] == 1 and matrix["BR-002"]["worst"] == "fail"
    pack = rep["threat_packs"][0]
    assert pack["affected"] == 2 and pack["findings"] == 2
    assert pack["techniques"] == [{"id": "T1567", "count": 2}]
    assert pack["repos"][0]["repo"] == "api"  # worst first
    assert [n["item_id"] for n in rep["notes"]] == ["F-2", "BR-002"]
    assert rep["notes"][0]["kind"] == "finding" and rep["notes"][1]["note"] == "Confirmed with Marco"
    assert rep["review"] == {"items": 4, "reviewed": 1, "right": 1, "wrong": 1, "notes": 1}
    failed = next(r for r in rep["repos"] if r["scan_id"] == "s3")
    assert failed["status"] == "failed" and failed["error"] == "boom" and "score" not in failed
    assert rep["top_anomalies"][0] == "s1:F-2"


def test_batch_status_progress():
    st = batch_status([{"status": "done", "progress": 1}, {"status": "running", "progress": 0.5}, {"status": "queued", "progress": 0}])
    assert st["status"] == "running" and st["progress"] == 0.5
    assert batch_status([{"status": "failed"}, {"status": "failed"}])["status"] == "failed"


# ---------------------------------------------------------------------------- API


@pytest.fixture()
def demo_app(tmp_path, monkeypatch):
    scores = {"payments-api": 12, "ledger-service": 64, "web-portal": 88, "docs-site": 100, "infra-pipelines": 97}

    def fake_build_demo(base_dir=None, repo="payments-api", project="Payments", profile=None, platform="azure"):
        ref = RepoRef(url=repo_url_for("acme-demo", project, repo), clone_url="", host="dev.azure.com",
                      provider="local", repository=repo, organization="acme-demo", project=project)
        return ref, None, None

    def fake_run_scan(target, settings, progress=None, azure_client=None, scan_id=None, window=None):
        name = target.repository
        f = [finding("F-9", "WFX-001", "critical", "wfx_loot")] if name == "payments-api" else []
        rep = fake_report(name, target.project, scores[name], {"BR-002": "fail" if f else "pass", "WFX-001": "fail" if f else "pass"}, f)
        rep["repo"]["url"] = target.url
        return rep

    monkeypatch.setattr(demo_mod, "build_demo", fake_build_demo)
    monkeypatch.setattr(server_mod, "run_scan", fake_run_scan)
    settings = Settings(data_dir=tmp_path, demo=True)
    return TestClient(server_mod.create_app(settings))


def wait_batch(client, batch_id, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        b = client.get(f"/api/batches/{batch_id}").json()
        if b["status"] in ("done", "failed"):
            return b
        time.sleep(0.05)
    raise AssertionError("batch did not finish")


def test_demo_catalog_and_batch_flow(demo_app):
    c = demo_app
    orgs = c.get("/api/azure/orgs").json()
    assert {"name": "acme-demo", "source": "demo"} in orgs["orgs"]
    assert orgs["discovery_error"]  # no sign-in configured: the UI offers manual entry

    projects = c.get("/api/azure/projects", params={"org": "acme-demo"}).json()["projects"]
    assert [p["name"] for p in projects] == ["Payments", "Platform", "Web"]

    repos = c.get("/api/azure/repos", params=[("org", "acme-demo"), ("project", "Payments"), ("project", "Web")]).json()["repos"]
    by_name = {r["name"]: r for r in repos}
    assert set(by_name) == {"payments-api", "ledger-service", "billing-v1", "web-portal", "docs-site"}
    assert by_name["billing-v1"]["disabled"] and not by_name["payments-api"]["disabled"]
    assert by_name["payments-api"]["scan_url"] == "https://dev.azure.com/acme-demo/Payments/_git/payments-api"
    sandbox = next(r for r in c.get("/api/azure/repos", params={"org": "acme-demo"}).json()["repos"] if r["name"] == "sandbox")
    assert sandbox["empty"]

    bad = c.post("/api/batches", json={"org": "acme-demo", "repos": [{"project": "Payments", "name": "billing-v1"}]})
    assert bad.status_code == 400

    body = {"org": "acme-demo", "repos": [{"project": "Payments", "name": "payments-api"},
                                          {"project": "Web", "name": "web-portal"},
                                          {"project": "Web", "name": "WEB-PORTAL"},  # duplicate, ignored
                                          {"project": "Platform", "name": "infra-pipelines"}]}
    created = c.post("/api/batches", json=body).json()
    assert len(created["scan_ids"]) == 3
    summary = wait_batch(c, created["id"])
    assert summary["status"] == "done" and summary["done"] == 3 and summary["score"] == round((12 + 88 + 97) / 3)

    rep = c.get(f"/api/batches/{created['id']}/report").json()
    assert [r["name"] for r in rep["repos"]] == ["payments-api", "web-portal", "infra-pipelines"]
    assert rep["threat_packs"][0]["affected"] == 1

    # A verdict on one repository's check shows up in the consolidated notes.
    sid = created["scan_ids"][0]
    assert c.put(f"/api/scans/{sid}/verdicts/BR-002", json={"verdict": "right", "note": "=cmd|' /C calc'!A0"}).status_code == 200
    rep = c.get(f"/api/batches/{created['id']}/report").json()
    assert rep["notes"][0]["repo"] == "payments-api" and rep["review"]["right"] == 1
    assert rep["verdicts"][sid]["BR-002"]["verdict"] == "right"

    csv_text = c.get(f"/api/batches/{created['id']}/checklist.csv").text
    assert "payments-api" in csv_text and "'=cmd" in csv_text  # formula injection neutralised

    scan = c.get(f"/api/scans/{sid}").json()
    assert scan["batch"]["id"] == created["id"]
    # Batch scans stay out of the standalone "recent scans" list.
    assert c.get("/api/scans", params={"standalone": 1}).json()["scans"] == []
    listed = c.get("/api/batches").json()["batches"]
    assert listed[0]["id"] == created["id"] and len(listed[0]["repos"]) == 3

    assert c.delete(f"/api/batches/{created['id']}").status_code == 200
    assert c.get(f"/api/scans/{sid}").status_code == 404


def test_demo_url_single_scan(demo_app):
    r = demo_app.post("/api/scans", json={"url": "https://dev.azure.com/acme-demo/Web/_git/docs-site"}).json()
    deadline = time.time() + 10
    while demo_app.get(f"/api/scans/{r['id']}").json()["status"] != "done":
        assert time.time() < deadline
        time.sleep(0.05)
    assert demo_app.get(f"/api/scans/{r['id']}").json()["score"] == 100


def test_org_validation_and_allowlist(tmp_path, monkeypatch):
    calls = []

    class FakeCatalog:
        def __init__(self, org, token, timeout, verify):
            calls.append(org)
            self.org = org

        def projects(self):
            if self.org == "locked":
                raise AzureApiError("refused", 401)
            return [{"id": "1", "name": "Core", "description": "", "visibility": "private", "state": "wellFormed", "last_update": None}]

        def repositories(self, project=None):
            return [{"id": "r", "name": "svc", "project": "Core", "default_branch": "main", "size": 10, "disabled": False,
                     "maintenance": False, "fork": False, "web_url": None, "empty": False}]

        def close(self):
            pass

    monkeypatch.setattr(server_mod, "AzureCatalog", FakeCatalog)
    c = TestClient(server_mod.create_app(Settings(data_dir=tmp_path, azure_orgs=["contoso", "locked"])))
    assert c.get("/api/azure/orgs").json()["orgs"] == [{"name": "contoso", "source": "config"}, {"name": "locked", "source": "config"}]
    assert c.get("/api/azure/projects", params={"org": "../etc"}).status_code == 400
    assert c.get("/api/azure/projects", params={"org": "fabrikam"}).status_code == 403  # not in DDF_AZURE_ORGS
    assert c.get("/api/azure/projects", params={"org": "contoso"}).json()["projects"][0]["name"] == "Core"
    c.get("/api/azure/projects", params={"org": "contoso"})
    assert calls == ["contoso"]  # second listing came from the cache
    denied = c.get("/api/azure/projects", params={"org": "locked"})
    assert denied.status_code == 403 and "refused" in denied.json()["detail"]
    assert c.get("/api/azure/repos", params={"org": "contoso", "project": "Core"}).json()["repos"][0]["scan_url"] == \
        "https://dev.azure.com/contoso/Core/_git/svc"
    # Demo organization is unavailable unless demo mode is on.
    assert c.get("/api/azure/projects", params={"org": "acme-demo"}).status_code == 403
    assert c.post("/api/batches", json={"org": "fabrikam", "repos": [{"project": "a", "name": "b"}]}).status_code == 403


def test_microsoft_sso_token_is_forwarded_per_request(tmp_path, monkeypatch):
    seen_tokens = []
    scan_tokens = []

    class FakeCatalog:
        def __init__(self, org, token, timeout, verify):
            seen_tokens.append(token)

        def projects(self):
            return []

        def close(self):
            pass

    monkeypatch.setattr(server_mod, "AzureCatalog", FakeCatalog)

    def fake_run_scan(url, settings, progress=None, azure_client=None, scan_id=None, window=None):
        scan_tokens.append(settings.azure_token)
        report = fake_report("svc", "Core", 100, {"BR-002": "pass"}, [])
        report["repo"]["url"] = url
        return report

    monkeypatch.setattr(server_mod, "run_scan", fake_run_scan)
    settings = Settings(
        data_dir=tmp_path,
        azure_client_id="application-id",
        azure_tenant_id="organizations",
        azure_redirect_uri="http://testserver/",
    )
    app = server_mod.create_app(settings)
    c = TestClient(app)
    assert c.get("/api/meta").json()["azure_authenticated"] is False
    assert c.get("/api/auth/config").json() == {
        "configured": True,
        "client_id": "application-id",
        "tenant_id": "organizations",
        "redirect_uri": "http://testserver/",
        "scope": server_mod.ADO_SCOPE,
    }

    token = "delegated-access-token"
    headers = {"X-Azure-DevOps-Token": token}
    assert c.get("/api/meta", headers=headers).json()["azure_authenticated"] is True
    assert c.get("/api/azure/projects", params={"org": "contoso"}, headers=headers).status_code == 200
    assert seen_tokens == [token]
    scan = c.post(
        "/api/scans",
        json={"url": "https://dev.azure.com/contoso/Core/_git/svc"},
        headers=headers,
    ).json()
    deadline = time.time() + 5
    while time.time() < deadline and c.get(f"/api/scans/{scan['id']}").json()["status"] != "done":
        time.sleep(0.01)
    assert scan_tokens == [token]
    assert c.get("/api/azure/projects", params={"org": "contoso"}).status_code == 200
    assert seen_tokens == [token, None]
