"""Home screen "Local folder": path validation, plain-folder snapshots and the scan API."""

import os
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from ddf_paw.config import Settings
from ddf_paw.engine import run_scan
from ddf_paw.repo_url import RepoUrlError, parse_local_folder, parse_repo_url

# Built at runtime so this file never contains a token-shaped string.
FAKE_TOKEN = "ghp_" + "Zx9Qw2Lm7Rt4Yp8Kd3Vb6Nh1Js5Gf0Ac2Ue7Wq"[:36]


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=cwd, check=True,
                   capture_output=True)


@pytest.fixture
def plain(tmp_path):
    root = tmp_path / "my project"
    (root / "src").mkdir(parents=True)
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
    (root / "README.md").write_text("hello\n", encoding="utf-8")
    (root / "src" / "settings.py").write_text(f'GITHUB_TOKEN = "{FAKE_TOKEN}"\n', encoding="utf-8")
    (root / "node_modules" / "pkg" / "index.js").write_text(f'const t = "{FAKE_TOKEN}";\n', encoding="utf-8")
    inner = root / "vendor-repo"
    inner.mkdir()
    (inner / "a.txt").write_text("a\n", encoding="utf-8")
    _git(inner, "init", "-q")
    _git(inner, "add", "a.txt")
    _git(inner, "commit", "-qm", "init")
    return root


def _listing(root):
    return sorted((str(p.relative_to(root)), p.stat().st_size) for p in root.rglob("*") if ".git" not in p.parts)


def test_disabled_by_default(plain):
    with pytest.raises(RepoUrlError, match="turned off"):
        parse_local_folder(str(plain), Settings())
    with pytest.raises(RepoUrlError):
        parse_repo_url(str(plain), Settings())


def test_path_validation(tmp_path, plain):
    s = Settings(allow_local=True)
    with pytest.raises(RepoUrlError, match="full path"):
        parse_local_folder("relative/folder", s)
    with pytest.raises(RepoUrlError, match="full path"):
        parse_local_folder("   ", s)
    with pytest.raises(RepoUrlError, match="not found"):
        parse_local_folder(str(tmp_path / "missing"), s)
    with pytest.raises(RepoUrlError, match="Not a folder"):
        parse_local_folder(str(plain / "README.md"), s)
    with pytest.raises(RepoUrlError, match="Network"):
        parse_local_folder(r"\\attacker.example\share\repo", s)
    with pytest.raises(RepoUrlError, match="Network"):
        parse_local_folder("file://attacker.example/share/repo", s)
    with pytest.raises(RepoUrlError, match="control characters"):
        parse_local_folder(str(plain) + "\x00", s)

    ref = parse_local_folder(f'"{plain}"', s)  # Windows "Copy as path" quotes
    assert ref.provider == "folder" and ref.repository == "my project" and ref.path == str(plain.resolve())
    assert parse_local_folder(plain.resolve().as_uri(), s).path == ref.path  # file:// URL, %20 decoded (re-scan)


def test_local_roots(tmp_path, plain):
    other = tmp_path / "elsewhere"
    other.mkdir()
    s = Settings(allow_local=True, local_roots=[plain])
    assert parse_local_folder(str(plain / "src"), s).provider == "folder"
    with pytest.raises(RepoUrlError, match="outside the folders"):
        parse_local_folder(str(other), s)
    with pytest.raises(RepoUrlError, match="outside the folders"):
        parse_local_folder(str(plain / ".." / "elsewhere"), s)  # no escaping with ..
    with pytest.raises(RepoUrlError, match="outside the folders"):
        parse_local_folder(str(tmp_path / "missing"), s)  # outside: refused before the disk is touched


def test_git_layouts(tmp_path, plain):
    s = Settings(allow_local=True)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "x.txt").write_text("x\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "first")
    assert parse_local_folder(str(repo), s).provider == "local"
    sub = parse_local_folder(str(repo / "pkg"), s)
    assert sub.provider == "folder" and sub.enclosing_repo == str(repo.resolve())
    bare = tmp_path / "bare.git"
    _git(tmp_path, "clone", "-q", "--bare", str(repo), str(bare))
    assert parse_local_folder(str(bare), s).provider == "local"

    rep = run_scan(parse_local_folder(str(repo), s), Settings(data_dir=tmp_path / "data", allow_local=True))
    assert rep["repo"]["provider"] == "local" and rep["stats"]["commits"] == 1
    assert any("uncommitted changes" in g for g in rep["gaps"])


def test_folder_snapshot_scan(tmp_path, plain):
    before = _listing(plain)
    settings = Settings(data_dir=tmp_path / "data", allow_local=True)
    rep = run_scan(parse_local_folder(str(plain), settings), settings)

    assert _listing(plain) == before  # the folder is only read
    assert not (plain / ".git").exists()
    assert rep["repo"]["provider"] == "folder" and rep["repo"]["path"] == str(plain.resolve())
    assert rep["repo"]["default_branch"] == "snapshot" and rep["stats"]["commits"] == 1
    assert any(g.startswith("Not a git repository") for g in rep["gaps"])
    assert any("nested git repository" in g and "vendor-repo" in g for g in rep["gaps"])

    secrets = [f for f in rep["findings"] if f["check_id"] == "SE-001"]
    assert len(secrets) == 1 and "src/settings.py" in secrets[0]["location"]  # node_modules/ is git-ignored
    assert next(c for c in rep["checklist"] if c["id"] == "SE-001")["status"] == "fail"
    assert FAKE_TOKEN not in str(rep)  # masked
    assert secrets[0]["actor"] is None and rep["charts"]["by_actor"] == []  # the snapshot author is not a person
    # One synthetic commit gives history checks nothing to report.
    noisy = [c["id"] for c in rep["checklist"] if c["status"] in ("fail", "warn") and c["id"] != "SE-001"]
    assert noisy == []
    assert not (tmp_path / "data" / "work").exists() or not any((tmp_path / "data" / "work").iterdir())


def test_api(tmp_path, plain):
    from ddf_paw.server import create_app

    off = TestClient(create_app(Settings(data_dir=tmp_path / "off")))
    meta = off.get("/api/meta").json()
    assert meta["local_folders"]["enabled"] is False and meta["local_folders"]["roots"] == []
    r = off.post("/api/scans", json={"path": str(plain)})
    assert r.status_code == 400 and "turned off" in r.json()["detail"]
    assert off.post("/api/scans", json={}).status_code == 400

    on = TestClient(create_app(Settings(data_dir=tmp_path / "on", allow_local=True, local_roots=[tmp_path])))
    meta = on.get("/api/meta").json()["local_folders"]
    assert meta["enabled"] is True and meta["roots"] == [str(tmp_path)] and meta["windows"] == (os.name == "nt")
    assert on.post("/api/scans", json={"path": "C:/" if os.name == "nt" else "/"}).status_code == 400  # outside roots
    r = on.post("/api/scans", json={"path": str(plain)})
    assert r.status_code == 202
    scan_id = r.json()["id"]
    for _ in range(300):
        scan = on.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in ("done", "failed"):
            break
        time.sleep(0.1)
    assert scan["status"] == "done", scan.get("error")
    assert scan["provider"] == "folder" and scan["report"]["repo"]["path"] == str(plain.resolve())
    listed = on.get("/api/scans?standalone=1").json()["scans"]
    assert listed[0]["url"] == plain.resolve().as_uri()
    again = on.post("/api/scans", json={"path": listed[0]["url"]})  # the UI's Re-scan sends the stored file:// URL
    assert again.status_code == 202
