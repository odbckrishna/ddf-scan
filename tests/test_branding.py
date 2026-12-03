"""DDF-Paw branding: name everywhere, paw icon/manifest, mascot markup and motion rules."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from ddf_paw.config import Settings
from ddf_paw.server import create_app

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "src" / "ddf_paw" / "web"
# Built from parts so this file does not match itself.
OLD_NAME = re.compile("ddf" + r"[\s_.-]?" + "scan", re.I)


def test_old_name_is_gone():
    files = [ROOT / n for n in ("README.md", "Dockerfile", "docker-compose.yml", "pyproject.toml")]
    files += [p for p in (ROOT / "src").rglob("*") if p.is_file() and p.suffix in {".py", ".js", ".css", ".html", ".svg", ".webmanifest", ".yaml", ".md"}]
    files += [p for p in (ROOT / "tests").rglob("*.py")]
    offenders = [str(p.relative_to(ROOT)) for p in files if OLD_NAME.search(p.read_text(encoding="utf-8", errors="replace"))]
    assert offenders == []


def test_index_brand_icon_and_mascot():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    assert "<title>DDF-Paw" in html
    assert 'class="brand-name">DDF-Paw<' in html
    assert 'rel="manifest" href="/static/manifest.webmanifest"' in html
    assert 'rel="icon" href="/static/favicon.svg"' in html
    assert '<symbol id="paw"' in html and 'href="#paw-logo"' in html
    tpl = html[html.index('<template id="mascot-tpl">'):]
    for part in ("m-dog", "m-head", "m-ear-r", "m-tail", "m-arm", "m-chart", "m-dot", "m-bang", "m-trail", "Police cap", "Doctor's coat"):
        assert part in tpl, part
    assert 'style="' not in html  # strict CSP: no inline style attributes


def test_manifest_and_icons():
    manifest = json.loads((WEB / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert manifest["name"] == manifest["short_name"] == "DDF-Paw"
    assert {i["src"] for i in manifest["icons"]} == {"/static/favicon.svg", "/static/app-icon.svg"}
    for icon in ("favicon.svg", "app-icon.svg"):
        svg = (WEB / icon).read_text(encoding="utf-8")
        assert svg.count("<ellipse") == 4  # four toe pads + main pad = paw print


def test_motion_rules():
    css = (WEB / "app.css").read_text(encoding="utf-8")
    block = css[css.index("prefers-reduced-motion: reduce"):]
    assert ".mascot *" in block and "animation: none" in block
    for name in ("m-in", "m-sweep", "m-glow", "m-bang", "m-wag", "m-twitch", "m-trail"):
        assert f"@keyframes {name} " in css, name
    keyframes = re.findall(r"@keyframes m-[a-z]+ \{(.*?)\n?\}\n", css, re.S)
    for body in keyframes:  # only compositor-friendly properties
        props = set(re.findall(r"([a-z-]+)\s*:", body))
        assert props <= {"opacity", "transform"}, props


def test_server_serves_brand_assets(tmp_path, monkeypatch):
    monkeypatch.setenv("DDF_DATA_DIR", str(tmp_path))
    client = TestClient(create_app(Settings.from_env()))
    r = client.get("/static/manifest.webmanifest")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/manifest+json")
    assert client.get("/static/favicon.svg").headers["content-type"].startswith("image/svg+xml")
    page = client.get("/")
    assert "DDF-Paw" in page.text and "mascot-tpl" in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
