"""Dependency lockfile / manifest parsers (npm, yarn, pnpm, composer, go)."""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass

import yaml


@dataclass(frozen=True)
class Pkg:
    ecosystem: str  # npm | packagist | go
    name: str
    version: str  # exact version, or the declared constraint for manifests
    install_script: bool | None = None
    exact: bool = True  # False for manifest constraints


LOCK_NAMES = {
    "package-lock.json", "npm-shrinkwrap.json", ".package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.lock", "installed.json", "go.sum", "go.mod", "package.json", "composer.json",
}


def is_dependency_file(path: str) -> bool:
    name = posixpath.basename(path.replace("\\", "/")).lower()
    if name == "installed.json":
        return "vendor/composer/" in path.replace("\\", "/").lower()
    return name in LOCK_NAMES


def norm_version(v: str) -> str:
    return v.strip().lstrip("=").lstrip("v").strip()


def parse(path: str, text: str) -> list[Pkg]:
    name = posixpath.basename(path.replace("\\", "/")).lower()
    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json", ".package-lock.json"):
            return _npm_lock(text)
        if name == "yarn.lock":
            return _yarn_lock(text)
        if name == "pnpm-lock.yaml":
            return _pnpm_lock(text)
        if name in ("composer.lock", "installed.json"):
            return _composer_lock(text)
        if name == "go.sum":
            return _go_sum(text)
        if name == "go.mod":
            return _go_mod(text)
        if name == "package.json":
            return _package_json(text)
        if name == "composer.json":
            return _composer_json(text)
    except (ValueError, yaml.YAMLError, AttributeError, TypeError):
        return []
    return []


def _npm_lock(text: str) -> list[Pkg]:
    doc = json.loads(text)
    out: list[Pkg] = []
    packages = doc.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or "node_modules/" not in key:
                continue
            pname = meta.get("name") or key.rsplit("node_modules/", 1)[1]
            ver = meta.get("version")
            if pname and ver:
                out.append(Pkg("npm", pname, str(ver), bool(meta.get("hasInstallScript"))))
        return out

    def walk(deps: dict) -> None:
        for pname, meta in (deps or {}).items():
            if isinstance(meta, dict):
                if meta.get("version"):
                    out.append(Pkg("npm", pname, str(meta["version"]), None))
                walk(meta.get("dependencies") or {})

    walk(doc.get("dependencies") or {})
    return out


_YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')


def _yarn_name(spec: str) -> str:
    spec = spec.strip().strip('"').strip("'")
    if spec.startswith("@"):
        idx = spec.find("@", 1)
        return spec if idx == -1 else spec[:idx]
    return spec.split("@", 1)[0]


def _yarn_lock(text: str) -> list[Pkg]:
    out: list[Pkg] = []
    current: list[str] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace() and line.rstrip().endswith(":"):
            specs = line.rstrip()[:-1].split(",")
            current = sorted({_yarn_name(s) for s in specs if s.strip()})
            continue
        m = _YARN_VERSION.match(line)
        if m and current:
            for n in current:
                if n and n != "__metadata":
                    out.append(Pkg("npm", n, m.group(1), None))
            current = []
    return out


def _pnpm_key(key: str) -> tuple[str, str] | None:
    k = re.sub(r"\(.*$", "", key.strip().lstrip("/"))
    if not k:
        return None
    at = k.rfind("@")
    if at > 0:
        return k[:at], k[at + 1:]
    if "/" in k:  # lockfile v5: /name/1.2.3 or /@scope/name/1.2.3
        n, _, v = k.rpartition("/")
        return n, v
    return None


def _pnpm_lock(text: str) -> list[Pkg]:
    doc = yaml.safe_load(text) or {}
    out: list[Pkg] = []
    for section in ("packages", "snapshots"):
        for key, meta in (doc.get(section) or {}).items():
            parsed = _pnpm_key(str(key))
            if not parsed:
                continue
            n, v = parsed
            build = bool(meta.get("requiresBuild")) if isinstance(meta, dict) and "requiresBuild" in meta else None
            out.append(Pkg("npm", n, v, build))
    seen, uniq = set(), []
    for p in out:
        if (p.name, p.version) not in seen:
            seen.add((p.name, p.version))
            uniq.append(p)
    return uniq


def _composer_lock(text: str) -> list[Pkg]:
    doc = json.loads(text)
    rows = doc if isinstance(doc, list) else (doc.get("packages") or []) + (doc.get("packages-dev") or [])
    return [Pkg("packagist", str(p["name"]).lower(), str(p.get("version", "")), None) for p in rows if isinstance(p, dict) and p.get("name")]


def _go_sum(text: str) -> list[Pkg]:
    out, seen = [], set()
    for line in text.splitlines():
        bits = line.split()
        if len(bits) >= 2:
            ver = bits[1].removesuffix("/go.mod")
            if (bits[0], ver) not in seen:
                seen.add((bits[0], ver))
                out.append(Pkg("go", bits[0], ver, None))
    return out


def _go_mod(text: str) -> list[Pkg]:
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        bits = line.split()
        if len(bits) >= 2:
            out.append(Pkg("go", bits[0], bits[1], None))
    return out


def _package_json(text: str) -> list[Pkg]:
    doc = json.loads(text)
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for n, spec in (doc.get(section) or {}).items():
            out.append(Pkg("npm", n, str(spec), None, exact=False))
    return out


def _composer_json(text: str) -> list[Pkg]:
    doc = json.loads(text)
    out = []
    for section in ("require", "require-dev"):
        for n, spec in (doc.get(section) or {}).items():
            if "/" in n:
                out.append(Pkg("packagist", n.lower(), str(spec), None, exact=False))
    return out


def ioc_matches(pkgs: list[Pkg], ioc_packages: list[dict]) -> list[tuple[dict, Pkg, bool]]:
    """(ioc entry, package, exact_version_hit) for every package named in the IOC list."""
    hits = []
    for entry in ioc_packages:
        eco = entry["ecosystem"].lower()
        ename = entry["name"].lower()
        wanted = {norm_version(v) for v in entry.get("versions") or []}
        for p in pkgs:
            if p.ecosystem != eco or p.name.lower() != ename:
                continue
            if p.exact:
                if not wanted or norm_version(p.version) in wanted:
                    hits.append((entry, p, True))
            else:
                spec = p.version
                bare = norm_version(spec)
                exact_pin = bare in wanted and not re.search(r"[\^~<>*|x ]", spec)
                hits.append((entry, p, exact_pin))
    return hits
