"""Path classification helpers shared by checks and threat packs."""

from __future__ import annotations

import re
from fnmatch import fnmatch

PIPELINE_GLOBS = (
    "*azure-pipelines*.yml",
    "*azure-pipelines*.yaml",
    ".azure-pipelines/*",
    ".azuredevops/*",
    ".pipelines/*",
    "pipelines/*.yml",
    "pipelines/*.yaml",
    "*.pipeline.yml",
    "*.pipeline.yaml",
    ".github/workflows/*",
    ".gitlab-ci.yml",
    "*Jenkinsfile*",
    "*bitbucket-pipelines.yml",
    "*.circleci/config.yml",
    "build/*.yml",
    "build/*.yaml",
    "ci/*.yml",
    "ci/*.yaml",
    "deploy/*.yml",
    "deploy/*.yaml",
    "templates/*.yml",
    "templates/*.yaml",
)

SCRIPT_GLOBS = (
    "*.sh", "*.bash", "*.zsh", "*.ps1", "*.psm1", "*.psd1", "*.bat", "*.cmd", "*.vbs",
    "*.py", "*.js", "*.mjs", "*.cjs", "*.ts", "*.rb", "*.pl", "*.php", "*.go", "*.cs",
    "*.yml", "*.yaml", "*.json", "*.toml", "*.xml", "*.csproj", "*.vbproj", "*.props", "*.targets",
    "*.gradle", "*.kts", "*Makefile*", "*Dockerfile*", "*.dockerfile", "*.tf", "*.hcl", "*.ini", "*.cfg",
    "*.conf", "*.env", "*.config", "*.groovy", "*Jenkinsfile*", "*.txt",
)

SECURITY_SENSITIVE_GLOBS = PIPELINE_GLOBS + (
    "*CODEOWNERS",
    ".gitattributes",
    "*/.gitattributes",
    ".gitmodules",
    "*Dockerfile*",
    "*.csproj",
    "*.props",
    "*.targets",
    "*Directory.Build.*",
    "*nuget.config",
    "*NuGet.Config",
    "*.npmrc",
    "*package.json",
    "*requirements*.txt",
    "*pyproject.toml",
    "*setup.py",
    "*pom.xml",
    "*build.gradle*",
    "*.tf",
    ".githooks/*",
    ".husky/*",
)

DOC_TEST_RE = re.compile(
    r"(^|/)(docs?|documentation|examples?|samples?|tests?|__tests__|spec|specs|fixtures?|testdata|test_data|mocks?)(/|$)"
    r"|\.(md|markdown|rst|adoc)$|(^|/)README[^/]*$|_test\.[a-z]+$|\.test\.[a-z]+$|\.spec\.[a-z]+$|(^|/)test_[^/]+$",
    re.IGNORECASE,
)

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".psd", ".pdf",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".jar", ".war", ".ear",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".msi", ".msix", ".appx", ".apk", ".ipa", ".dmg", ".iso",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".flac", ".ogg",
    ".class", ".pyc", ".pyd", ".o", ".obj", ".a", ".lib", ".pdb", ".nupkg", ".snupkg", ".whl",
    ".sqlite", ".db", ".mdb", ".accdb", ".parquet", ".avro", ".onnx", ".pt", ".h5",
}

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".msi", ".scr", ".com", ".sys", ".jar", ".bin", ".elf", ".apk"}

LOCKFILE_GLOBS = (
    "*package-lock.json", "*yarn.lock", "*pnpm-lock.yaml", "*poetry.lock", "*uv.lock", "*Pipfile.lock",
    "*Cargo.lock", "*composer.lock", "*Gemfile.lock", "*packages.lock.json", "*go.sum", "*.min.js", "*.min.css", "*.map", "*.svg",
)


def matches(path: str, globs: tuple[str, ...] | list[str]) -> bool:
    p = path.lower()
    return any(fnmatch(p, g.lower()) for g in globs)


def is_pipeline(path: str) -> bool:
    return matches(path, PIPELINE_GLOBS)


def is_security_sensitive(path: str) -> bool:
    return matches(path, SECURITY_SENSITIVE_GLOBS)


def is_doc_or_test(path: str) -> bool:
    return bool(DOC_TEST_RE.search(path))


def extension(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[-1]


def is_binary_path(path: str) -> bool:
    return extension(path) in BINARY_EXTENSIONS


def branch_kind(name: str, default_branch: str | None) -> str:
    lower = name.lower()
    if default_branch and name == default_branch:
        return "default"
    if lower in {"main", "master", "develop", "development", "dev", "trunk"}:
        return "mainline"
    for kind, prefixes in (
        ("feature", ("feature/", "features/", "feat/", "feature-", "feat-")),
        ("bugfix", ("bugfix/", "bug/", "fix/", "bugfix-", "fix-")),
        ("hotfix", ("hotfix/", "hotfix-")),
        ("release", ("release/", "releases/", "release-", "rel/")),
        ("user", ("users/", "user/", "u/", "personal/")),
        ("automation", ("dependabot/", "renovate/", "automation/", "bot/")),
    ):
        if lower.startswith(prefixes):
            return kind
    return "other"
