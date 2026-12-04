"""Command line entry point: `uv run ddf-paw [serve|scan|demo|checks]`."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import uuid
from pathlib import Path

from ddf_paw import __version__
from ddf_paw.azure_auth import AzureOAuthError, interactive_access_token
from ddf_paw.config import Settings
from ddf_paw.models import SEVERITY_ORDER, Severity, sev_rank

_SEV_ICON = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED ]", "low": "[LOW ]", "info": "[INFO]"}
_STATUS = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "na": "N/A "}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ddf-paw", description="DDF-Paw - Azure Repos and GitHub security scanner (local analysis, no LLM calls).")
    parser.add_argument("--version", action="version", version=f"ddf-paw {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_serve = sub.add_parser("serve", help="Run the web application (default).")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--azure-cli", action="store_true",
                         help="Use your Azure CLI sign-in (`az login`) for Azure DevOps: single sign-on without a PAT or an "
                              "app registration (DDF_AZURE_CLI=1). Listens on 127.0.0.1 unless --host or DDF_HOST says otherwise.")
    p_serve.add_argument("--github-cli", action="store_true",
                         help="Use your GitHub CLI sign-in (`gh auth login`) for GitHub: single sign-on without a PAT or an OAuth app "
                              "(DDF_GITHUB_CLI=1). Listens on 127.0.0.1 unless --host or DDF_HOST says otherwise.")
    p_serve.add_argument("--allow-local", action="store_true",
                         help="Enable the home screen's 'Local folder' option (DDF_ALLOW_LOCAL=1). Listens on 127.0.0.1 "
                              "unless --host or DDF_HOST says otherwise.")

    p_scan = sub.add_parser("scan", help="Scan a repository from the command line.")
    p_scan.add_argument("url")
    p_scan.add_argument("--json", dest="json_out", help="Write the full report to this file.")
    p_scan.add_argument("--fail-on", choices=[s.value for s in SEVERITY_ORDER], default=None,
                        help="Exit with code 2 if any finding is at or above this severity (CI gate).")
    p_scan.add_argument("--no-login", action="store_true",
                        help="do not sign in to Azure DevOps or GitHub; public repositories only (GitHub: no pull request data)")
    p_scan.add_argument("--since", metavar="YYYY-MM-DD",
                        help="Date-range scan (faster): only activity from this date onwards. Default: deep scan of the whole history.")
    p_scan.add_argument("--until", metavar="YYYY-MM-DD", help="End of the date range (default: now). Needs --since.")

    p_demo = sub.add_parser(
        "demo",
        help="Scan a fictitious Azure DevOps organization (synthetic repositories with planted anomalies) "
             "and store a consolidated report.",
    )
    p_demo.add_argument("--serve", action="store_true",
                        help="Start the web application afterwards, with the demo organization in the browser (DDF_DEMO=1).")
    p_demo.add_argument("--platform", choices=["azure", "github"], default="azure",
                        help="Which simulated platform to scan: Azure DevOps (default) or GitHub.")

    sub.add_parser("checks", help="List every validation and threat pack.")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()

    if args.cmd in (None, "serve"):
        host = getattr(args, "host", None)
        if getattr(args, "allow_local", False):
            settings.allow_local = True
        if getattr(args, "azure_cli", False):
            settings.azure_cli = True
        if getattr(args, "github_cli", False):
            settings.github_cli = True
        personal = getattr(args, "allow_local", False) or getattr(args, "azure_cli", False) or getattr(args, "github_cli", False)
        if personal and host is None and not os.environ.get("DDF_HOST", "").strip():
            host = "127.0.0.1"  # your folders or your Azure DevOps / GitHub identity: only this computer can connect
        return _serve(settings, host, getattr(args, "port", None))
    if args.cmd == "scan":
        settings.allow_local = True  # the command line already runs as the folder's user
        try:
            window = _window(args.since, args.until)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return _scan(settings, args.url, args.json_out, args.fail_on, args.no_login, window)
    if args.cmd == "demo":
        code = _demo(settings, args.platform)
        if code == 0 and args.serve:
            settings.demo = True
            return _serve(settings, None, None)
        return code
    if args.cmd == "checks":
        return _checks(settings)
    parser.print_help()
    return 1


def _serve(settings: Settings, host: str | None, port: int | None) -> int:
    import uvicorn

    from ddf_paw.server import create_app

    app = create_app(settings)
    host = host or settings.host
    port = port or settings.port
    settings.port = port
    shown = "localhost" if host in ("0.0.0.0", "::") else host
    print(f"\n  DDF-Paw {__version__}  ->  http://{shown}:{port}\n  Microsoft Entra SSO configured: {'yes' if settings.azure_client_id else 'no'}")
    if settings.azure_cli:
        from ddf_paw.azure_cli import AzureCliCredential

        status = AzureCliCredential(settings.azure_tenant_id).status()
        print(f"  Azure DevOps via Azure CLI: {('signed in as ' + (status['account'] or 'your account')) if status['signed_in'] else status['error']}")
        if host not in ("127.0.0.1", "::1", "localhost") and not settings.basic_auth:
            print("  WARNING: listening on all interfaces without DDF_BASIC_AUTH - anyone who can reach this port acts as your "
                  "Azure DevOps account. Use --host 127.0.0.1 or DDF_BASIC_AUTH.")
    elif not settings.azure_client_id:
        print("  Azure DevOps: not connected (run `az login`, then start with --azure-cli)")
    if settings.github_cli:
        from ddf_paw.github_auth import GitHubCliCredential

        status = GitHubCliCredential().status()
        print(f"  GitHub via GitHub CLI: {('signed in as ' + (status['account'] or 'your account')) if status['signed_in'] else status['error']}")
        if host not in ("127.0.0.1", "::1", "localhost") and not settings.basic_auth:
            print("  WARNING: listening on all interfaces without DDF_BASIC_AUTH - anyone who can reach this port acts as your "
                  "GitHub account. Use --host 127.0.0.1 or DDF_BASIC_AUTH.")
    elif settings.github_client_id:
        print("  GitHub: Sign in with GitHub in the browser (DDF_GITHUB_CLIENT_ID)")
    else:
        print("  GitHub: not connected (run `gh auth login`, then start with --github-cli)")
    if settings.allow_local:
        roots = ", ".join(str(r) for r in settings.local_roots) or "any folder this account can read"
        print(f"  Local folder scanning: on ({roots})")
        if host not in ("127.0.0.1", "::1", "localhost") and not settings.basic_auth:
            print("  WARNING: listening on all interfaces without DDF_BASIC_AUTH - anyone who can reach this port can scan "
                  "folders on this machine. Use --host 127.0.0.1, DDF_LOCAL_ROOTS or DDF_BASIC_AUTH.")
    else:
        print("  Local folder scanning: off (start with --allow-local to enable)")
    print()
    uvicorn.run(app, host=host, port=port, log_level="info", server_header=False, proxy_headers=True)
    return 0


def _print_report(report: dict) -> None:
    repo = report["repo"]
    print(f"\n{repo['display_name']}  ({repo['provider']}, default branch: {repo.get('default_branch')})")
    print(f"Posture score {report['score']}/100  grade {report['grade']}  -  " + ", ".join(f"{k}: {v}" for k, v in report["totals"].items()))
    for gap in report.get("gaps", []):
        print(f"  ! {gap}")
    print()
    for item in report["checklist"]:
        print(f"  {_STATUS[item['status']]}  {item['id']:<8} {item['title'][:58]:<58}  {item['summary'][:90]}")
    by_id = {f["id"]: f for f in report["findings"]}
    if report["top_anomalies"]:
        print("\nTop anomalies:")
        for fid in report["top_anomalies"]:
            f = by_id[fid]
            print(f"  {_SEV_ICON[f['severity']]} {f['title'][:100]}")
    print()


def _window(since: str | None, until: str | None):
    """--since/--until as local calendar days: from the start of `since` to the end of `until` (or now)."""
    from datetime import datetime, timedelta

    from ddf_paw.models import ScanWindow

    if since is None:
        if until is not None:
            raise ValueError("--until needs --since")
        return None

    def day(value: str, flag: str) -> datetime:
        try:
            return datetime.strptime(value, "%Y-%m-%d").astimezone()  # local midnight
        except ValueError:
            raise ValueError(f"{flag} must be a date like 2026-11-01") from None

    start, now = day(since, "--since"), datetime.now().astimezone()
    if start > now:
        raise ValueError("--since is in the future")
    end = day(until, "--until") + timedelta(days=1) - timedelta(microseconds=1) if until else None
    if end is None or end >= now:
        return ScanWindow(start, now, True)
    return ScanWindow(start, end, False)


def _scan(settings: Settings, url: str, json_out: str | None, fail_on: str | None, no_login: bool = False,
          window=None) -> int:
    from ddf_paw.engine import run_scan
    from ddf_paw.repo_url import RepoUrlError, parse_repo_url

    def progress(stage: str, pct: float, msg: str) -> None:
        print(f"\r  [{pct * 100:5.1f}%] {msg[:90]:<90}", end="", file=sys.stderr, flush=True)

    try:
        ref = parse_repo_url(url, settings)
        if ref.provider == "github" and not no_login:
            settings.github_token = _github_token(settings)
            if settings.github_token is None:
                return 1
        if ref.provider == "azure":
            token = os.environ.get("SYSTEM_ACCESSTOKEN", "").strip()
            if token:
                settings.azure_token = token
            elif not no_login and os.environ.get("TF_BUILD", "").lower() != "true":
                if settings.azure_client_id:
                    settings.azure_token = interactive_access_token(settings.azure_client_id, settings.azure_tenant_id)
                else:  # your own terminal: your Azure CLI sign-in
                    from ddf_paw.azure_cli import AzureCliCredential, AzureCliError

                    try:
                        settings.azure_token = AzureCliCredential(settings.azure_tenant_id).token()
                    except AzureCliError as exc:
                        print(f"error: {exc} (Or set DDF_AZURE_CLIENT_ID for Microsoft sign-in, or use --no-login for public projects.)",
                              file=sys.stderr)
                        return 1
        report = run_scan(url, settings, progress=progress, window=window)
    except RepoUrlError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (AzureOAuthError, ValueError) as exc:
        print(f"Microsoft sign-in failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"\nscan failed: {exc}", file=sys.stderr)
        return 1
    print(file=sys.stderr)
    _print_report(report)
    if json_out:
        Path(json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Report written to {json_out}")
    if fail_on:
        threshold = sev_rank(Severity(fail_on))
        if any(sev_rank(Severity(f["severity"])) >= threshold for f in report["findings"]):
            return 2
    return 0


def _github_token(settings: Settings) -> str | None:
    """GITHUB_TOKEN / GH_TOKEN (CI), else the GitHub CLI's sign-in, else Sign in with GitHub (device flow) when
    DDF_GITHUB_CLIENT_ID is set. Prints the reason and returns None when none is available."""
    from ddf_paw.github_auth import GitHubAuthError, GitHubCliCredential, device_flow_token

    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        token = os.environ.get(name, "").strip()
        if token:
            return token
    try:
        return GitHubCliCredential().token()
    except GitHubAuthError as exc:
        cli_error = str(exc)
    if settings.github_client_id:
        def announce(code: str, uri: str) -> None:
            print(f"Sign in with GitHub: open {uri} and enter the code {code}", file=sys.stderr, flush=True)

        try:
            return device_flow_token(settings.github_client_id, settings.github_scopes, announce)
        except GitHubAuthError as exc:
            print(f"GitHub sign-in failed: {exc}", file=sys.stderr)
            return None
    print(f"error: {cli_error} (Or set GITHUB_TOKEN, or use --no-login for public repositories without pull request data.)",
          file=sys.stderr)
    return None


def _demo(settings: Settings, platform: str = "azure") -> int:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from ddf_paw.azure import repo_url_for
    from ddf_paw.demo import DEMO_CATALOG, DEMO_ORG, build_demo, cleanup_demo
    from ddf_paw.repo_url import github_url_for
    from ddf_paw.engine import run_scan
    from ddf_paw.registry import load_all
    from ddf_paw.store import Store

    load_all()
    targets = [(e["project"], name) for e in DEMO_CATALOG for name, profile in e["repos"] if profile]
    where = "GitHub" if platform == "github" else "Azure DevOps"
    print(f"Scanning the fictitious '{DEMO_ORG}' organization on {where}: {len(targets)} synthetic repositories ...", file=sys.stderr)
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.db_path)
    batch_id = uuid.uuid4().hex[:12]
    scan_ids = [uuid.uuid4().hex[:12] for _ in targets]
    for sid, (project, name) in zip(scan_ids, targets):
        if platform == "github":
            store.create(sid, github_url_for(DEMO_ORG, name), f"{DEMO_ORG}/{name}", "github", batch_id=batch_id)
        else:
            store.create(sid, repo_url_for(DEMO_ORG, project, name), f"{DEMO_ORG}/{project}/{name}", "azure", batch_id=batch_id)
    label = " on GitHub" if platform == "github" else ""
    store.create_batch(batch_id, f"{DEMO_ORG}{label} - demo portfolio ({len(targets)} repositories)", DEMO_ORG, scan_ids)

    def one(sid: str, project: str, name: str) -> tuple[str, dict | None, str | None]:
        path = None
        try:
            ref, client, path = build_demo(settings.work_dir, repo=name, project=project, platform=platform)
            api = {"github_client": client} if platform == "github" else {"azure_client": client}
            report = run_scan(ref, settings, scan_id=sid, progress=lambda st, p, m: store.progress(sid, st, p, m), **api)
            report["repo"]["provider"] = platform
            report["repo"]["demo"] = True
            store.finish(sid, report)
            return name, report, None
        except Exception as exc:  # keep the other repositories going
            store.fail(sid, str(exc) or exc.__class__.__name__)
            return name, None, str(exc)
        finally:
            if path is not None:
                cleanup_demo(path)

    failed = 0
    with ThreadPoolExecutor(max_workers=min(len(targets), max(3, settings.workers))) as pool:
        futures = [pool.submit(one, sid, project, name) for sid, (project, name) in zip(scan_ids, targets)]
        for fut in as_completed(futures):
            name, report, error = fut.result()
            if report is None:
                failed += 1
                print(f"  {name:<18} failed: {error}", file=sys.stderr)
                continue
            t = report["totals"]
            print(f"  {name:<18} {report['score']:>3}/100  {report['grade']}   critical {t['critical']:>2}  high {t['high']:>2}  "
                  f"medium {t['medium']:>2}  low {t['low']:>2}", file=sys.stderr)
    print()
    print(f"Consolidated report {batch_id}: http://localhost:{settings.port}/#/batch/{batch_id}")
    return 1 if failed == len(targets) else 0


def _checks(settings: Settings) -> int:
    from ddf_paw.registry import CHECKS, THREAT_PACKS, load_all

    load_all()
    enabled = set(settings.enabled_threat_packs)
    for spec in sorted(CHECKS.values(), key=lambda s: s.order):
        tag = f" [{THREAT_PACKS[spec.threat].name}{'' if spec.threat in enabled else ', disabled'}]" if spec.threat else ""
        print(f"{spec.id:<8} {spec.severity.value:<8} {spec.category:<18} {spec.title}{tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
