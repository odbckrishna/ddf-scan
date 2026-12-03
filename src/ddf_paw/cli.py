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
    parser = argparse.ArgumentParser(prog="ddf-paw", description="DDF-Paw - Azure Repos security scanner (local analysis, no LLM calls).")
    parser.add_argument("--version", action="version", version=f"ddf-paw {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_serve = sub.add_parser("serve", help="Run the web application (default).")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)

    p_scan = sub.add_parser("scan", help="Scan a repository from the command line.")
    p_scan.add_argument("url")
    p_scan.add_argument("--json", dest="json_out", help="Write the full report to this file.")
    p_scan.add_argument("--fail-on", choices=[s.value for s in SEVERITY_ORDER], default=None,
                        help="Exit with code 2 if any finding is at or above this severity (CI gate).")
    p_scan.add_argument("--no-login", action="store_true", help="do not open Microsoft sign-in; use public-project access only")

    p_demo = sub.add_parser(
        "demo",
        help="Scan a fictitious Azure DevOps organization (synthetic repositories with planted anomalies) "
             "and store a consolidated report.",
    )
    p_demo.add_argument("--serve", action="store_true",
                        help="Start the web application afterwards, with the demo organization in the browser (DDF_DEMO=1).")

    sub.add_parser("checks", help="List every validation and threat pack.")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()

    if args.cmd in (None, "serve"):
        return _serve(settings, getattr(args, "host", None), getattr(args, "port", None))
    if args.cmd == "scan":
        return _scan(settings, args.url, args.json_out, args.fail_on, args.no_login)
    if args.cmd == "demo":
        code = _demo(settings)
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
    print(f"\n  DDF-Paw {__version__}  ->  http://{shown}:{port}\n  Microsoft Entra SSO configured: {'yes' if settings.azure_client_id else 'no'}\n")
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


def _scan(settings: Settings, url: str, json_out: str | None, fail_on: str | None, no_login: bool = False) -> int:
    from ddf_paw.engine import run_scan
    from ddf_paw.repo_url import RepoUrlError, parse_repo_url

    def progress(stage: str, pct: float, msg: str) -> None:
        print(f"\r  [{pct * 100:5.1f}%] {msg[:90]:<90}", end="", file=sys.stderr, flush=True)

    try:
        ref = parse_repo_url(url, settings)
        if ref.provider == "azure":
            token = os.environ.get("SYSTEM_ACCESSTOKEN", "").strip()
            if token:
                settings.azure_token = token
            elif not no_login and os.environ.get("TF_BUILD", "").lower() != "true":
                if not settings.azure_client_id:
                    print("error: set DDF_AZURE_CLIENT_ID for Microsoft Entra sign-in, or use --no-login for public projects",
                          file=sys.stderr)
                    return 1
                settings.azure_token = interactive_access_token(settings.azure_client_id, settings.azure_tenant_id)
        report = run_scan(url, settings, progress=progress)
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


def _demo(settings: Settings) -> int:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from ddf_paw.azure import repo_url_for
    from ddf_paw.demo import DEMO_CATALOG, DEMO_ORG, build_demo, cleanup_demo
    from ddf_paw.engine import run_scan
    from ddf_paw.registry import load_all
    from ddf_paw.store import Store

    load_all()
    targets = [(e["project"], name) for e in DEMO_CATALOG for name, profile in e["repos"] if profile]
    print(f"Scanning the fictitious '{DEMO_ORG}' organization: {len(targets)} synthetic repositories ...", file=sys.stderr)
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.db_path)
    batch_id = uuid.uuid4().hex[:12]
    scan_ids = [uuid.uuid4().hex[:12] for _ in targets]
    for sid, (project, name) in zip(scan_ids, targets):
        store.create(sid, repo_url_for(DEMO_ORG, project, name), f"{DEMO_ORG}/{project}/{name}", "azure", batch_id=batch_id)
    store.create_batch(batch_id, f"{DEMO_ORG} - demo portfolio ({len(targets)} repositories)", DEMO_ORG, scan_ids)

    def one(sid: str, project: str, name: str) -> tuple[str, dict | None, str | None]:
        path = None
        try:
            ref, client, path = build_demo(settings.work_dir, repo=name, project=project)
            report = run_scan(ref, settings, azure_client=client, scan_id=sid,
                              progress=lambda st, p, m: store.progress(sid, st, p, m))
            report["repo"]["provider"] = "azure"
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
