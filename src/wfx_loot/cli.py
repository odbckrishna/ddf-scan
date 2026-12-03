"""wfx-loot command line.

    uv run wfx-loot scan --org my-org --since 2026-11-10
    uv run wfx-loot scan --project my-org/my-project
    uv run wfx-loot scan --repo https://dev.azure.com/my-org/my-project/_git/my-repo
    uv run wfx-loot scan --local ./my-repo=my-org/my-project/my-repo --logs cloudtrail:./ct/ --format html,json
    uv run wfx-loot checklist
    uv run wfx-loot iocs --show
    uv run wfx-loot render wfx-loot-report/wfx-loot-report.json --format html

Read-only: GET requests to Azure DevOps (dev.azure.com, auditservice.dev.azure.com) and, opt-in, the
npm registry only. Telegram and IOC hosts are never contacted and discovered secrets are never used.
Azure DevOps access uses the pipeline job token SYSTEM_ACCESSTOKEN, Microsoft Entra browser sign-in
(DDF_AZURE_CLIENT_ID), or else your Azure CLI sign-in (`az login`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from wfx_loot import __version__, outputs
from wfx_loot.checklist import HARDENING, ITEMS, MODULES
from wfx_loot.iocs import IOCError, load_iocs
from wfx_loot.models import sev_rank
from ddf_paw.azure_auth import AzureOAuthError, interactive_access_token

FORMATS = ("console", "json", "sarif", "html")
_DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


def _days(value: str) -> tuple[int, ...]:
    v = value.strip().lower()
    if "-" in v and all(p[:3] in _DAYS for p in v.split("-")):
        a, b = (_DAYS[p[:3]] for p in v.split("-"))
        return tuple(range(a, b + 1)) if a <= b else tuple(list(range(a, 7)) + list(range(0, b + 1)))
    out = []
    for p in v.split(","):
        p = p.strip()
        out.append(_DAYS[p[:3]] if p[:3] in _DAYS else int(p))
    return tuple(sorted(set(out)))


def _hours(value: str) -> tuple[int, int]:
    a, b = value.split("-", 1)
    return int(a), int(b)


def _formats(value: str) -> list[str]:
    out = [f.strip().lower() for f in value.split(",") if f.strip()]
    bad = [f for f in out if f not in FORMATS]
    if bad:
        raise argparse.ArgumentTypeError(f"unknown format(s) {', '.join(bad)}; choose from {', '.join(FORMATS)}")
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wfx-loot", allow_abbrev=False, description="Read-only detection and IOC scanner for the 'wfx' CI-secret-stealer campaign in Azure DevOps "
                                                             "(Azure Repos, Azure Pipelines, organisation audit log) and exported cloud logs.")
    p.add_argument("--version", action="version", version=f"wfx-loot {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", allow_abbrev=False, help="scan Azure DevOps repositories (organisation, project, single repos, local clones) and logs")
    t = s.add_argument_group("targets")
    t.add_argument("--org", action="append", default=[], metavar="ORG", help="Azure DevOps organisation name or https://dev.azure.com/ORG URL (repeatable)")
    t.add_argument("--project", action="append", default=[], metavar="ORG/PROJECT", help="one project of an organisation (repeatable)")
    t.add_argument("--repo", action="append", default=[], metavar="ORG/PROJECT/REPO",
                   help="single repository: org/project/repo or an Azure Repos clone URL (repeatable)")
    t.add_argument("--local", action="append", default=[], metavar="PATH[=ORG/PROJECT/REPO]", help="local clone or bare repository (repeatable)")
    t.add_argument("--match", action="append", default=[], metavar="GLOB", help="only repositories whose org/project/repo matches")
    t.add_argument("--skip", action="append", default=[], metavar="GLOB", help="skip repositories whose org/project/repo matches")
    t.add_argument("--no-forks", action="store_true", help="skip forks in organisation/project listings")
    t.add_argument("--no-disabled", action="store_true", help="skip disabled repositories in organisation/project listings")
    t.add_argument("--max-repos", type=int, metavar="N")
    w = s.add_argument_group("window")
    w.add_argument("--since", metavar="DATE", help="window start (default: campaign start from iocs.yaml, 2026-11-10)")
    w.add_argument("--until", metavar="DATE", help="window end (default: now)")
    g = s.add_argument_group("Azure DevOps")
    g.add_argument("--no-login", action="store_true", help="do not open Microsoft sign-in; use public-project access only")
    g.add_argument("--no-clone", action="store_true", help="API checks only; do not clone (git-based items become 'not checked')")
    g.add_argument("--fetch-logs", action="store_true", help="read pipeline-run logs of suspicious runs in memory (Modules 2.8/2.9/4.1/5.1)")
    g.add_argument("--no-org-checks", action="store_true", help="skip organisation service hooks and the audit log")
    g.add_argument("--max-wait", type=float, default=900, metavar="SEC", help="longest throttling pause before stopping (default 900)")
    d = s.add_argument_group("data")
    d.add_argument("--iocs", action="append", default=[], metavar="FILE", help="extra/updated IOC YAML merged over the built-in set (repeatable)")
    d.add_argument("--affected-csv", metavar="FILE", help="affected_repos.csv (Module 1.3)")
    d.add_argument("--logs", action="append", default=[], metavar="[KIND:]PATH",
                   help="log export file or directory (repeatable). KIND: cloudtrail, iam-credential-report, iam-auth-details, entra-audit, "
                        "entra-signin, entra-fic, gcp-audit, vault-audit, k8s-audit, ado-audit, egress (auto-detected when omitted)")
    d.add_argument("--agent-cidr", "--runner-cidr", dest="agent_cidr", action="append", default=[], metavar="CIDR",
                   help="your self-hosted agent / NAT egress ranges (Microsoft-hosted agents: the AzureDevOps service tag ranges)")
    d.add_argument("--asn-db", metavar="FILE", help="CIDR,ASN csv for 'new ASN' checks on token use (Module 9.8)")
    d.add_argument("--registry-lookups", action="store_true", help="opt-in npm registry metadata lookups (Module 6.4)")
    d.add_argument("--max-registry-lookups", type=int, default=300)
    h = s.add_argument_group("heuristics")
    h.add_argument("--work-hours", type=_hours, default=(7, 20), metavar="H-H", help="working hours for off-hours checks (default 7-20)")
    h.add_argument("--work-days", type=_days, default=(0, 1, 2, 3, 4), metavar="DAYS", help="working days, e.g. mon-fri (default)")
    h.add_argument("--tz-offset", type=int, default=0, metavar="MIN", help="team timezone offset from UTC in minutes")
    h.add_argument("--admin", action="append", default=[], metavar="USER",
                   help="admin accounts, as e-mail/UPN or display name (direct pushes by them are reported)")
    h.add_argument("--deep-history", action="store_true", help="scan every blob in history, not just CI/script/manifest files")
    h.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="paths to ignore (e.g. 'docs/**')")
    o = s.add_argument_group("output and run")
    o.add_argument("--out", default="wfx-loot-report", metavar="DIR", help="output directory (default ./wfx-loot-report)")
    o.add_argument("--format", type=_formats, default=list(FORMATS), metavar="LIST", help="console,json,sarif,html (default: all)")
    o.add_argument("--fail-on", choices=("critical", "high", "medium", "never"), default="high", help="exit 1 at/above this severity (default high)")
    o.add_argument("--azure-pipelines", action="store_true", default=os.environ.get("TF_BUILD", "").lower() == "true",
                   help="emit ##vso[task.logissue] issues, a run summary and the wfxLootVerdict output variable (default inside Azure Pipelines)")
    o.add_argument("--workers", type=int, default=4, help="repositories scanned in parallel (default 4)")
    o.add_argument("--resume", action="store_true", help="continue a stopped scan from the state file in --out")
    o.add_argument("--work-dir", metavar="DIR", help="where clones go (default: a temporary directory, removed afterwards)")
    o.add_argument("--keep-clones", action="store_true")
    o.add_argument("--git-timeout", type=int, default=1800, metavar="SEC")
    o.add_argument("-q", "--quiet", action="store_true", help="no progress lines")

    c = sub.add_parser("checklist", allow_abbrev=False, help="print every checklist item and hardening control")
    c.add_argument("--markdown", action="store_true")

    i = sub.add_parser("iocs", allow_abbrev=False, help="validate and summarise the IOC set")
    i.add_argument("--iocs", action="append", default=[], metavar="FILE", help="extra IOC YAML to merge and validate")
    i.add_argument("--show", action="store_true", help="print the merged IOC YAML (network IOCs stay defanged)")

    r = sub.add_parser("render", allow_abbrev=False, help="re-render a JSON report as console/sarif/html")
    r.add_argument("report", help="wfx-loot-report.json")
    r.add_argument("--format", type=_formats, default=["console"], metavar="LIST")
    r.add_argument("--out", metavar="DIR", help="directory for sarif/html (default: next to the report)")

    d = sub.add_parser("demo", allow_abbrev=False,
                       help="build synthetic sample data (a fictitious 'acme' organisation and log exports) and scan it offline")
    d.add_argument("--out", default="wfx-loot-demo", metavar="DIR",
                   help="output directory (default ./wfx-loot-demo): reports, plus the sample data in DIR/sample-data")
    d.add_argument("--format", type=_formats, default=["console", "json", "sarif", "html"], metavar="LIST")
    d.add_argument("-q", "--quiet", action="store_true", help="no progress lines")
    return p


def _pipeline_token() -> str | None:
    """Azure Pipelines exposes its scoped OAuth job token through this environment variable."""
    return os.environ.get("SYSTEM_ACCESSTOKEN", "").strip() or None


def _emit(report: dict, formats: list[str], out: Path, azure_pipelines: bool = False) -> list[Path]:
    written = []
    out.mkdir(parents=True, exist_ok=True)
    if "json" in formats:
        outputs.write_json(report, out / "wfx-loot-report.json")
        written.append(out / "wfx-loot-report.json")
    if "sarif" in formats:
        outputs.write_sarif(report, out / "wfx-loot-report.sarif")
        written.append(out / "wfx-loot-report.sarif")
    if "html" in formats:
        outputs.write_html(report, out / "wfx-loot-report.html")
        written.append(out / "wfx-loot-report.html")
    if "console" in formats:
        outputs.console(report)
    if azure_pipelines:
        summary = outputs.azure_pipelines(report, summary_path=out / "wfx-loot-summary.md")
        if summary:
            written.append(summary)
    return written


def _exit_code(report: dict, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    worst = [s for s in ("critical", "high", "medium") if report["summary"]["counts"].get(s)]
    return 1 if worst and sev_rank(worst[0]) >= sev_rank(fail_on) else 0


def cmd_scan(args: argparse.Namespace) -> int:
    from wfx_loot.scan import ScanConfig, parse_day, run_scan  # heavy imports only for scans
    from datetime import datetime, timezone

    try:
        iocs = load_iocs(args.iocs)
    except (IOCError, OSError, yaml.YAMLError) as exc:
        print(f"wfx-loot: IOC file error: {exc}", file=sys.stderr)
        return 2
    try:
        since = parse_day(args.since) if args.since else iocs.window_start
        until = parse_day(args.until, end=True) if args.until else datetime.now(timezone.utc)
    except ValueError as exc:
        print(f"wfx-loot: {exc}", file=sys.stderr)
        return 2
    if until < since:
        print("wfx-loot: --until is before --since", file=sys.stderr)
        return 2
    if not (args.org or args.project or args.repo or args.local or args.logs):
        print("wfx-loot: nothing to scan - give --org, --project, --repo, --local or --logs", file=sys.stderr)
        return 2
    token = _pipeline_token()
    bearer = bool(token)
    if (args.org or args.project or args.repo) and not token and not args.no_login and os.environ.get("TF_BUILD", "").lower() != "true":
        client_id = os.environ.get("DDF_AZURE_CLIENT_ID", "").strip()
        tenant = os.environ.get("DDF_AZURE_TENANT_ID", "organizations").strip() or "organizations"
        if not client_id:  # your own terminal: your Azure CLI sign-in (`az login`)
            from ddf_paw.azure_cli import AzureCliCredential, AzureCliError

            try:
                token = AzureCliCredential(tenant).token()
                bearer = True
            except AzureCliError as exc:
                print(f"wfx-loot: {exc} Or set DDF_AZURE_CLIENT_ID for Microsoft Entra sign-in, or use --no-login for "
                      "public projects.", file=sys.stderr)
                return 2
        else:
            try:
                token = interactive_access_token(client_id, tenant)
                bearer = True
            except (AzureOAuthError, ValueError) as exc:
                print(f"wfx-loot: Microsoft sign-in failed: {exc}", file=sys.stderr)
                return 2
    if (args.org or args.project or args.repo) and not token:
        print("wfx-loot: no Azure DevOps sign-in - unauthenticated requests only read public projects", file=sys.stderr)
    progress = (lambda m: None) if args.quiet else (lambda m: print(f"wfx-loot: {outputs.neutralise(m)}", file=sys.stderr, flush=True))
    cfg = ScanConfig(
        since=since, until=until, out_dir=Path(args.out), orgs=args.org, projects=args.project, repos=args.repo, locals=args.local,
        token=token, bearer=bearer, workers=args.workers, include_forks=not args.no_forks, include_disabled=not args.no_disabled,
        match=args.match, skip=args.skip, max_repos=args.max_repos, no_clone=args.no_clone, deep_history=args.deep_history,
        fetch_logs=args.fetch_logs, registry_lookups=args.registry_lookups, max_registry_lookups=args.max_registry_lookups,
        affected_csv=args.affected_csv, ioc_files=args.iocs, log_paths=args.logs, agent_cidrs=args.agent_cidr,
        asn_db=args.asn_db, exclude=args.exclude,
        work_hours=args.work_hours, work_days=args.work_days, tz_offset_minutes=args.tz_offset, admins={a.lower() for a in args.admin},
        org_checks=not args.no_org_checks, resume=args.resume, keep_clones=args.keep_clones, work_dir=args.work_dir,
        git_timeout=args.git_timeout, max_wait=args.max_wait,
    )
    try:
        report = run_scan(cfg, progress)
    except KeyboardInterrupt:
        print("wfx-loot: interrupted - finished repositories are saved; rerun with --resume", file=sys.stderr)
        return 130
    written = _emit(report, args.format, Path(args.out), args.azure_pipelines)
    for path in written:
        progress(f"wrote {path}")
    return _exit_code(report, args.fail_on)


def cmd_demo(args: argparse.Namespace) -> int:
    """Synthetic sample data scanned with the simulated Azure DevOps API: no network, no token, nothing cloned."""
    from wfx_loot.demo import run_demo

    out = Path(args.out)
    progress = (lambda m: None) if args.quiet else (lambda m: print(f"wfx-loot: {outputs.neutralise(m)}", file=sys.stderr, flush=True))
    progress(f"building the fictitious 'acme' organisation in {out / 'sample-data'} (synthetic data, no network)")
    try:
        report = run_demo(out, progress)
    except FileExistsError as exc:
        print(f"wfx-loot: {exc}", file=sys.stderr)
        return 2
    for path in _emit(report, args.format, out):
        progress(f"wrote {path}")
    progress("demo only: every repository, identity, token and log line in this report is fictitious")
    return 0


def cmd_checklist(args: argparse.Namespace) -> int:
    if args.markdown:
        print("| Item | Module | Check | Scope | Needs |\n|---|---|---|---|---|")
        for it in ITEMS:
            print(f"| {it.id} | {MODULES[it.module]} | **{it.title}** - {it.description} | {it.scope} | {it.needs} |")
        print("\n| Control | Hardening |\n|---|---|")
        for h in HARDENING:
            print(f"| {h.id} | **{h.title}** - {h.description} |")
        return 0
    current = None
    for it in ITEMS:
        if it.module != current:
            current = it.module
            print(f"\nModule {it.module}: {MODULES[it.module]}")
        print(f"  {it.id:<6} {it.title}{'  [environment]' if it.scope == 'env' else ''}")
    print("\nHardening")
    for h in HARDENING:
        print(f"  {h.id:<6} {h.title}")
    return 0


def cmd_iocs(args: argparse.Namespace) -> int:
    try:
        iocs = load_iocs(args.iocs)
    except (IOCError, OSError, yaml.YAMLError) as exc:
        print(f"wfx-loot: IOC error: {exc}", file=sys.stderr)
        return 2
    if args.show:
        print(yaml.safe_dump(iocs.raw, sort_keys=False, allow_unicode=True))
        return 0
    print(f"IOC set {iocs.version} (sha256 {iocs.digest}) - window from {iocs.window_start.date()}, "
          f"exact indicators from {iocs.campaign_start.date()} (precursor wave)")
    rows = [
        ("affected repositories", len(iocs.affected_repos)), ("campaign accounts", len(iocs.affected_owners)),
        ("payload commits", len(iocs.payload_commits)), ("PR titles / bodies", len(iocs.pr_titles) + len(iocs.pr_bodies)),
        ("probe files / blobs", len(iocs.probe_files) + len(iocs.probe_blobs)), ("branch patterns", len(iocs.branch_res)),
        ("commit messages", len(iocs.commit_messages)), ("step / pipeline names", len(iocs.step_names) + len(iocs.step_name_res) + len(iocs.pipeline_name_res)),
        ("file name patterns", len(iocs.file_name_res)), ("file hashes", len(iocs.sha256s)), ("build ids", len(iocs.build_ids)),
        ("payload strings", len(iocs.strings) + len(iocs.string_res)), ("run-log markers", len(iocs.log_markers)),
        ("network endpoints", len(iocs.endpoints)), ("Telegram networks", len(iocs.tg_networks)),
        ("campaign Telegram bots", len(iocs.tg_campaign_bot_ids)), ("packages", len(iocs.packages)),
        ("payload versions", len(iocs.versions)),
    ]
    for name, n in rows:
        print(f"  {name:<24} {n}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    src = Path(args.report)
    try:
        report = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"wfx-loot: cannot read {src}: {exc}", file=sys.stderr)
        return 2
    if report.get("schema") != "wfx-loot/report-1":
        print("wfx-loot: not a wfx-loot report", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else src.parent
    for path in _emit(report, [f for f in args.format if f != "json"], out):
        print(f"wfx-loot: wrote {path}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    return {"scan": cmd_scan, "demo": cmd_demo, "checklist": cmd_checklist, "iocs": cmd_iocs, "render": cmd_render}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
