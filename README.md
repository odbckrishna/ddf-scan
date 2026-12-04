# DDF-Paw

*Sniffing out anomalies in your data.*

## Problem statement

**Scan Azure DevOps and GitHub for WFX Loot threats.** The "wfx" CI secret-stealer campaign (precursor wave from 24 Oct 2026, main wave from 10 Nov 2026, first seen in GitHub Actions) plants payload code in repositories and pipelines, runs it with the pipeline's secrets and sends the loot out through HTTP servers, Telegram, pipeline artifacts, caches and run summaries. It then hides its tracks with throwaway branches, probe pull requests, commits reverted within seconds and deleted runs. Teams need to know, for each repository, whether they were hit, which secrets were exposed and which accounts to treat as compromised, without running anything risky and without sending their code to a third party.

## Summary

DDF-Paw scans your Azure Repos and GitHub repositories for WFX Loot threats. It reads every branch, tag, commit and file version (deleted ones included), every pull request with its description and comments, the push log (GitHub: the activity log), branch policies (GitHub: branch protection and rulesets) and the audit log, and matches them against the campaign's indicators: payload files and strings, C2 and Telegram channels, campaign branch names, probe pull requests, commit messages and watch-list words such as `nnps`. General secret, code and review-hygiene checks run alongside. The result is a scored report, per repository or across many, that shows where the campaign touched, who was involved and what to rotate. DDF-Paw is read-only and runs on your machine with no AI calls; the bundled `wfx-loot` command extends the hunt to pipeline runs, logs, artifacts and cloud persistence.

In five points, DDF-Paw:

1. **Scans the way you work, on Azure DevOps or GitHub.** Pick the platform on the home screen, then browse your organization, paste a repository URL or give a local folder. Scan one repository or many at once, either as a deep scan of the whole history or as a faster date-range scan.
2. **Reconstructs what happened in each repository.** It reads every branch and tag (deleted ones too), every pull request, the push log, branch policies and the audit log. That catches bypassed or self-approved reviews, force pushes, direct commits and tampered tags.
3. **Searches every version of every file.** It looks for secrets such as cloud keys, tokens and private keys (never stored, only redacted), exfiltration code, reverse shells, miners, obfuscated payloads and supply-chain traps, including in files deleted long ago.
4. **Hunts the "wfx" CI secret-stealer campaign.** It finds payload files and strings, C2 and Telegram channels, campaign branch names, probe pull requests, PR comments, commit messages and watch-list words such as `nnps`. The bundled `wfx-loot` command adds pipeline runs, artifacts, logs and cloud persistence.
5. **Gives you a scored report to review and share.** You get a grade, charts and top anomalies, a checklist where reviewers mark each result **Right ✓** or **Wrong ✗**, a consolidated report across repositories, CSV and JSON exports, and a pass/fail gate for pipelines.

Everything runs locally, with no AI or LLM calls, and nothing in your repositories, Azure DevOps or GitHub is changed. Network traffic goes only to the platform you scan: Microsoft Entra sign-in and Azure DevOps, or GitHub (github.com and api.github.com).

**Jump to:** [Problem statement](#problem-statement) · [Summary](#summary) · [Quick start](#quick-start) · [GitHub](#connecting-to-github) · [All checks](#all-checks) · [wfx-loot](#wfx-loot-campaign-scanner-for-azure-devops) · [FAQ](#faq) · [Configuration](#configuration)

---

## Quick start

```bash
uv run ddf-paw                 # web UI on http://localhost:8080
uv run ddf-paw serve --allow-local   # also scan folders on this computer (listens on 127.0.0.1 only)
uv run ddf-paw demo --serve    # optional: scan a fictitious organization (5 synthetic repos), then open the UI with it browsable
uv run ddf-paw demo --platform github --serve   # the same demo as a GitHub organization
```

The home screen has a **Platform** dropdown: **Azure DevOps** or **GitHub**. Both run the same 51 checks on the same kind of report; the dropdown chooses which service DDF-Paw browses and signs in to. A pasted URL is recognized either way.

### Connecting to Azure DevOps

Being signed in to dev.azure.com in your browser is not enough: DDF-Paw is a different site and cannot use that session. Without a sign-in of its own it sees public projects only. There are two ways to sign in, and neither uses a PAT.

**On your own computer: your Azure CLI sign-in (no setup).**

```bash
az login                              # once; opens the browser - pick the account you use for Azure DevOps
uv run ddf-paw serve --azure-cli      # add --allow-local for local folders too
```

The top bar shows *Azure DevOps · you@company.com* when it works. DDF-Paw asks the Azure CLI for a short-lived Azure DevOps token when it needs one and keeps it in memory only. Every request then acts as you, so `--azure-cli` listens on `127.0.0.1` only (`DDF_AZURE_CLI=1` turns it on without the switch). If `az login` reports no subscriptions, use `az login --allow-no-subscriptions`. When `DDF_AZURE_CLIENT_ID` is not set, `ddf-paw scan` and `wfx-loot scan` also use your Azure CLI sign-in.

**For a shared server: Microsoft sign-in in the browser.** Each user signs in with their own account. Configure a Microsoft Entra application, then sign in from the browser to unlock the Azure DevOps API checks:

```bash
export DDF_AZURE_CLIENT_ID=<application-client-id>
export DDF_AZURE_TENANT_ID=<tenant-id>  # optional; defaults to organizations
uv run ddf-paw
```

In Windows PowerShell, use `$env:DDF_AZURE_CLIENT_ID = "<application-client-id>"` and optionally `$env:DDF_AZURE_TENANT_ID = "<tenant-id>"`. Use your tenant ID for a single-tenant app; the default `organizations` authority is for work/school accounts across tenants.

Register the app as a public client and add the **Azure DevOps / user_impersonation** delegated permission. Configure these redirect URIs in the app registration:

* **Single-page application:** `http://localhost:8080/` for the DDF-Paw web UI. For another host or port, set `DDF_AZURE_REDIRECT_URI` to the registered root URI.
* **Mobile and desktop applications:** `http://localhost` for the command-line sign-in callback.

Azure DevOps enforces the signed-in user's existing organization and project permissions. Both clients use authorization-code flow with PKCE. The web UI redeems the code in the browser and keeps access and refresh tokens in memory only; each API request forwards its access token to DDF-Paw, which does not persist it. The CLI opens the system browser and receives the callback on localhost. Use `--no-login` for public-project-only scans. In Azure Pipelines, the scoped `SYSTEM_ACCESSTOKEN` job token is used instead of interactive sign-in.

For remote deployments, serve the UI over HTTPS and register that HTTPS callback URI; the default HTTP callback is intended for local use only.

### Connecting to GitHub

Without a sign-in, DDF-Paw clones public GitHub repositories and runs the *Git* checks, but GitHub's GraphQL API (pull requests, reviews and comments) needs one. Choose **GitHub** in the Platform dropdown, then sign in one of these ways. None of them needs a personal access token.

**On your own computer: your GitHub CLI sign-in (no setup).**

```bash
gh auth login                          # once; opens the browser - two-factor and SAML single sign-on included
uv run ddf-paw serve --github-cli      # combine with --azure-cli and --allow-local as needed
```

The top bar shows *GitHub · your-login* when it works. DDF-Paw asks `gh auth token` for the token when it needs one, keeps it in memory only and asks again every 10 minutes, so `gh auth logout` takes effect. Every request acts as you, so `--github-cli` listens on `127.0.0.1` only (`DDF_GITHUB_CLI=1` turns it on without the switch).

**For a shared server: Sign in with GitHub in the browser.** Each user signs in with their own GitHub account through the OAuth device flow:

1. Create an OAuth app (GitHub → Settings → Developer settings → OAuth Apps; for an organization, under the organization's settings). Any homepage and callback URL will do; the device flow does not use the callback.
2. Tick **Enable Device Flow**. No client secret is needed.
3. Start DDF-Paw with `DDF_GITHUB_CLIENT_ID=<client id>`.

**Sign in with GitHub** shows a code and opens github.com/login/device, where you enter it. The token goes back to your browser tab, which keeps it in memory only and sends it with its own requests, like the Microsoft sign-in. Default scopes are `repo read:org` (`DDF_GITHUB_SCOPES`). Add `read:audit_log` if you want the audit-log checks; that also needs an organization owner on GitHub Enterprise Cloud.

**Command line and CI.** `ddf-paw scan https://github.com/{owner}/{repo}` uses `GITHUB_TOKEN` or `GH_TOKEN` if set (in GitHub Actions, the job's `GITHUB_TOKEN` with `contents: read` and `pull-requests: read`), else the GitHub CLI's sign-in, else Sign in with GitHub when `DDF_GITHUB_CLIENT_ID` is set. Use `--no-login` for git-only scans of public repositories.

If an organization enforces SAML single sign-on, authorize your sign-in for it (GitHub tells you the address, and DDF-Paw repeats it). Each platform's token goes only to that platform: an Azure DevOps token is never sent to GitHub, and the reverse.

**How GitHub data feeds the checks.** The same checks run on both platforms; GitHub's data is translated into the same model:

| Checks | Azure DevOps source | GitHub source |
|---|---|---|
| PR-001 to PR-009, BR-010 | Pull requests, reviewer votes | Pull requests (GraphQL). A reviewer's latest decisive review counts: *Approved* = approve, *Changes requested* = reject. Requested reviewers and teams are listed with no vote |
| PR-002 | "Override branch policies" on completion | `protected_branch.policy_override` in the organization audit log at merge time (N/A without the audit log) |
| BR-002 to BR-005, WFX-011, WFX-014 | Push log | Repository activity log: branch creations and deletions, pushes, force pushes, merges |
| PU-001 | Merge commits of completed PRs | Merge commits, plus the commits GitHub created for squash and rebase merges |
| PO-001 to PO-006 | Branch policies | Branch protection (needs admin rights to read) and rulesets: required reviews, last-push approval, stale-review dismissal, required status checks, conversation resolution, signed commits |
| AU-001 | Project audit log | Organization audit log, filtered to the repository (GitHub Enterprise Cloud) |
| WFX-016 | PR descriptions and comment threads | PR descriptions, conversation comments, review bodies and review-thread comments, each linked to its comment on GitHub |

Pull requests are shown as `#123` on GitHub and `!123` on Azure DevOps.

### Deep scan or date range

Under the mode tabs, choose how far back a scan looks. The choice applies to single repositories, multi-repository scans and local git repositories:

* **Deep scan** (default): the whole history. Every branch, every commit and every file version ever committed, plus all pull requests, pushes and audit events.
* **Date range**: only activity from the **From** date onwards, until the **To** date (default: today, "till date"). Much faster on long histories:
  * Every commit is still listed, because branch and merge analysis needs the whole graph. Per-file changes are read only for commits authored or committed in the range.
  * Only file versions added by those commits are content-scanned. Unchanged older files are skipped, so a secret committed before the range is not reported.
  * Pull requests created or closed in the range, and pushes and audit events in the range, are requested from Azure DevOps or GitHub. (GitHub returns pull requests updated in the range, which includes all created or closed in it.)
  * Findings dated outside the range are dropped. A check's summary says how many were hidden.
  * Current-state checks (branch policies, stale or unprotected branches) still describe the repository as it is now.

The report header shows the mode, e.g. *Date range · 1 Nov 2026 – till date*. **Re-scan** repeats it; a "till date" range ends at the time of the re-scan. A plain (non-git) folder has no history, so it is always scanned in full.

### Scanning several repositories

Under the **Platform** dropdown, the home screen has three modes:

* **Browse Azure DevOps**: Organization → Projects (checkbox dropdown) → Repositories (checkbox dropdown, grouped by project, with search and select-all). Empty or disabled repositories are shown but cannot be selected.
* **Browse GitHub** (Platform: GitHub): Owner (you and your organizations, or any owner name you type) → Repositories (checkbox dropdown with search and select-all). Disabled and empty repositories are shown but cannot be selected; archived repositories and forks are labelled and can be scanned.
* **Paste a repository URL**: a single repository.
* **Local folder**: the full path of a folder on the machine running DDF-Paw (see below).

### Scanning a local folder

Type or paste a folder path such as `C:\code\my-repo` (in File Explorer, Shift + right-click → *Copy as path*; the quotes are removed for you). The folder is only read, never changed:

* **A git repository** (a folder with `.git`, or a bare repository) is read like a remote one: every branch and tag and their history. Uncommitted changes are not included.
* **Any other folder** is recorded as one snapshot of its current files, in DDF-Paw's own data folder, and scanned for secrets, supply-chain and WFX Loot indicators. `.gitignore` files are honoured. History, branch, push and pull request checks are marked *not evaluated*. Nested git repositories are listed in the coverage notes; scan each one separately.

Local folders are **off by default**, because anyone who can open the web UI could otherwise read any folder the server account can. Turn them on with `uv run ddf-paw serve --allow-local`, which listens on `127.0.0.1` unless you pass `--host`, or with `DDF_ALLOW_LOCAL=1`. Set `DDF_LOCAL_ROOTS` to the folders that may be scanned. Network (UNC) paths are refused, because opening one on Windows sends the server account's credentials to the named host. The command line always accepts a path: `uv run ddf-paw scan C:\code\my-repo`.

Selecting one repository opens its report. Selecting two or more queues one scan per repository (`DDF_WORKERS` run in parallel) and opens the **consolidated report**:

| Tab | Shows |
|---|---|
| Overview | Average posture score, severity totals, top anomalies across repositories, posture and findings per repository, the most widespread failing checks |
| Repositories | Score, findings, failed checks, threat findings and review progress for each repository; click through to its full report |
| Checks matrix | Every check × every repository (Fail / Warn / Pass / N/A with finding counts). Click a cell to read the result and mark it Right/Wrong with a note. |
| Anomalies | Every finding from every repository, filterable by repository, severity, category and text |
| Threats | Per threat pack: exposure per repository, MITRE ATT&CK techniques, highest-severity indicators, and the pack's checks per repository |
| Collective notes | All reviewer verdicts and notes across repositories, plus the failing checks still awaiting review |

Verdicts are stored per repository scan, so a note made in the consolidated view also appears in that repository's own report, and the reverse. Exports: `checklist.csv` (one row per check × repository, plus finding-level notes) and the full consolidated JSON.

### Docker

```bash
docker compose up --build       # or:
docker build -t ddf-paw .
docker run -p 8080:8080 -e DDF_AZURE_CLIENT_ID -e DDF_AZURE_TENANT_ID -e DDF_AZURE_REDIRECT_URI -e DDF_GITHUB_CLIENT_ID -v ddf-data:/data ddf-paw
```

The image runs `uv run ddf-paw` as a non-root user with `UV_NO_SYNC=1` / `UV_OFFLINE=1`, so nothing is resolved or downloaded at runtime. The compose file also makes the root filesystem read-only and drops all capabilities.

To scan local folders from the container, mount them read-only and limit scanning to the mount:

```bash
docker run -p 127.0.0.1:8080:8080 -e DDF_ALLOW_LOCAL=1 -e DDF_LOCAL_ROOTS=/scan -v "$PWD/code:/scan:ro" -v ddf-data:/data ddf-paw
```

Then enter `/scan/<folder>` in **Local folder**. Git refuses to read a repository owned by another user, so if your files belong to a different uid, run the container as that user (`--user` or compose `user:`).

### CLI / CI gate

```bash
uv run ddf-paw scan https://dev.azure.com/org/project/_git/repo --json report.json --fail-on high
uv run ddf-paw scan https://dev.azure.com/org/project/_git/repo --since 2026-11-01   # date range, till date
uv run ddf-paw scan https://github.com/owner/repo --json report.json --fail-on high
uv run ddf-paw scan C:\code\my-repo --since 2026-11-01 --until 2026-11-30
uv run ddf-paw checks          # list all validations
```

For Azure Repos, the CLI opens Microsoft sign-in automatically; use `--no-login` for public-only scans. In pipelines, map `$(System.AccessToken)` to `SYSTEM_ACCESSTOKEN` instead. For GitHub, see [Connecting to GitHub](#connecting-to-github).

`--fail-on` exits with code 2 when any finding is at or above that severity, so you can use the scan as a pipeline gate.

---

## Supported URLs

| Form | Example |
|---|---|
| Azure DevOps Services | `https://dev.azure.com/{org}/{project}/_git/{repo}` (also `https://{org}@dev.azure.com/...`, deep links to files or PRs) |
| Legacy host | `https://{org}.visualstudio.com/[DefaultCollection/]{project}/_git/{repo}` |
| Azure DevOps Server (on-prem) | `https://{server}/[tfs/]{collection}/{project}/_git/{repo}` (add the host to `DDF_ALLOWED_HOSTS` and set `DDF_ALLOW_PRIVATE_HOSTS=1`) |
| GitHub | `https://github.com/{owner}/{repo}` (also `.git` clone URLs and deep links to files, branches or PRs) |
| Any other HTTPS git remote | GitLab, Bitbucket and others: git-only analysis |

Only `https://` is accepted; `ssh://`, `git://`, `http://` and `file://` are rejected. Local paths are accepted only when local folders are turned on (see *Scanning a local folder*).

---

## All checks

DDF-Paw runs **51 checks**: 35 core checks plus the 16 checks of the **WFX Loot** threat pack. `uv run ddf-paw checks` lists them. Each check ends with one of these results:

* **Fail**: at least one finding of medium severity or higher.
* **Warn**: only low-severity findings.
* **Pass**: nothing found.
* **N/A** (not evaluated): the data the check needs was not available, for example pull requests for a GitLab repository or a plain local folder, or GitHub's audit log outside Enterprise Cloud. The report says what was missing; a missing input never counts as a pass.

The **Needs** column says what a check reads. *Git* checks work on any repository. *Pull requests*, *Push log*, *Policies* and *Audit log* come from the Azure DevOps or GitHub API, so they need a sign-in (see [How GitHub data feeds the checks](#connecting-to-github)).

### Branches

| ID | Check | What it looks for | Needs |
|---|---|---|---|
| BR-001 | Branch inventory | Every branch with its type (feature, bugfix, hotfix, release, user), creator, last activity, merge state and pull requests | Git |
| BR-002 | Deleted branches | Who deleted which branch, when, and whether it was merged. Read from the push log; without the API, inferred from merges and PR refs | Git |
| BR-003 | History rewrites on protected branches | Force pushes to, and deletions of, the default, mainline, release or hotfix branches | Push log |
| BR-004 | Force pushes on working branches | Non-fast-forward pushes to other branches: common after a rebase, but they also erase evidence | Push log |
| BR-005 | Tag tampering | Tags deleted or moved to another commit after they were created | Push log |
| BR-006 | Stale branches | No commits for 90 days (`DDF_STALE_DAYS`) | Git |
| BR-007 | Merged branches not cleaned up | Feature and fix branches fully merged into the default branch that still exist | Git |
| BR-008 | Branch naming convention | Names outside the agreed prefixes (`DDF_BRANCH_PREFIXES`) | Git |
| BR-009 | Look-alike or suspicious branch names | Names that impersonate protected branches (homoglyphs such as Cyrillic `а` in `main`, case variants, invisible characters) or use attacker vocabulary | Git |
| BR-010 | Work outside pull requests | Branches with commits not in the default branch, older than 7 days, that never had a PR | Pull requests |

### Pull requests

| ID | Check | What it looks for | Needs |
|---|---|---|---|
| PR-001 | Pull request inventory | Every PR's status, author, reviewers and votes, merge strategy and completion options | Pull requests |
| PR-002 | Branch policies bypassed | PRs completed with "Override branch policies and enable merge" (GitHub: an admin bypass of branch protection or a ruleset) | Pull requests (GitHub: audit log) |
| PR-003 | Self-approved PRs | The only approving vote came from the author | Pull requests |
| PR-004 | Merged without any approval | No approving vote at all | Pull requests |
| PR-005 | Merged despite a rejection | A reviewer's vote was "Rejected" at completion | Pull requests |
| PR-006 | Rubber-stamp merges | Completed within 5 minutes of creation | Pull requests |
| PR-007 | Sensitive files with weak review | Pipelines, build scripts, dependency manifests, CODEOWNERS or git attributes changed with fewer than two independent approvals | Pull requests |
| PR-008 | Abandoned PRs whose changes landed anyway | The commit of an abandoned PR is reachable from the default branch | Pull requests |
| PR-009 | Long-running PRs | Active for more than 30 days | Pull requests |

### Pushes and commit history

| ID | Check | What it looks for | Needs |
|---|---|---|---|
| PU-001 | Direct commits to the default branch | Commits on the default branch that did not arrive through a completed PR (exact with the API, a heuristic without) | Git |
| CM-001 | Sensitive files committed | Keys, credential stores, `.env` files, Terraform state and database dumps ever added, including files deleted later | Git |
| CM-002 | Executables and binaries | Compiled executables, libraries and archives in source control | Git |
| CM-003 | Mass deletions | A single commit deleting 200 or more files | Git |
| CM-004 | Timestamp anomalies | Commits dated in the future, before git existed, or committed before they were authored | Git |
| CM-005 | Author identity anomalies | Generic identities such as `root@localhost`, and e-mail addresses used under many different names | Git |
| CM-006 | Git configuration abuse | Submodules with unsafe URLs or paths escaping the repository, custom filter and diff drivers, symlinks pointing outside the repository | Git |

### Secrets and supply chain

| ID | Check | What it looks for | Needs |
|---|---|---|---|
| SE-001 | Secrets in code and history | Every file version on every branch, including lines deleted later: Azure Storage keys, SAS tokens, Azure DevOps PATs, Entra client secrets, AWS and GitHub/GitLab tokens, private keys, connection strings, `.env` assignments, JWTs, webhooks and more. Only a redacted preview and a fingerprint are kept | Git |
| SC-001 | Insecure dependency sources | `--extra-index-url` (dependency confusion), plain-HTTP or unverified registries, git-URL dependencies, npm install scripts that download from the network | Git |

### Branch policies and audit

| ID | Check | What it looks for | Needs |
|---|---|---|---|
| PO-001 | Pull requests required on the default branch | A blocking "Minimum number of reviewers" policy; without it, anyone with Contribute can push directly | Policies |
| PO-002 | Authors cannot approve their own changes | The requestor's own vote does not count | Policies |
| PO-003 | Approvals reset on new pushes | Votes reset (or a vote on the last iteration required) when the source branch changes | Policies |
| PO-004 | Rejections block; two reviewers | A "Rejected" vote blocks completion, and at least two approvers are required | Policies |
| PO-005 | Build validation | A blocking build validation policy on pull requests | Policies |
| PO-006 | Supporting policies | Comments resolved before merge, linked work items, commit-author e-mail validation | Policies |
| AU-001 | Audit trail | Bypassed or removed policies, repository deletion and permission changes in the project (GitHub: protection and ruleset changes, visibility, collaborator, key and token events for the repository) | Audit log ("Read audit log" permission; GitHub Enterprise Cloud with `read:audit_log`) |

### Threat pack: WFX Loot

Credential harvesting ("loot") and exfiltration through repositories and CI/CD, including the "wfx" CI secret-stealer campaign:

| ID | Detects | Needs |
|---|---|---|
| WFX-001 | Exfiltration endpoints: Discord and Telegram webhooks, webhook.site, paste sites, ngrok and cloudflared tunnels, OAST domains | Git |
| WFX-002 | Credential harvesting: SSH keys, cloud CLI caches, kubeconfig, instance-metadata and managed-identity tokens, bulk Key Vault reads, OS credential dumping | Git |
| WFX-003 | Secrets shipped off-box: environment dumps piped to the network, `System.AccessToken` and cloud secrets sent to non-Azure hosts | Git |
| WFX-004 | Pipeline token exposure: secrets echoed or re-encoded to bypass log masking, `persistCredentials: true`, secrets set as ordinary variables | Git |
| WFX-005 | Obfuscated payloads: decode-and-execute, `powershell -enc`, large embedded base64 | Git |
| WFX-006 | Download-and-execute cradles and LOLBin downloaders | Git |
| WFX-007 | Reverse shells and C2 channels | Git |
| WFX-008 | Cryptominers | Git |
| WFX-009 | Repository mirroring (`push --mirror`, `git bundle`) and data staging (rclone, azcopy with SAS, archive-then-upload) | Git |
| WFX-010 | Offensive tooling and loot files committed | Git |
| WFX-011 | **Poisoned pipeline execution**: branches created and deleted within 24 h without a PR; critical when the branch changed pipeline files | Push log |
| WFX-012 | Pipeline definitions changed on unmerged branches without review | Git |
| WFX-013 | New identities (first commit in the last 30 days of activity) touching CI/CD or security-sensitive files | Git |
| WFX-014 | Anti-forensic cleanup: five or more refs deleted by one identity within an hour | Push log |
| WFX-015 | **The "wfx" campaign in files** (Nov 2026, first seen in GitHub Actions): payload build IDs and strings, C2 endpoints, the campaign Telegram chat and bot, injected step names, `.ci-xxxxxx.sh` payload scripts, the `<!--WFX-BEGIN-->` loot marker, `wfx-loot-<run id>` artifact names, `wfx-` cache keys, `wfx-ci-*` federated credential names, payload files (`.ci-xxxxxx.sh`, `build-audit-xxxxxx.yml`) and the probe PR's `docs/wfx-audit.md`. Uses the same `iocs.yaml` as [wfx-loot](#wfx-loot-campaign-scanner-for-azure-devops) | Git |
| WFX-016 | **The "wfx" campaign in git activity**: branch names `wfx-docs`, `chore/xxxxxxxx` and `ci-check-nnnn` (live, deleted, in the push log or as PR source branches); the probe PR (title `docs: dependency audit notes`, its description or `docs/wfx-audit.md`); campaign indicators in PR descriptions and **comment threads**; the exact commit subjects (`ci: refresh build cache`, `chore: add ci helper`, `chore: add dependency audit workflow`, and `ci: restore` / `ci: cleanup` from 24 Oct 2026) with the payload → revert "sandwich"; and **watch-list words** (`git.keywords` in `iocs.yaml`, currently `nnps`, matched in any case, anywhere) in branch names, commit messages (subject and body), commit authors, PR titles, descriptions and comments | Git; pull requests and comments need the API |

Findings are mapped to MITRE ATT&CK techniques and OWASP CI/CD risks (CICD-SEC-4, CICD-SEC-6).

### Adding a threat pack or a check

* **New check:** decorate a function with `@check("XX-001", "Title", "Category", description=..., recommendation=..., severity=...)` in any module under `ddf_paw/checks/`. It receives the collected `Snapshot` and returns an `Outcome(findings, summary)`.
* **New content rule:** `content_rule(ContentRule(id=..., check_id=..., pattern=re.compile(...), severity=...))`. The engine scans every blob once, with all rules.
* **New threat pack:** copy `src/ddf_paw/threats/wfx_loot.py`, register it with `threat_pack(ThreatPack(id="my_pack", ...))` and tag its rules and checks with `threat="my_pack"`. Add the id to `KNOWN_PACKS` in `threats/__init__.py` and enable it with `DDF_THREAT_PACKS=wfx_loot,my_pack`. The UI picks it up automatically.

---

## wfx-loot: campaign scanner for Azure DevOps

`wfx-loot` ships in the same package. It is a **defensive, read-only** detection and IOC scanner for the "wfx" CI-secret-stealer campaign (main window from 2026-11-10; exact indicators from the 24 Oct 2026 precursor wave) in Azure DevOps: Azure Repos history, Azure Pipelines (YAML, runs, logs, artifacts, run summaries), the Library, service connections, service hooks and the organisation audit log.

* It sends GET requests only: to `dev.azure.com` and `auditservice.dev.azure.com`, and to the npm registry when you opt in. Any other host or method is refused in code.
* It never contacts Telegram or any IOC host, and never uses a secret it finds.
* Every secret-like value is masked (first 4 and last 4 characters) in every output, including the resume state file.
* Repository text (commit messages, file names, log lines) is printed with `##vso[` defused, so a malicious commit cannot issue Azure Pipelines logging commands through the scanner's output.

```bash
export DDF_AZURE_CLIENT_ID=<application-client-id>           # browser sign-in if not running in Azure Pipelines
export DDF_AZURE_TENANT_ID=<tenant-id>                       # optional; defaults to organizations
uv run wfx-loot scan --org my-org --since 2026-11-10         # every repository of an organisation
uv run wfx-loot scan --project my-org/web                    # one project
uv run wfx-loot scan --repo my-org/web/api --repo https://dev.azure.com/my-org/web/_git/site
uv run wfx-loot scan --local ./api=my-org/web/api            # a local clone (no Azure API needed)
uv run wfx-loot scan --org my-org --fetch-logs --logs cloudtrail:./exports/ct --logs ./exports/entra-signins.json \
                     --logs ado-audit:./exports/auditlog.csv --affected-csv affected_repos.csv --registry-lookups
uv run wfx-loot checklist                                    # all 60 checklist items and 7 hardening controls
uv run wfx-loot iocs                                         # IOC set version and counts
uv run wfx-loot render wfx-loot-report/wfx-loot-report.json --format html
uv run wfx-loot demo                                         # sample data: a fictitious organisation, scanned offline
```

**Demo.** `uv run wfx-loot demo` needs no token and no network. It writes sample data to `./wfx-loot-demo/sample-data` and scans it against a simulated Azure DevOps API, then writes the reports to `./wfx-loot-demo/`. Every report is marked **SAMPLE DATA**. The sample data contains:

* `acme/web/infected`, which fails every repository item.
* `acme/docs/clean`, which is hardened and passes every item.
* Two local mirrors of affected GitHub repositories.
* Cloud, Entra, Kubernetes, Vault and Azure DevOps audit log exports.

The planted scripts contain the campaign's indicators, but they exit on their first line, so the sample repositories are safe to keep. Rerunning the demo replaces only the folder it created.

**Authentication.** Interactive runs use Microsoft Entra browser sign-in and PKCE with the Azure DevOps delegated `user_impersonation` permission. Azure DevOps applies the signed-in user's permissions; grant only the read access needed for the scan. Use `--no-login` to skip sign-in and scan only public projects. Azure Pipelines can provide its scoped `SYSTEM_ACCESSTOKEN`, which is sent as a Bearer token and needs the pipeline's Build Service identity to have the required read permissions.

| Azure DevOps permission | Used for |
|---|---|
| Read repositories | clones, pull requests, pushes, statuses, branch policies |
| Read builds and pipeline resources | definitions, runs, deleted runs, logs, artifacts, run summaries, job-token settings |
| Read variable groups, secure files and service connections | exposure mapping |
| Read service hooks | subscriptions created in the window (`--org` / `--project` only) |
| Read organization audit log | run deletions, PAT/SSH-key creation and use, policy bypasses, new extensions and connections |

Missing user permissions do not break the scan: affected items are reported as "not checked" with the reason.

**What it checks: 60 checklist items in nine modules, plus 7 hardening controls.** Items marked *(env)* are evaluated from exported logs and organisation-level data; the rest are evaluated per repository.

| Module | Checklist items |
|---|---|
| 1. Affected repositories | M1.1 Mirror of a known affected repository · M1.2 Mirror of a campaign account · M1.3 Listed in `affected_repos.csv` · M1.4 Fork of a listed repository · M1.5 Depends on a listed repository (pipeline `resources.repositories`, submodules, manifests) |
| 2. Git and Azure DevOps IOCs | M2.1 Probe PR `docs: dependency audit notes` (title, body, `docs/wfx-audit.md` file or blob) · M2.2 Campaign branch names · M2.3 Campaign commit messages (from 24 Oct 2026) · M2.4 Sandwich commit · M2.5 Deleted or payload pipeline runs, run-number gaps, stealer output in run logs · M2.6 Fake "succeeded" statuses · M2.7 `wfx-loot-<id>` build artifacts · M2.8 `wfx-` cache keys · M2.9 `<!--WFX-BEGIN-->` run summaries · M2.10 Known payload commits · M2.11 PR descriptions and comments |
| 3. File and content IOCs | M3.1 Payload file names · M3.2 Payload SHA-256 · M3.3 Payload build IDs · M3.4 Payload strings (`WF_TG_BOTS`, `WF_EXFIL_*`, `.wfx-$$` ...) · M3.5 Bulk secret serialisation (`convertToJson(variables)`, `toJSON(secrets)`) · M3.6 Job token exposure · M3.7 Lifecycle hooks and appended script lines · M3.8 Agent memory scraping · M3.9 Injected step names (`Restore cache xxxx`) |
| 4. Network IOCs | M4.1 Campaign C2 endpoints in code · M4.2 Generic exfiltration pattern (raw IP on 8080/8081, `/exfil`) · M4.3 Agent egress to C2 *(env)* |
| 5. Telegram exfiltration (detected, never contacted) | M5.1 Campaign chat ID · M5.2 Telegram API calls in CI · M5.3 Bot tokens (the campaign's bot IDs are critical) · M5.4 Chat-ID pattern near Telegram calls · M5.5 Telegram credential variables · M5.6 Multipart document upload · M5.7 Agent egress to Telegram *(env)* |
| 6. Packages | M6.1 Packagist `digitalelvis/neuronai-studio` 3.14.3 · M6.2 Go `onuragtas/docker-env` v1.0.278 / v1.0.280 · M6.3 IOC packages in lockfiles · M6.4 Packages published in the window by implicated maintainers · M6.5 New install scripts in dependencies |
| 7. Cloud persistence *(env)* | M7.1 AWS access keys created · M7.2 AWS trust-policy backdoors · M7.3 AWS role assumption from pipeline OIDC (incl. `wfx-<pid>` sessions) · M7.4 Entra federated credentials `wfx-ci-*` · M7.5 Azure CLI refresh-token reuse · M7.6 GCP token minting from pipeline OIDC · M7.7 Vault logins and Kubernetes token reviews from agents |
| 8. Exposure mapping | M8.1 Reachable secrets (variable groups, secure files, service connections) · M8.2 Job token scope · M8.3 Workload identity / OIDC · M8.4 Credential classes reachable · M8.5 Re-compromised (v1/v2 and v5) |
| 9. Heuristics | M9.1 Secrets funnelled into one variable · M9.2 Environment or credential archiving · M9.3 Add → revert within seconds · M9.4 Docs-only probe PR bursts · M9.5 Fork PR builds with secrets · M9.6 Direct or build-service pushes · M9.7 New service hooks and access paths · M9.8 PATs or SSH keys from new IPs *(env)* |
| Hardening | H1 Required reviewers on pipeline files · H2 No direct pushes to the default branch · H3 Least-privilege job token · H4 Required checks bound to an identity · H5 Scoped service connections · H6 `npm ci --ignore-scripts` · H7 Pinned templates and actions |

**Inputs.** `--logs [KIND:]PATH` accepts files or directories. The kind is auto-detected, or you can give it explicitly as one of `cloudtrail`, `iam-credential-report`, `iam-auth-details`, `entra-audit`, `entra-signin`, `entra-fic`, `gcp-audit`, `vault-audit`, `k8s-audit`, `ado-audit` (an Azure DevOps audit-log export, JSON or CSV) or `egress`. With `--org` or `--project`, the organisation's service hooks and audit log are also read through the API, with a 30-day baseline before the window for "new IP" checks; `--no-org-checks` turns that off. `--agent-cidr` names your self-hosted agent or NAT egress ranges.

**Outputs**, written to `--out` (default `./wfx-loot-report/`):

* Formats: console summary, `wfx-loot-report.json`, `wfx-loot-report.sarif` (SARIF 2.1.0) and a self-contained `wfx-loot-report.html` with no scripts.
* Severities: CRITICAL, HIGH, MEDIUM and INFO.
* Every repository gets a checklist with ✅ pass, ❌ fail or ➖ not checked for each item. "Not checked" always states the missing input; missing data never counts as a pass.
* The remediation playbook has five steps: lock accounts and revoke their PATs, rotate every reachable secret and service connection, remove cloud persistence, abandon probe PRs and verify reverts, remove bad package versions.
* The hardening section covers controls H1–H7: required reviewers on pipeline files, no direct pushes to the default branch, a least-privilege job token (job authorization scope limited to the project, no `persistCredentials`), required checks bound to an identity, service connections scoped to named pipelines and using workload identity federation, `npm ci --ignore-scripts`, and templates and actions pinned to a tag or commit.

**Exit codes:** 0 means no finding at or above `--fail-on` (default `high`), 1 means there is one, and 2 means a usage or IOC-file error.

**Scale and resume.** Repositories are scanned in parallel (`--workers 4`). Azure DevOps throttling (`Retry-After`) pauses the scan, up to `--max-wait` seconds. If the scan has to stop, finished repositories are kept in `wfx-loot.state.json`, and `--resume` continues from there.

**Updating IOCs.** IOCs live in [`src/wfx_loot/iocs.yaml`](src/wfx_loot/iocs.yaml), with network indicators stored defanged. Sources: Endor Labs and StepSecurity's "Affected repositories and searches" (IOC set 2026.12.03-1). You can merge additions without editing it: `--iocs my-update.yaml` unions lists and overrides scalars. DDF-Paw's WFX-015 and WFX-016 checks read the same file.

**Azure Pipelines.** Inside a pipeline (`TF_BUILD=True`, or `--azure-pipelines`) wfx-loot also writes `##vso[task.logissue]` errors and warnings, uploads a markdown run summary and sets the output variable `wfxLootVerdict`.

* Map `$(System.AccessToken)` into `SYSTEM_ACCESSTOKEN` through `env:`; grant the pipeline's Build Service identity only the required Azure DevOps read permissions.
* Check out with `fetchDepth: 0` to scan the pipeline's own repository with `--local`.
* A full scheduled example, which publishes the SARIF as `CodeAnalysisLogs` and the reports as a pipeline artifact, is in [`examples/wfx-loot-azure-pipelines.yml`](examples/wfx-loot-azure-pipelines.yml).

**Docker:**

```bash
docker run --rm -e SYSTEM_ACCESSTOKEN -v "$PWD/out:/out" ddf-paw uv run wfx-loot scan --org my-org --out /out
```

The output folder must be writable by uid 10001.

---

## FAQ

### Safety and privacy

**Does DDF-Paw change anything in my repositories, in Azure DevOps or in GitHub?**
No. Repositories are copied as a bare mirror into DDF-Paw's own data folder, and the copy is deleted after the scan unless `DDF_KEEP_CLONES=1`. Azure DevOps is only read, with GET requests. GitHub is only read too: GET requests plus GraphQL queries, and the client refuses GraphQL mutations in code. Local folders are only read. wfx-loot refuses any other request method in code.

**Does my code or data leave the machine? Is AI used?**
No AI, LLM or analytics service is called. Network traffic goes only to Microsoft Entra sign-in and the Azure DevOps hosts of the repositories you scan, or to github.com and api.github.com for GitHub, plus the npm registry when you run `wfx-loot` with `--registry-lookups`. The UI loads nothing from CDNs.

**Are secrets stored in the report?**
No. A secret finding keeps only a redacted preview (`AKIA…[20 chars]`) and a fingerprint; wfx-loot shows at most the first and last 4 characters. A quoted PR comment stops at the matched indicator, because what follows a loot marker may be stolen secrets.

### Connecting

**I'm signed in to dev.azure.com in my browser. Why does DDF-Paw only see public projects?**
DDF-Paw is a different site and cannot reuse that browser session. On your own computer, run `az login` and then `uv run ddf-paw serve --azure-cli`. On a shared server, set up Microsoft sign-in (`DDF_AZURE_CLIENT_ID`). See [Connecting to Azure DevOps](#connecting-to-azure-devops).

**I'm signed in to github.com in my browser. Why does DDF-Paw not see my pull requests?**
For the same reason: it cannot reuse that session. Run `gh auth login` and then `uv run ddf-paw serve --github-cli`, or set up Sign in with GitHub (`DDF_GITHUB_CLIENT_ID`). See [Connecting to GitHub](#connecting-to-github).

**Do I need a personal access token (PAT)?**
No. DDF-Paw uses your Microsoft Entra sign-in, the Azure CLI's sign-in, or in Azure Pipelines the pipeline's `SYSTEM_ACCESSTOKEN`. For GitHub it uses the GitHub CLI's sign-in, Sign in with GitHub, or in CI `GITHUB_TOKEN`. Tokens are kept in memory only.

**What permissions does my account need?**
Read access to code covers most checks: repositories, pull requests, pushes and branch policies. AU-001 also needs the *Read audit log* permission, and wfx-loot's pipeline items need read access to builds, pipelines and the Library. Azure DevOps applies your own permissions. On GitHub, read access to the repository covers pull requests, comments, the activity log and rulesets; classic branch protection can only be read with admin rights, and the audit log needs an organization owner on GitHub Enterprise Cloud. Anything you cannot read is reported as *not evaluated* with the reason, never as a pass.

### Scanning

**Deep scan or date range: which should I use?**
Run a deep scan first: it covers the whole history and gives you a baseline. Use a date range for faster follow-up scans or to focus on an incident window; for the wfx campaign, start at 24 Oct 2026. A date range does not report a secret committed before its start date. Current-state checks such as branch policies are evaluated either way.

**Can I scan several repositories at once?**
Yes. In *Browse Azure DevOps*, pick an organization, then projects and repositories; in *Browse GitHub*, pick an owner, then repositories. You get one report per repository plus a consolidated report with a check × repository matrix.

**Can I scan GitHub, Azure DevOps Server or a folder on my computer?**
Yes. GitHub gets every check once you sign in (see [Connecting to GitHub](#connecting-to-github)). Any other HTTPS git remote, such as GitLab or Bitbucket, gets the *Git* checks. For Azure DevOps Server, paste the repository URL, add the host to `DDF_ALLOWED_HOSTS` and set `DDF_ALLOW_PRIVATE_HOSTS=1`. For folders on the DDF-Paw machine, start it with `--allow-local`.

**How long does a scan take?**
From seconds for a small repository to many minutes for a long history; most of the time goes into cloning and reading file versions. Budgets such as `DDF_MAX_COMMITS`, `DDF_MAX_PRS`, `DDF_MAX_PR_THREADS` and `DDF_MAX_SCAN_BYTES` cap the work, and anything they leave out is listed in the report's coverage notes. A date-range scan is much faster.

**Can I use it as a gate in a pipeline?**
Yes. `uv run ddf-paw scan <url> --fail-on high` exits with code 2 when any finding is at or above that severity. wfx-loot exits with code 1 on a finding at or above `--fail-on`; in Azure Pipelines it also writes issues, a run summary and the `wfxLootVerdict` output variable.

### Results

**How are the score and grade calculated?**
Every failing or warning check takes points off 100: 20 if its worst finding is critical, 8 if high, 3 if medium, 1 if low, and up to the same amount again when it has more findings. Grades are A from 90, B from 75, C from 60, D from 40, and F below 40.

**A finding is a false positive. What do I do?**
Mark it **Wrong ✗** with a note in the checklist, or **Right ✓** to confirm it. Verdicts are saved with the scan, appear in the consolidated report's *Collective notes* and are included in the CSV export. Pattern-based detection produces some false positives by design.

**Why is a `ci: cleanup` commit or a `chore/refactor` branch flagged?**
They match campaign indicators but are also ordinary names, so they get lower severities:

* `ci: restore` and `ci: cleanup` commits are reported only from 24 Oct 2026, as low or medium. They become high or critical only when they undo another commit within 90 seconds, the campaign's "sandwich".
* A `chore/` branch whose 8-character suffix is an ordinary word is medium, with a note to confirm before acting.

**Why does the demo organization get an F?**
Its `payments-api` repository is deliberately compromised: scenarios are planted so that every check has something to find. Every name, identity and secret in it is fictitious, and the planted scripts exit before doing anything.

### The wfx campaign

**DDF-Paw or wfx-loot: which should I run?**
Run DDF-Paw for the overall security of your repositories, including the campaign's traces in files, branches, pull requests, comments and commits (WFX-015, WFX-016). Run wfx-loot when you investigate the campaign itself: its 60-item checklist adds pipeline runs, artifacts, run summaries and logs, service connections, packages, cloud logs and a remediation playbook.

**How do I add new IOCs or a watch-list word such as `nnps`?**
Edit [`src/wfx_loot/iocs.yaml`](src/wfx_loot/iocs.yaml). Watch-list words go under `git.keywords`, for example `{value: "nnps", severity: high}`; branch patterns go under `git.branch_patterns`, commit subjects under `git.commit_messages`, and so on. Restart DDF-Paw to load the change. wfx-loot also accepts `--iocs extra.yaml`, which is merged on top of the built-in file.

**The scan found campaign indicators. What now?**
Treat the accounts involved as compromised:

1. Revoke their PATs and sign-in sessions.
2. Check which pipeline runs the branches and commits triggered, and rotate every secret those pipelines could read.
3. Remove persistence such as `wfx-ci-*` federated credentials.
4. Run `uv run wfx-loot scan --repo <org>/<project>/<repo>` for the full campaign checklist and remediation playbook.

### Data

**Where is data stored, and how do I delete it?**
In `DDF_DATA_DIR` (default `.ddf_data`): a SQLite database with reports and verdicts, plus temporary clones that are removed after each scan. Delete a scan or consolidated report from the home screen's lists, or with `DELETE /api/scans/{id}` or `DELETE /api/batches/{id}`. Delete the folder to remove everything.

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DDF_AZURE_CLIENT_ID` | — | Microsoft Entra public-client app ID for interactive sign-in |
| `DDF_AZURE_TENANT_ID` | `organizations` | Entra tenant or authority for sign-in |
| `DDF_AZURE_REDIRECT_URI` | `http://localhost:8080/` | Registered SPA redirect URI for the web UI |
| `DDF_AZURE_CLI` | `0` | Use the Azure CLI sign-in (`az login`) of the account running DDF-Paw (same as `serve --azure-cli`) |
| `SYSTEM_ACCESSTOKEN` | — | Optional Azure Pipelines OAuth job token for CLI scans |
| `DDF_GITHUB_CLIENT_ID` | — | Client ID of a GitHub OAuth app with Device Flow enabled, for Sign in with GitHub in the browser and the CLI |
| `DDF_GITHUB_SCOPES` | `repo read:org` | Scopes requested by Sign in with GitHub (add `read:audit_log` for the audit-log checks) |
| `DDF_GITHUB_CLI` | `0` | Use the GitHub CLI sign-in (`gh auth login`) of the account running DDF-Paw (same as `serve --github-cli`) |
| `DDF_GITHUB_ORGS` | — | Comma-separated GitHub owners offered in the browser. When set, **only** these can be browsed or batch-scanned. When unset, your account and its organizations are listed. |
| `GITHUB_TOKEN` / `GH_TOKEN` | — | GitHub token for CLI scans (for example the GitHub Actions job token) |
| `DDF_GIT_TOKEN` / `DDF_GIT_USERNAME` | — / `x-access-token` | Credentials for other hosts (GitLab, Bitbucket); for GitHub, used to clone only when there is no GitHub sign-in |
| `DDF_ALLOWED_HOSTS` | `dev.azure.com,*.visualstudio.com,github.com,gitlab.com,bitbucket.org` | Host allow-list (SSRF guard) |
| `DDF_ALLOW_PRIVATE_HOSTS` | `0` | Allow hosts resolving to private IPs (on-prem servers) |
| `DDF_ALLOW_LOCAL` | `0` | Enable the home screen's **Local folder** (same as `serve --allow-local`) |
| `DDF_LOCAL_ROOTS` | — | Comma-separated folders that local scans must stay inside (all readable folders when unset) |
| `DDF_HOST` / `DDF_PORT` | `0.0.0.0` / `8080` | Web server bind |
| `DDF_DATA_DIR` | `.ddf_data` | SQLite database and temporary clones |
| `DDF_BASIC_AUTH` | — | `user:password` to protect the UI and API |
| `DDF_AZURE_ORGS` | — | Comma-separated organizations offered in the browser. When set, **only** these can be browsed or batch-scanned. When unset, organizations are discovered from the signed-in user. |
| `DDF_DEMO` | `0` | Adds the fictitious `acme-demo` organization (synthetic repositories, no network) to the Azure DevOps and GitHub browsers |
| `DDF_THREAT_PACKS` | `wfx_loot` | Enabled threat packs |
| `DDF_STALE_DAYS` | `90` | Stale-branch threshold |
| `DDF_BRANCH_PREFIXES` | `feature/,bugfix/,hotfix/,release/,users/,...` | Naming convention |
| `DDF_MAX_COMMITS` / `DDF_MAX_PUSHES` / `DDF_MAX_PRS` | `20000` / `5000` / `3000` | History budgets (gaps are reported in the UI) |
| `DDF_MAX_PR_THREADS` | `500` | Pull requests whose comment threads are read (campaign-looking PRs first, then the newest); `0` turns comment reading off |
| `DDF_MAX_BLOB_BYTES` / `DDF_MAX_SCAN_BYTES` | `1 MB` / `300 MB` | Content-scan budgets |
| `DDF_WORKERS` | `2` | Concurrent scans |
| `DDF_KEEP_CLONES` | `0` | Keep mirrors after the scan (for forensics) |
| `DDF_VERIFY_TLS` | `1` | TLS verification for API calls (use `SSL_CERT_FILE` for a corporate CA) |

---

## Security design

* **No AI services or analytics.** Outbound traffic is limited to Microsoft Entra sign-in/token refresh and the Azure DevOps hosts needed for the scan, or github.com and api.github.com for GitHub. The UI loads no CDN assets.
* **Browsing is constrained.** Organization names are validated, project and repository names are URL-encoded, and requests go only to `dev.azure.com` or `api.github.com` (GitHub paging links and redirects that point anywhere else are not followed). Repository URLs for batch scans are built by the server, never taken from the browser.
* **GitHub is read-only in code.** Only GET requests and GraphQL queries are sent; a query containing a mutation or subscription is refused before it leaves the machine. The Sign in with GitHub device code stays on the server under a random handle, and the resulting token goes only to the browser that signed in.
* **Hardened clone.** A bare fetch of `refs/heads/*` and `refs/tags/*` only, with no checkout. Hooks, filters, LFS smudge, credential helpers and the system and global git config are all disabled, and only HTTPS is allowed. The short-lived Entra access token (or, for GitHub, the GitHub token as a Basic `x-access-token` header) is passed as an HTTP header through environment config, never on the command line, and is scrubbed from error messages.
* **SSRF guard.** A host allow-list plus a block on private, loopback and link-local addresses.
* **Secrets are never stored.** Findings keep a redacted preview (`AKIA…[20 chars]`) and a SHA-256 fingerprint.
* **Web hardening.** Strict CSP (`default-src 'self'`, no inline script), `X-Frame-Options: DENY` and `nosniff`. All repository-supplied text is rendered as text, never HTML. CSV export is protected against formula injection. Basic auth is optional.

## API

| Method | Path | |
|---|---|---|
| `POST` | `/api/scans` `{"url": "..."}` or `{"path": "..."}` | start a scan of a repository URL or a local folder → `{"id"}`. Add `"since"` (and optionally `"until"`, ISO dates or timestamps) for a date-range scan; leave both out for a deep scan. `POST /api/batches` takes the same two fields. |
| `GET` | `/api/scans?standalone=1` | recent scans (`standalone` hides scans that belong to a consolidated report) |
| `GET` | `/api/scans/{id}` | status, progress, report, verdicts |
| `PUT` | `/api/scans/{id}/verdicts/{item}` `{"verdict": "right" \| "wrong" \| null, "note": "..."}` | checklist decision |
| `GET` | `/api/scans/{id}/checklist.csv` · `/report.json` | exports |
| `DELETE` | `/api/scans/{id}` | delete |
| `GET` | `/api/azure/orgs` | organizations (configured, discovered from the signed-in user, or demo) |
| `GET` | `/api/azure/projects?org=` | projects of an organization (cached for 5 minutes; `&refresh=1` to reload) |
| `GET` | `/api/azure/repos?org=&project=A&project=B` | repositories of the selected projects (all projects if none are given) |
| `POST` | `/api/batches` `{"org": "...", "repos": [{"project": "...", "name": "..."}]}` | scan several repositories → `{"id", "scan_ids"}`. For GitHub: `{"platform": "github", "org": "<owner>", "repos": [{"name": "..."}]}` |
| `GET` | `/api/github/owners` | GitHub owners: you and your organizations (or `DDF_GITHUB_ORGS`, or demo) |
| `GET` | `/api/github/repos?owner=` | repositories of a GitHub owner (cached for 5 minutes; `&refresh=1` to reload) |
| `POST` | `/api/github/device` · `/api/github/device/{handle}` | start Sign in with GitHub (returns the code to enter) · poll it until it returns the token |
| `GET` | `/api/batches` · `/api/batches/{id}` | consolidated reports · status and progress of one |
| `GET` | `/api/batches/{id}/report` | consolidated report (repositories, totals, check matrix, findings, threats, notes) |
| `GET` | `/api/batches/{id}/checklist.csv` · `/report.json` | exports |
| `DELETE` | `/api/batches/{id}` | delete the report, its scans and their notes |

OpenAPI: `/api/docs`.

## Development

```bash
uv sync
uv run pytest            # URL parsing, rules, full pipeline on the synthetic repo, API, batches, branding and wfx-loot (every checklist item)
```

## Limitations

* Pull-request, push-log, policy and audit data are available for Azure DevOps and GitHub (github.com). Other hosts, including GitHub Enterprise Server, get git-only analysis.
* On GitHub, PR-002 and AU-001 need the organization audit log (GitHub Enterprise Cloud, organization owner, `read:audit_log`), and classic branch protection can only be read with admin rights; rulesets are read with read access. Without them those checks are *not evaluated*. The activity log covers the repository's recent pushes as GitHub retains them.
* The repository browser lists Azure DevOps Services (`dev.azure.com`) organizations and GitHub owners. For Azure DevOps Server (on-premises), paste repository URLs.
* `wfx-loot`'s pipeline, Library and service-connection checks are for Azure DevOps. For GitHub repositories, the campaign's traces in files, branches, pull requests, comments and commits are covered by DDF-Paw's WFX-015 and WFX-016.
* The Azure DevOps push log shows deletions and force pushes. Commits that were deleted and garbage-collected cannot be content-scanned. For short-lived deleted branches, the files changed in the tip commit are fetched through the API where the server still retains them.
* Pattern-based detection produces some false positives by design. The checklist's Right/Wrong verdicts exist to record that triage.
