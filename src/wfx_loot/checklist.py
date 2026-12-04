"""Every checklist item of Modules 1-9 (plus the hardening posture items), for Azure DevOps.

The "wfx" campaign was first seen in GitHub Actions; the same payloads, exfiltration channels and
clean-up tricks work in Azure Pipelines, and Azure Repos often mirror or import GitHub projects.
Each item states the Azure DevOps evidence wfx-loot reads (Azure Repos git data, the REST API
of the organisation, exported logs).

scope:
  repo - evaluated per repository (git history, tree, Azure DevOps API)
  env  - evaluated from exported logs / organisation-level data; repository cells show only events
         that can be attributed to that repository or its project (OIDC subject, audit-log data).
needs: what must be available to evaluate an item - git | api | logs | registry | csv
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Item:
    id: str
    module: int
    title: str
    description: str
    scope: str = "repo"
    needs: str = "git"


MODULES = {
    1: "Affected repositories",
    2: "Git & Azure DevOps IOCs",
    3: "File & content IOCs",
    4: "Network IOCs",
    5: "Telegram exfiltration",
    6: "Packages",
    7: "Cloud persistence",
    8: "Exposure mapping",
    9: "Heuristics",
}

ITEMS: list[Item] = [
    # Module 1
    Item("M1.1", 1, "Mirror of a known affected repository", "Imported from, mirrored from or tracking (remote) a repository on the published affected list.", needs="api"),
    Item("M1.2", 1, "Mirror of a campaign account", "Imported from / tracking a repository of appseed-projects5 / appseed-projects6 (every repository there is affected).", needs="api"),
    Item("M1.3", 1, "Listed in affected_repos.csv", "Repository (org/project/repo, Azure Repos URL or GitHub source) appears in the supplied affected_repos.csv.", needs="csv"),
    Item("M1.4", 1, "Fork of a listed repository", "Azure Repos fork whose parent is listed in affected_repos.csv or flagged in this scan, or a local clone whose remote points at an affected repository.", needs="api"),
    Item("M1.5", 1, "Depends on a listed repository", "Pipeline repository resources/templates, GitHub workflows, submodules, manifests or images pull code or artefacts from an affected repository."),
    # Module 2
    Item("M2.1", 2, "Probe PR 'docs: dependency audit notes'", "Pull request with the exact campaign title or body ('Routine dependency audit notes'), any status including abandoned, or one that adds docs/wfx-audit.md; the probe file or its blob in git history.", needs="api"),
    Item("M2.2", 2, "Campaign branch names", "Branches wfx-docs, chore/[a-z0-9]{8}, ci-check-[0-9]{4} - live, deleted (push log) or as PR source branches."),
    Item("M2.3", 2, "Campaign commit messages", "Commits titled 'ci: refresh build cache', 'chore: add ci helper', 'chore: add dependency audit workflow', 'ci: restore', 'ci: cleanup' (exact first line), searched from the precursor wave on (24 Oct 2026)."),
    Item("M2.4", 2, "Sandwich commit", "A payload commit reverted within ~60 s by 'ci: restore' / 'ci: cleanup' - checked across all history."),
    Item("M2.5", 2, "Deleted / payload pipeline runs", "Pipeline runs deleted in the window, run-number gaps (purged runs) next to suspicious commits, runs that built a suspicious commit, stealer output in run logs (memscan_files, exfil_no_runtime_vars, ...), and payload pipelines (build-audit-*.yml, 'Dependency Audit xxxx').", needs="api"),
    Item("M2.6", 2, "Fake 'succeeded' statuses", "Statuses with the campaign description 'wfx', or set to succeeded by a build service identity (System.AccessToken), on suspicious commits or probe PRs.", needs="api"),
    Item("M2.7", 2, "wfx-loot-<id> build artifacts", "Pipeline/build artifacts named wfx-loot-<number>, and pipeline or script code that publishes an artifact named wfx-loot-<run id>.", needs="api"),
    Item("M2.8", 2, "wfx- cache keys", "Cache@2 / actions/cache keys starting with wfx- in pipeline definitions (and in run logs with --fetch-logs)."),
    Item("M2.9", 2, "<!--WFX-BEGIN--> run summaries", "Run summaries (##vso[task.uploadsummary]) or run logs containing the WFX loot marker.", needs="api"),
    Item("M2.10", 2, "Known payload commits", "A commit published as a campaign payload commit exists in this repository."),
    Item("M2.11", 2, "PR descriptions and comments", "Pull request descriptions and comment threads carrying campaign indicators: the <!--WFX-BEGIN--> "
         "loot marker, C2 endpoints, the campaign Telegram chat or bot, payload build IDs and strings, payload and probe file names, "
         "wfx-loot-<id> artifacts, wfx- cache keys and wfx-ci-* federated credentials.", needs="api"),
    # Module 3
    Item("M3.1", 3, "Payload file names", ".ci-[a-z0-9]{6}.sh or build-audit-[a-z0-9]{6}.yml in the tree or anywhere in history."),
    Item("M3.2", 3, "Payload SHA-256", "A file whose SHA-256 equals a known payload hash."),
    Item("M3.3", 3, "Payload build IDs", "Build identifiers 7e98da49 (v1), 5d493fb2 (v2), 500cecaa (v3), ed88e342 (v4), 986335a4 (v5)."),
    Item("M3.4", 3, "Payload strings", "WF_CALLBACK, WF_CTOKEN, WF_SECRETS, WF_VARS, WF_TG_BOTS, WF_EXFIL_*, the .wfx-$$ staging folder and the callback tokens b42d70a7aab9140ca19e8249 / 15f44heehnax8jdf41yx."),
    Item("M3.5", 3, "Bulk secret serialisation", "convertToJson(variables) / toJSON(secrets) - every variable or secret serialised at once."),
    Item("M3.6", 3, "Job token exposure", "System.AccessToken / SYSTEM_ACCESSTOKEN, ACTIONS_RUNTIME_TOKEN or service-principal credentials (addSpnToEnvironment) handed to scripts."),
    Item("M3.7", 3, "Lifecycle hooks / appended script lines", "package.json preinstall/install/postinstall hooks or appended script lines that run .ci-*.sh."),
    Item("M3.8", 3, "Agent memory scraping", "Reads of /proc/*/mem or /proc/*/maps aimed at the agent worker (Agent.Worker / Runner.Worker)."),
    Item("M3.9", 3, "Injected step names", "Steps named like the injected ones ('Pass runtime', 'Restore cache xxxx') and payload workflows named 'Dependency Audit xxxx'."),
    # Module 4
    Item("M4.1", 4, "Campaign C2 endpoints in code", "194.150.166[.]244, 18.143.168[.]96, 153.75.82[.]159 (port 8080, /exfil), the precursor 45.61.182[.]54 (8080/8081), the GhostAction-era 193.32.204[.]199 and 127.0.0[.]1:1 in pipelines, scripts or history."),
    Item("M4.2", 4, "Generic exfiltration pattern", "Raw IP on port 8080 or 8081, or a POST of a gzip tarball to /exfil."),
    Item("M4.3", 4, "Agent egress to C2", "Egress / firewall / proxy logs showing connections to campaign endpoints or the exfil pattern.", scope="env", needs="logs"),
    # Module 5
    Item("M5.1", 5, "Campaign Telegram chat ID", "Chat -1004340163187 in code, history, run logs or egress logs."),
    Item("M5.2", 5, "Telegram API calls in CI", "api.telegram[.]org, /bot<token>/sendDocument|sendMessage|sendPhoto, t[.]me/, core.telegram[.]org."),
    Item("M5.3", 5, "Telegram bot tokens", "Bot-token pattern (masked to first/last 4); a campaign bot id -> CRITICAL, unknown bot -> HIGH."),
    Item("M5.4", 5, "Chat-ID pattern near Telegram calls", "-100xxxxxxxxxx chat IDs close to a Telegram call."),
    Item("M5.5", 5, "Telegram credential variables", "TG_TOKEN, TELEGRAM_BOT_TOKEN, BOT_TOKEN, CHAT_ID used in CI code."),
    Item("M5.6", 5, "Multipart document upload", "-F document=@*.tar.gz and similar multipart uploads."),
    Item("M5.7", 5, "Agent egress to Telegram", "Egress logs showing Telegram hosts or Telegram IP ranges.", scope="env", needs="logs"),
    # Module 6
    Item("M6.1", 6, "Packagist digitalelvis/neuronai-studio 3.14.3", "Compromised Packagist release in composer.lock / composer.json / vendor."),
    Item("M6.2", 6, "Go onuragtas/docker-env v1.0.278 / v1.0.280", "Compromised Go module versions in go.sum / go.mod."),
    Item("M6.3", 6, "IOC packages in lockfiles", "package-lock, yarn.lock, pnpm-lock, composer.lock, go.sum checked against every package IOC."),
    Item("M6.4", 6, "Packages published in the window by implicated maintainers", "Dependencies released since the window start by maintainers tied to Module 1/2 hits (opt-in registry lookups).", needs="registry"),
    Item("M6.5", 6, "New install scripts in dependencies", "Dependencies that gained lifecycle (install) scripts since the window start."),
    # Module 7
    Item("M7.1", 7, "AWS access keys created", "CreateAccessKey (and other IAM persistence) since the window; IAM keys created on/after the window start.", scope="env", needs="logs"),
    Item("M7.2", 7, "AWS trust-policy backdoors", "UpdateAssumeRolePolicy events; trust policies with Principal {\"AWS\": \"*\"}.", scope="env", needs="logs"),
    Item("M7.3", 7, "AWS role assumption from pipeline OIDC", "AssumeRoleWithWebIdentity by Azure DevOps (or GitHub) OIDC tokens of flagged or foreign projects, and AWS role sessions named wfx-<pid>.", scope="env", needs="logs"),
    Item("M7.4", 7, "Entra federated credentials wfx-ci-*", "Federated identity credentials named wfx-ci-*, or new pipeline-issuer credentials (vstoken / sc:// subjects); wfx-ci-* names in repository files (IaC, scripts) and PR comments.", scope="env", needs="logs"),
    Item("M7.5", 7, "Azure CLI refresh-token reuse", "Azure CLI non-interactive sign-ins from unusual / agent / IOC IPs.", scope="env", needs="logs"),
    Item("M7.6", 7, "GCP token minting from pipeline OIDC", "Service-account token minting by Azure DevOps / GitHub OIDC principals of flagged or foreign projects.", scope="env", needs="logs"),
    Item("M7.7", 7, "Vault logins / K8s token reviews from agents", "Vault auth and Kubernetes TokenReview/TokenRequest calls from agent or IOC IPs.", scope="env", needs="logs"),
    # Module 8
    Item("M8.1", 8, "Reachable secrets", "Secret variables, variable groups, secure files and service connections reachable by this repository's pipelines.", needs="api"),
    Item("M8.2", 8, "Job token scope", "System.AccessToken reach: job authorization scope, repository protection, persistCredentials."),
    Item("M8.3", 8, "Workload identity / OIDC", "Pipelines that can mint cloud tokens (workload identity federation service connections) and cloud roles that trust them."),
    Item("M8.4", 8, "Credential classes reachable", "Cloud, Docker/K8s/Vault/Terraform, npm/PyPI/NuGet/Packagist, SSH and AI credentials reachable by the pipelines."),
    Item("M8.5", 8, "Re-compromised (v1/v2 and v5)", "Hit by v1/v2 and again by v5: rotated secrets were stolen again."),
    # Module 9
    Item("M9.1", 9, "Secrets funnelled into one variable", "Several secrets concatenated into a single env var or task input."),
    Item("M9.2", 9, "Environment / credential archiving", "env | gzip, base64 of the environment, tar czf of $HOME, ~/.aws, ~/.kube, ~/.config/gcloud, ~/.azure."),
    Item("M9.3", 9, "Add -> revert within seconds", "Changes reverted within seconds under other commit messages."),
    Item("M9.4", 9, "Docs-only probe PR bursts", "Bursts of docs-only pull requests from many accounts.", needs="api"),
    Item("M9.5", 9, "Fork PR builds with secrets", "Pipelines that give secrets to pull-request builds from forks (or GitHub pull_request_target checking out the PR head).", needs="api"),
    Item("M9.6", 9, "Direct / build-service pushes", "Pushes to the default branch outside working hours by admins, bots or the build service identity; force pushes; policy bypasses."),
    Item("M9.7", 9, "New service hooks and access paths", "Service hooks to external URLs, service connections, PATs/SSH keys or extensions created since the window start.", needs="api"),
    Item("M9.8", 9, "PATs / SSH keys from new IPs", "Azure DevOps PATs or SSH keys created or used from IPs/ASNs not seen before the window (audit log).", scope="env", needs="logs"),
]

ITEM_BY_ID = {i.id: i for i in ITEMS}

HARDENING: list[Item] = [
    Item("H1", 0, "Required reviewers on pipeline files", "A branch policy requires named reviewers for azure-pipelines / template changes.", needs="api"),
    Item("H2", 0, "No direct pushes to the default branch", "A blocking minimum-reviewers policy protects the default branch; the creator's vote does not count.", needs="api"),
    Item("H3", 0, "Least-privilege job token", "Job authorization scope limited to the project, repository access protected, no persistCredentials.", needs="api"),
    Item("H4", 0, "Required checks bound to an identity", "Status-check policies name an authorised identity (or are build-validation policies), so System.AccessToken cannot forge them.", needs="api"),
    Item("H5", 0, "Scoped service connections", "No service connection is open to all pipelines; cloud connections use workload identity federation.", needs="api"),
    Item("H6", 0, "npm ci --ignore-scripts", "CI installs dependencies without running lifecycle scripts."),
    Item("H7", 0, "Pinned templates and actions", "Template repositories are pinned to a tag (refs/tags/...) or commit; third-party GitHub actions are pinned by SHA."),
]
HARDENING_BY_ID = {i.id: i for i in HARDENING}
