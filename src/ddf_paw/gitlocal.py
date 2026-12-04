"""Hardened, read-only git access.

The repository is cloned as a bare mirror: no working tree is checked out, so no
smudge/clean filters, LFS hooks or checkout hooks of the scanned repository ever run.
Credentials travel in an HTTP header supplied through GIT_CONFIG_* environment
variables, so they never appear on a command line or inside the cloned config.
"""

from __future__ import annotations

import base64
import os
import re
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from ddf_paw.models import Commit, FileChange, ScanWindow

_SEP = "\x1f"
_REC = "\x1e"


class GitError(RuntimeError):
    pass


def _sanitize(text: str, secrets: Iterable[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text


class GitRepo:
    def __init__(self, git_dir: Path, env: dict[str, str], secrets: list[str] | None = None):
        self.git_dir = git_dir
        self.env = env
        self._secrets = secrets or []

    # ------------------------------------------------------------------ plumbing

    def _cmd(self, args: list[str]) -> list[str]:
        return ["git", f"--git-dir={self.git_dir}", *args]

    def run(self, *args: str, timeout: int = 600, check: bool = True, input_text: str | None = None) -> str:
        try:
            proc = subprocess.run(
                self._cmd(list(args)),
                env=self.env,
                input=input_text.encode("utf-8") if input_text is not None else None,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitError(f"git {args[0]} timed out after {timeout}s") from exc
        if check and proc.returncode != 0:
            err = _sanitize(proc.stderr.decode("utf-8", "replace").strip(), self._secrets)
            raise GitError(f"git {args[0]} failed: {err[:500]}")
        return proc.stdout.decode("utf-8", "replace")

    def returncode(self, *args: str, timeout: int = 120) -> int:
        proc = subprocess.run(self._cmd(list(args)), env=self.env, capture_output=True, timeout=timeout)
        return proc.returncode

    # ------------------------------------------------------------------ queries

    def head_ref(self) -> str | None:
        out = self.run("symbolic-ref", "-q", "HEAD", check=False).strip()
        return out or None

    def refs(self) -> list[dict]:
        fmt = _SEP.join(
            [
                "%(refname)",
                "%(objectname)",
                "%(objecttype)",
                "%(*objectname)",
                "%(committerdate:unix)",
                "%(authorname)",
                "%(authoremail)",
                "%(*committerdate:unix)",
                "%(taggername)",
            ]
        )
        out = self.run("for-each-ref", f"--format={fmt}")
        refs = []
        for line in out.splitlines():
            f = line.split(_SEP)
            if len(f) < 9:
                continue
            ts = f[4] or f[7]
            refs.append(
                {
                    "ref": f[0],
                    "sha": f[1],
                    "type": f[2],
                    "peeled": f[3] or None,
                    "time": _ts(ts),
                    "author": f[5] or f[8] or None,
                    "author_email": f[6].strip("<>") or None,
                }
            )
        return refs

    _LOG_FORMAT = _REC + _SEP.join(["%H", "%P", "%an", "%ae", "%at", "%cn", "%ce", "%ct", "%s"])
    _DIFF_ARGS = ("--no-renames", "--raw", "--no-abbrev", "--numstat", "--no-color", "--no-ext-diff", "--no-textconv")

    def log_all(self, max_count: int, window: "ScanWindow | None" = None) -> tuple[list[Commit], bool]:
        """All commits reachable from any branch or tag, newest first, with per-file changes.

        With a window, every commit is still listed (cheap, and branch and merge analysis needs the
        whole graph), but per-file changes are computed only for commits authored or committed in it.
        """
        if window is None:
            out = self.run("-c", "core.quotePath=false", "log", "--branches", "--tags", "--date-order", *self._DIFF_ARGS,
                           f"--max-count={max_count + 1}", f"--format={self._LOG_FORMAT}", timeout=1800)
            commits = self._parse_log(out)
        else:
            out = self.run("log", "--branches", "--tags", "--date-order", "--no-color", f"--max-count={max_count + 1}",
                           f"--format={self._LOG_FORMAT}", timeout=1800)
            commits = self._parse_log(out)
            inside = [c.sha for c in commits[:max_count] if window.contains(c.commit_time) or window.contains(c.author_time)]
            if inside:
                detailed = self._parse_log(self.run(
                    "-c", "core.quotePath=false", "log", "--no-walk=unsorted", "--stdin", *self._DIFF_ARGS,
                    f"--format={self._LOG_FORMAT}", input_text="\n".join(inside) + "\n", timeout=1800))
                files = {c.sha: c.files for c in detailed}
                for c in commits:
                    c.files = files.get(c.sha, c.files)
        truncated = len(commits) > max_count
        return commits[:max_count], truncated

    @staticmethod
    def _parse_log(out: str) -> list[Commit]:
        commits: list[Commit] = []
        for record in out.split(_REC):
            if not record.strip():
                continue
            lines = record.split("\n")
            head = lines[0].split(_SEP)
            if len(head) < 9:
                continue
            commit = Commit(
                sha=head[0],
                parents=head[1].split() if head[1] else [],
                author=head[2],
                author_email=head[3],
                author_time=_ts(head[4]) or datetime.fromtimestamp(0, timezone.utc),
                committer=head[5],
                committer_email=head[6],
                commit_time=_ts(head[7]) or datetime.fromtimestamp(0, timezone.utc),
                subject=_SEP.join(head[8:]),
            )
            by_path: dict[str, FileChange] = {}
            for line in lines[1:]:
                if not line:
                    continue
                if line.startswith(":"):
                    meta, _, path = line.partition("\t")
                    bits = meta[1:].split()
                    if len(bits) < 5:
                        continue
                    path = _unquote(path)
                    fc = FileChange(
                        status=bits[4][0],
                        path=path,
                        old_mode=bits[0],
                        new_mode=bits[1],
                        old_blob=bits[2],
                        new_blob=bits[3],
                    )
                    by_path[path] = fc
                    commit.files.append(fc)
                else:
                    m = _NUMSTAT.match(line)
                    if m:
                        path = _unquote(m.group(3))
                        fc = by_path.get(path)
                        if fc is not None:
                            if m.group(1) == "-":
                                fc.binary = True
                            else:
                                fc.added = int(m.group(1))
                                fc.deleted = int(m.group(2))
            commits.append(commit)
        return commits

    def grep_messages(self, terms: list[str], max_count: int) -> dict[str, str]:
        """Full messages (subject and body) of the commits on any branch or tag whose message contains one of
        the terms - fixed strings, case-insensitive. git does the search; only matching commits come back."""
        if not terms:
            return {}
        out = self.run("log", "--branches", "--tags", "--no-color", "--regexp-ignore-case", "--fixed-strings",
                       f"--max-count={max_count}", *(f"--grep={t}" for t in terms), f"--format={_REC}%H{_SEP}%B",
                       timeout=1800)
        found = {}
        for record in out.split(_REC):
            sha, sep, message = record.partition(_SEP)
            if sep and sha.strip():
                found[sha.strip()] = message.strip()[:20_000]
        return found

    def merged_into(self, target_ref: str) -> set[str]:
        out = self.run("for-each-ref", f"--merged={target_ref}", "--format=%(refname)", "refs/heads", check=False)
        return {line.strip() for line in out.splitlines() if line.strip()}

    def ahead_behind(self, base: str, ref: str) -> tuple[int, int] | None:
        out = self.run("rev-list", "--left-right", "--count", f"{base}...{ref}", check=False).split()
        if len(out) != 2:
            return None
        behind, ahead = int(out[0]), int(out[1])
        return ahead, behind

    def is_ancestor(self, older: str, newer: str) -> bool | None:
        code = self.returncode("merge-base", "--is-ancestor", older, newer)
        if code == 0:
            return True
        if code == 1:
            return False
        return None

    def existing_objects(self, shas: Iterable[str]) -> set[str]:
        shas = [s for s in shas if s]
        if not shas:
            return set()
        out = self.run("cat-file", "--batch-check=%(objectname) %(objecttype)", input_text="\n".join(shas) + "\n", check=False)
        found = set()
        for line in out.splitlines():
            bits = line.split()
            if len(bits) == 2 and bits[1] != "missing":
                found.add(bits[0])
        return found

    def blob_sizes(self, shas: Iterable[str]) -> dict[str, int]:
        shas = list(shas)
        if not shas:
            return {}
        out = self.run(
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            input_text="\n".join(shas) + "\n",
            check=False,
            timeout=1800,
        )
        sizes = {}
        for line in out.splitlines():
            bits = line.split()
            if len(bits) == 3 and bits[1] == "blob":
                sizes[bits[0]] = int(bits[2])
        return sizes

    def tree_blobs(self, ref: str) -> dict[str, str]:
        """Map blob sha -> path for every file in the tree of `ref`."""
        out = self.run("-c", "core.quotePath=false", "ls-tree", "-r", "-z", "--full-tree", ref, check=False, timeout=600)
        blobs: dict[str, str] = {}
        for entry in out.split("\0"):
            if not entry:
                continue
            meta, _, path = entry.partition("\t")
            bits = meta.split()
            if len(bits) == 3 and bits[1] == "blob":
                blobs.setdefault(bits[2], path)
        return blobs

    def changed_paths(self, a: str, b: str) -> list[str] | None:
        out = self.run("-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", "--no-ext-diff", a, b, check=False)
        if out is None:
            return None
        return [line for line in out.splitlines() if line]

    def read_blobs(self, shas: list[str]) -> Iterator[tuple[str, bytes]]:
        """Stream blob contents via a single `git cat-file --batch` process."""
        if not shas:
            return
        proc = subprocess.Popen(
            self._cmd(["cat-file", "--batch"]),
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def feed() -> None:
            try:
                for sha in shas:
                    proc.stdin.write((sha + "\n").encode())
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

        writer = threading.Thread(target=feed, daemon=True)
        writer.start()
        try:
            stdout = proc.stdout
            while True:
                header = stdout.readline()
                if not header:
                    break
                bits = header.decode("utf-8", "replace").split()
                if len(bits) < 2 or bits[1] == "missing":
                    continue
                size = int(bits[2]) if len(bits) > 2 else 0
                data = stdout.read(size)
                stdout.read(1)  # trailing LF
                if bits[1] == "blob":
                    yield bits[0], data
        finally:
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()
            writer.join(timeout=5)


_NUMSTAT = re.compile(r"^(\d+|-)\t(\d+|-)\t(.*)$")


def _ts(value: str) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(value), timezone.utc)
    except (TypeError, ValueError):
        return None


def _unquote(path: str) -> str:
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        try:
            return path[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
        except (UnicodeError, ValueError):
            return path[1:-1]
    return path


# ---------------------------------------------------------------------- cloning


def build_env(work_dir: Path, auth_header: str | None, allow_file: bool) -> dict[str, str]:
    """Environment for every git invocation: isolated config, no prompts, no hooks."""
    work_dir.mkdir(parents=True, exist_ok=True)
    empty_cfg = work_dir / "empty.gitconfig"
    empty_cfg.write_text("", encoding="utf-8")
    hooks_dir = work_dir / "no-hooks"
    hooks_dir.mkdir(exist_ok=True)

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") or k.upper() in {"GIT_SSL_CAINFO", "GIT_SSL_CAPATH"}}
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(empty_cfg),
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GCM_INTERACTIVE": "never",
            "GIT_ASKPASS": "",
            "SSH_ASKPASS": "",
        }
    )
    config = [
        ("core.hooksPath", str(hooks_dir)),
        ("core.askPass", ""),
        ("credential.helper", ""),
        ("protocol.allow", "never"),
        ("protocol.https.allow", "always"),
        ("protocol.file.allow", "always" if allow_file else "never"),
        ("core.longpaths", "true"),
        ("core.fsmonitor", "false"),
        ("http.followRedirects", "initial"),
    ]
    if auth_header:
        config.append(("http.extraHeader", f"Authorization: {auth_header}"))
    env["GIT_CONFIG_COUNT"] = str(len(config))
    for i, (key, value) in enumerate(config):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    return env


def basic_auth_header(username: str, token: str) -> str:
    return "Basic " + base64.b64encode(f"{username}:{token}".encode()).decode()


SNAPSHOT_BRANCH = "snapshot"
SNAPSHOT_AUTHOR = "Folder snapshot"


def snapshot_folder(folder: Path, dest: Path, env: dict[str, str], timeout: int) -> tuple[GitRepo, list[str]]:
    """Record the files of a plain folder as one commit in a new bare repository.

    The folder is only read: the index and objects live in `dest`. .gitignore files in the folder
    are honoured as git would; a nested git repository is recorded as a link, without its files.
    Returns the repository and coverage notes for the report.
    """
    dest.mkdir(parents=True, exist_ok=True)
    init = subprocess.run(["git", "init", "--bare", "--quiet", str(dest)], env=env, capture_output=True, timeout=120)
    if init.returncode != 0:
        raise GitError(f"git init failed: {init.stderr.decode('utf-8', 'replace')[:300]}")
    repo = GitRepo(dest, env)
    notes: list[str] = []
    cmd = ["git", f"--git-dir={dest}", f"--work-tree={folder}", "add", "--all", "--ignore-errors", "--", "."]
    try:
        proc = subprocess.run(cmd, cwd=str(folder), env=env, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"Reading the folder timed out after {timeout}s (DDF_CLONE_TIMEOUT).") from exc
    err = proc.stderr.decode("utf-8", "replace")
    if proc.returncode != 0:
        unreadable = [ln for ln in err.splitlines() if ln.startswith(("error:", "warning: could not"))]
        if not (dest / "index").exists():
            raise GitError(f"Could not read the folder: {err.strip()[:500]}")
        notes.append(f"{len(unreadable) or 'Some'} file(s) in the folder could not be read and were skipped.")
    nested = sorted({m.group(1) for m in re.finditer(r"adding embedded git repository: (.+)", err)})
    if nested:
        shown = ", ".join(nested[:5]) + (f" and {len(nested) - 5} more" if len(nested) > 5 else "")
        notes.append(f"{len(nested)} nested git repositor{'y was' if len(nested) == 1 else 'ies were'} not included ({shown}). "
                     "Scan each one as its own local folder for its history and files.")
    tree = repo.run("write-tree").strip()
    stamp = str(int(datetime.now(timezone.utc).timestamp())) + " +0000"
    ident = {
        "GIT_AUTHOR_NAME": SNAPSHOT_AUTHOR, "GIT_AUTHOR_EMAIL": "snapshot@ddf-paw.invalid", "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": SNAPSHOT_AUTHOR, "GIT_COMMITTER_EMAIL": "snapshot@ddf-paw.invalid", "GIT_COMMITTER_DATE": stamp,
    }
    proc = subprocess.run(repo._cmd(["commit-tree", tree, "-m", f"Snapshot of {folder.name or folder}"]),
                          env={**env, **ident}, capture_output=True, timeout=120)
    if proc.returncode != 0:
        raise GitError(f"git commit-tree failed: {proc.stderr.decode('utf-8', 'replace')[:300]}")
    commit = proc.stdout.decode().strip()
    repo.run("update-ref", f"refs/heads/{SNAPSHOT_BRANCH}", commit)
    repo.run("symbolic-ref", "HEAD", f"refs/heads/{SNAPSHOT_BRANCH}")
    (dest / "index").unlink(missing_ok=True)
    return repo, notes


def clone_mirror(clone_url: str, dest: Path, env: dict[str, str], timeout: int, secrets: list[str]) -> GitRepo:
    """Fetch every branch and tag into a bare repository.

    Only refs/heads/* and refs/tags/* are fetched: hosts such as GitHub also publish
    refs/pull/* for every fork's pull request, which is not repository content.
    """
    dest.mkdir(parents=True, exist_ok=True)
    init = subprocess.run(["git", "init", "--bare", "--quiet", str(dest)], env=env, capture_output=True, timeout=120)
    if init.returncode != 0:
        raise GitError(f"git init failed: {init.stderr.decode('utf-8', 'replace')[:300]}")
    repo = GitRepo(dest, env, secrets)
    repo.run("config", "remote.origin.url", clone_url)
    repo.run("config", "--add", "remote.origin.fetch", "+refs/heads/*:refs/heads/*")
    repo.run("config", "--add", "remote.origin.fetch", "+refs/tags/*:refs/tags/*")
    repo.run("config", "remote.origin.tagOpt", "--no-tags")
    try:
        proc = subprocess.run(repo._cmd(["fetch", "--quiet", "--prune", "origin"]), env=env, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"Clone timed out after {timeout}s") from exc
    if proc.returncode != 0:
        err = _sanitize(proc.stderr.decode("utf-8", "replace").strip(), secrets)
        lowered = err.lower()
        if "authentication" in lowered or "403" in lowered or "401" in lowered or "could not read username" in lowered:
            raise GitError(
                "Clone was refused: authentication required. Sign in with Microsoft Entra ID (Code: Read) or set DDF_GIT_TOKEN. "
                f"Details: {err[:300]}"
            )
        if "dubious ownership" in lowered:
            raise GitError(
                "Git refuses to read this repository because another user account owns it. Run DDF-Paw as the folder's "
                f"owner (in Docker, set `user:` to the owner's uid). Details: {err[:300]}"
            )
        if "not found" in lowered or "does not exist" in lowered or "does not appear to be a git repository" in lowered:
            raise GitError(f"Repository not found (or no access): {err[:300]}")
        raise GitError(f"Clone failed: {err[:500]}")
    head = repo.run("ls-remote", "--symref", "origin", "HEAD", check=False, timeout=120)
    for line in head.splitlines():
        if line.startswith("ref: ") and line.endswith("	HEAD"):
            repo.run("symbolic-ref", "HEAD", line[5:].split("	")[0], check=False)
            break
    return repo
