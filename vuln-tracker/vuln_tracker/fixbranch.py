"""A local fix branch for one finding: Claude edits, the tracker commits, nothing is pushed.

1. plan()/check(): the target must be a git checkout and the finding VERIFIED. The branch is named
   fix/<finding id>-<short name of the finding file> and must not exist yet.
2. prepare(): `git worktree add` checks the branch out from the target's HEAD into the tracker's own
   data folder. The user's checkout (its branch, files, findings/, report/) is not touched.
3. The job (Read/Edit/Write/Glob/Grep, no Bash, so it cannot run git) edits files in that worktree.
   In a container the target is mounted read-only and only the worktree is writable.
4. finish(): the tracker commits whatever changed, with the message Claude returned and the
   Co-Authored-By trailer from VULN_COAUTHOR, and records fix_branch in findings.json.
5. cleanup(): always. The worktree goes; the branch stays only if it got a commit.

Nothing here talks to a remote. git runs on the host with hooks, fsmonitor and every transport
switched off, and with --git-dir/--work-tree spelled out: the worktree's own `.git` pointer file
was writable by the job, so it is not trusted.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from . import writer
from .scanner import Finding, Project
from .store import Store

COMMIT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "fixed": {"type": "boolean", "description": "false when no safe fix was made (and no file was changed)"},
        "commit_title": {"type": "string", "description": "English, at most 72 characters"},
        "commit_body": {"type": "string", "description": "English: what was wrong, why the fix is correct and minimal"},
        "summary": {"type": "string", "description": "Short summary for the reviewer"},
        "files_changed": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["fixed", "commit_title", "commit_body", "summary", "files_changed"],
}

GIT_SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "protocol.allow=never",
            "-c", "core.sshCommand=false", "-c", "credential.helper=", "--no-pager"]
MAX_DIFF_BYTES = 400_000


class FixBranchError(ValueError):
    pass


@dataclass
class Plan:
    target: str          # the user's checkout
    finding_id: str
    branch: str
    worktree: str        # where the branch is checked out for the job
    base: str | None = None        # commit the branch starts from (set by prepare)
    admin_dir: str | None = None   # .git/worktrees/<name> of the worktree (set by prepare)

    @property
    def state_file(self) -> Path:
        return Path(self.worktree).with_suffix(".json")


def _env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_SSH_COMMAND": "false",
                "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
    return env


def git(*args: str, cwd: Path | str | None = None, check: bool = True, timeout: int = 300) -> str:
    try:
        r = subprocess.run(["git", *GIT_SAFE, *args], cwd=cwd, env=_env(), capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise FixBranchError("Không tìm thấy lệnh git trên máy") from None
    except subprocess.TimeoutExpired:
        raise FixBranchError(f"git {args[0]} chạy quá {timeout} giây") from None
    if check and r.returncode != 0:
        raise FixBranchError(f"git {args[0]}: {(r.stderr or r.stdout).strip()[:500]}")
    return r.stdout


def _wt_git(plan: Plan, *args: str, check: bool = True) -> str:
    return git(f"--git-dir={plan.admin_dir}", f"--work-tree={plan.worktree}", *args, cwd=plan.worktree, check=check)


def branch_name(finding: Finding) -> str:
    stem = Path(finding.md_rel).stem if finding.md_rel else finding.id
    if not stem.upper().startswith(finding.id.upper()):
        stem = f"{finding.id}-{stem}"
    slug = re.sub(r"[^a-z0-9]+", "-", stem.lower()).strip("-")[:60].rstrip("-")
    return f"fix/{slug or finding.id.lower()}"


def plan(project: Project, finding: Finding, worktree_root: Path) -> Plan:
    return Plan(target=str(project.path.resolve()), finding_id=finding.id, branch=branch_name(finding),
                worktree=str(worktree_root.resolve() / project.slug / finding.id))


def branch_exists(target: Path | str, branch: str) -> bool:
    return git("-C", str(target), "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}^{{commit}}",
               check=False).strip() != ""


def check(project: Project, finding: Finding, worktree_root: Path) -> Plan:
    """Everything that can be checked before the job is queued. Returns the plan."""
    if str(finding.get("status_verify_vuln") or "").upper() != "VERIFIED":
        raise FixBranchError(f"{finding.id} chưa VERIFIED: chỉ tạo nhánh fix cho lỗi đã xác nhận động "
                             f"(status_verify_vuln = {finding.get('status_verify_vuln') or 'trống'})")
    if finding.get("fix_branch"):
        raise FixBranchError(f"{finding.id} đã có fix_branch = {finding.get('fix_branch')}. "
                             f"Xóa trường này ở trang finding nếu muốn tạo lại")
    target = project.path.resolve()
    if not (target / ".git").is_dir():
        raise FixBranchError(f"{target} không phải bản clone git (không có thư mục .git)")
    top = git("-C", str(target), "rev-parse", "--show-toplevel", check=False).strip()
    if not top or Path(top).resolve() != target:
        raise FixBranchError(f"{target} không phải gốc của một repo git")
    if not git("-C", str(target), "rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False).strip():
        raise FixBranchError("Repo chưa có commit nào (HEAD trống)")
    p = plan(project, finding, worktree_root)
    git("check-ref-format", "--branch", p.branch)
    if branch_exists(target, p.branch):
        raise FixBranchError(f"Đã có nhánh {p.branch} trong {target}. Xóa hoặc đổi tên nó trước "
                             f"(git branch -D {p.branch})")
    if Path(p.worktree).exists() or p.state_file.exists():
        raise FixBranchError(f"{finding.id} đang có một job tạo nhánh fix chưa dọn xong ({p.worktree})")
    return p


def prepare(p: Plan) -> Plan:
    """Create the branch and check it out in a separate worktree."""
    target = Path(p.target)
    Path(p.worktree).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    p.base = git("-C", str(target), "rev-parse", "HEAD^{commit}").strip()
    p.state_file.write_text(json.dumps(asdict(p)))          # so cleanup works even after a crash
    try:
        git("-C", str(target), "worktree", "add", "--quiet", "-b", p.branch, p.worktree, p.base)
        # where git keeps this worktree's HEAD/index: read now, while the worktree is still ours
        admin = git("rev-parse", "--absolute-git-dir", cwd=p.worktree).strip()
        common = (target / ".git").resolve()
        if Path(admin).resolve().parent != common / "worktrees":
            raise FixBranchError(f"worktree trỏ tới {admin}, không phải {common}/worktrees/…")
        p.admin_dir = admin
        p.state_file.write_text(json.dumps(asdict(p)))
    except BaseException:
        cleanup(p)
        raise
    return p


def finish(store: Store, project: Project, p: Plan, output: dict | None, actor: str) -> dict:
    """Commit the job's changes on the branch. Returns what was committed."""
    if not isinstance(output, dict):
        raise FixBranchError("job không trả về thông tin commit có cấu trúc")
    changed = _wt_git(p, "status", "--porcelain=v1", "--untracked-files=all", "--ignored=no").splitlines()
    if not output.get("fixed"):
        why = str(output.get("summary") or "").strip()[:500]
        raise FixBranchError("Claude không đưa ra bản sửa" + (f": {why}" if why else "")
                             + (" (các thay đổi dở dang đã bị bỏ)" if changed else ""))
    if not changed:
        raise FixBranchError("Claude báo đã sửa nhưng không có file nào thay đổi")
    title = " ".join(str(output.get("commit_title") or "").split())[:100]
    body = str(output.get("commit_body") or "").strip()[:5000]
    if not title:
        raise FixBranchError("Thiếu commit_title")
    _wt_git(p, "add", "--all", "--", ".")
    cmd = ["commit", "--quiet", "--no-verify", "-m", title]
    if body:
        cmd += ["-m", body]
    if coauthor := os.environ.get("VULN_COAUTHOR", "").strip():
        cmd += ["--trailer", f"Co-Authored-By: {coauthor}"]
    _wt_git(p, *cmd)
    commit = _wt_git(p, "rev-parse", "HEAD").strip()
    files = [f for f in _wt_git(p, "diff", "--name-only", "--no-ext-diff", f"{p.base}..{commit}").splitlines() if f]
    stat = _wt_git(p, "diff", "--shortstat", "--no-ext-diff", f"{p.base}..{commit}").strip()
    info = {"branch": p.branch, "commit": commit, "base": p.base, "files": files, "stat": stat,
            "summary": str(output.get("summary") or "")[:2000]}
    if project.has_index:
        writer.update_finding(store, project, p.finding_id, {"fix_branch": p.branch}, actor)
    store.log_event(project.path, p.finding_id, "fix_branch", info, actor)
    return info


def cleanup(p: Plan) -> None:
    """Remove the worktree; drop the branch if it never got a commit."""
    target = Path(p.target)
    if (target / ".git").is_dir():
        git("-C", str(target), "worktree", "remove", "--force", "--force", p.worktree, check=False)
        if p.base and branch_exists(target, p.branch):
            tip = git("-C", str(target), "rev-parse", f"refs/heads/{p.branch}", check=False).strip()
            if tip == p.base:
                git("-C", str(target), "branch", "-D", "--quiet", p.branch, check=False)
        git("-C", str(target), "worktree", "prune", check=False)
    shutil.rmtree(p.worktree, ignore_errors=True)
    p.state_file.unlink(missing_ok=True)


def cleanup_stale(worktree_root: Path) -> int:
    """At startup: finish cleaning up after jobs a previous process left behind."""
    n = 0
    for state in sorted(worktree_root.glob("*/*.json")) if worktree_root.is_dir() else []:
        try:
            cleanup(Plan(**json.loads(state.read_text())))
            n += 1
        except (ValueError, TypeError, OSError, FixBranchError):
            continue
    return n


def diff(project: Project, branch: str) -> tuple[str, str, bool]:
    """(log, diff, truncated) of a branch against the checkout's HEAD, for review on the web."""
    target = project.path.resolve()
    if not (target / ".git").is_dir():
        raise FixBranchError("Target không phải bản clone git")
    git("check-ref-format", "--branch", branch)
    if not branch_exists(target, branch):
        raise FixBranchError(f"Không có nhánh {branch} trong {target}")
    ref = f"refs/heads/{branch}"
    log = git("-C", str(target), "log", "--no-color", "--format=%h %an <%ae>%n  %ad%n  %s%n", "--date=iso",
              f"HEAD..{ref}", "--")
    text = git("-C", str(target), "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--stat", "--patch",
               f"HEAD...{ref}", "--")
    return log, text[:MAX_DIFF_BYTES], len(text) > MAX_DIFF_BYTES
