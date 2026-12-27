"""Advisory drafts and their submission to GitHub.

A draft is prepared by a read-only Claude job (or written by hand), reviewed and edited by a person
on the web, then submitted here *deterministically*: the exact reviewed text is sent with `gh api`.
No model is involved in the submission itself.

Guard rails:
- The destination must be in the configured allow-list (`--submit-repo`); with an empty list
  submission is off. Nothing else can widen it at request time.
- A destination that is not the finding's own repository is a TEST submission: "[TEST]" is put in
  the summary and a banner in the description, and findings.json is left untouched.
- The same finding is not submitted twice to the same destination.
- A report refused by GitHub's rate limit is queued (see pvr_queue) and sent again once the
  limit window has passed; a send whose outcome is unknown is never repeated automatically.
- A private vulnerability report ("report") is only sent after GitHub confirms PVR is enabled on
  the destination. If it is off, or GitHub cannot be asked, nothing is sent; there is no fallback
  to a public pull request.
- A real submission adds a line to the Disclosure Timeline of the target's CVE draft, as /vuln-pr does.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import pvr_queue, writer
from .scanner import Finding, Project
from .store import Store

ECOSYSTEMS = ["actions", "composer", "erlang", "go", "maven", "npm", "nuget", "other", "pip", "pub",
              "rubygems", "rust", "swift"]
GH_SEVERITIES = ["critical", "high", "medium", "low"]
METHODS = pvr_queue.ENDPOINTS
REPO_NAME = pvr_queue.REPO_NAME

DRAFT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "summary": {"type": "string", "description": "One line, at most 120 characters"},
        "description": {"type": "string", "description": "Markdown body of the advisory"},
        "severity": {"type": "string", "enum": GH_SEVERITIES},
        "cvss_vector": {"type": "string", "description": "CVSS:3.1/... or empty"},
        "cwe_ids": {"type": "array", "items": {"type": "string"}},
        "ecosystem": {"type": "string", "enum": ECOSYSTEMS},
        "package_name": {"type": "string"},
        "vulnerable_version_range": {"type": "string"},
        "patched_versions": {"type": "string"},
        "vulnerable_functions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "description", "severity", "cwe_ids", "ecosystem", "package_name",
                 "vulnerable_version_range"],
}


class AdvisoryError(writer.WriteError):
    pass


@dataclass
class SubmitConfig:
    repos: list[str] = field(default_factory=list)   # allow-list of owner/repo
    account: str | None = None                       # gh account to submit as (gh auth token --user)
    gh_bin: str = "gh"
    timeout: int = 60
    autosend: bool = False                           # send due queue entries in the background
    autosend_interval: int = 60                      # seconds between queue checks

    def allowed(self, destination: str) -> bool:
        return destination.lower() in {r.lower() for r in self.repos}


# ── drafts ────────────────────────────────────────────────────────────────

def draft_path(project: Project, finding_id: str) -> Path:
    return project.path / "report" / f"{finding_id}-advisory-draft.json"


def validate_draft(data: dict) -> dict:
    if not isinstance(data, dict):
        raise AdvisoryError("bản nháp phải là JSON object")

    def text(key, max_len, required=True):
        v = str(data.get(key) or "").strip()
        if required and not v:
            raise AdvisoryError(f"{key}: không được để trống")
        if len(v) > max_len:
            raise AdvisoryError(f"{key}: dài quá {max_len} ký tự")
        return v

    def str_list(key, pattern=None):
        raw = data.get(key) or []
        if isinstance(raw, str):
            raw = [x for x in re.split(r"[,\n]", raw)]
        items = [str(x).strip() for x in raw if str(x).strip()]
        if pattern:
            bad = [x for x in items if not re.fullmatch(pattern, x)]
            if bad:
                raise AdvisoryError(f"{key}: giá trị không hợp lệ {bad}")
        return items[:50]

    clean = {
        "summary": text("summary", 1024).replace("\n", " "),
        "description": text("description", 65_000),
        "severity": text("severity", 10).lower(),
        "cvss_vector": text("cvss_vector", 200, required=False),
        "cwe_ids": str_list("cwe_ids", r"CWE-\d+"),
        "ecosystem": text("ecosystem", 20).lower(),
        "package_name": text("package_name", 200),
        "vulnerable_version_range": text("vulnerable_version_range", 200),
        "patched_versions": text("patched_versions", 200, required=False),
        "vulnerable_functions": str_list("vulnerable_functions"),
    }
    if clean["severity"] not in GH_SEVERITIES:
        raise AdvisoryError(f"severity phải là một trong {GH_SEVERITIES}")
    if clean["ecosystem"] not in ECOSYSTEMS:
        raise AdvisoryError(f"ecosystem phải là một trong {ECOSYSTEMS}")
    if clean["cvss_vector"] and not re.fullmatch(r"CVSS:3\.[01]/[A-Z]{1,3}:[A-Z](/[A-Z]{1,3}:[A-Z])+", clean["cvss_vector"]):
        raise AdvisoryError("cvss_vector phải có dạng CVSS:3.1/AV:N/AC:L/…")
    return clean


def load_draft(project: Project, finding_id: str) -> dict | None:
    path = draft_path(project, finding_id)
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None


def save_draft(store: Store, project: Project, finding_id: str, data: dict, actor: str) -> dict:
    if not project.finding(finding_id):
        raise writer.NotFound(f"Không có finding {finding_id}")
    clean = validate_draft(data)
    path = draft_path(project, finding_id)
    with writer.target_lock(store, project.path):
        if path.is_symlink():
            raise AdvisoryError(f"{path.name} là symlink, không ghi")
        writer.atomic_write(path, (json.dumps(clean, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    store.log_event(project.path, finding_id, "advisory_draft", {"file": f"report/{path.name}"}, actor)
    return clean


# ── disclosure timeline in the CVE draft ─────────────────────────────────

_TIMELINE = re.compile(r"^#{2,3}\s*Disclosure Timeline\s*$", re.I | re.M)


def timeline_file(project: Project, finding_id: str) -> Path | None:
    """The CVE draft whose Disclosure Timeline gets the line: the finding's own draft if there is
    one, else report/CVE-draft.md. None when the target has no draft (nothing is created)."""
    report = project.path / "report"
    for name in (f"{finding_id}-CVE-draft.md", f"CVE-draft-{finding_id}.md", "CVE-draft.md"):
        path = report / name
        if path.is_file() and not path.is_symlink():
            return path
    return None


def add_timeline_line(text: str, day: str, event: str) -> str:
    """Add one event under "## Disclosure Timeline": a table row if the section has a table,
    a bullet otherwise; the section is appended if it does not exist."""
    event = event.replace("|", "\\|").replace("\n", " ")
    m = _TIMELINE.search(text)
    if not m:
        return text.rstrip("\n") + f"\n\n## Disclosure Timeline\n\n| Date | Event |\n|---|---|\n| {day} | {event} |\n"
    start = m.end()
    nxt = re.search(r"^#{1,3}\s", text[start:], re.M)
    end = start + nxt.start() if nxt else len(text)
    section = text[start:end]
    lines = section.split("\n")
    rows = [i for i, line in enumerate(lines) if line.lstrip().startswith("|")]
    if rows:
        lines.insert(rows[-1] + 1, f"| {day} | {event} |")
    else:
        bullets = [i for i, line in enumerate(lines) if line.lstrip().startswith(("- ", "* "))]
        at = bullets[-1] + 1 if bullets else len(lines) - (1 if lines and lines[-1] == "" else 0)
        lines.insert(at, f"- {day}: {event}")
    section = "\n".join(lines)
    if nxt and not section.endswith("\n\n"):
        section = section.rstrip("\n") + "\n\n"
    return text[:start] + section + text[end:]


def record_timeline(store: Store, project: Project, finding_id: str, event: str, actor: str) -> str | None:
    """Returns the file that got the line (relative), or None when there is no CVE draft."""
    path = timeline_file(project, finding_id)
    if path is None:
        return None
    with writer.target_lock(store, project.path):
        text = path.read_text(encoding="utf-8", errors="replace")
        writer.atomic_write(path, add_timeline_line(text, date.today().isoformat(), event).encode("utf-8"))
    rel = path.relative_to(project.path).as_posix()
    store.log_event(project.path, finding_id, "timeline", {"file": rel, "event": event}, actor)
    return rel


# ── submission ────────────────────────────────────────────────────────────

def project_repo(project: Project) -> str | None:
    m = re.match(r"^https://github\.com/([^/]+/[^/]+?)/?$", project.repo_url or "")
    return m.group(1) if m else None


def submission_mode(project: Project, destination: str) -> str:
    own = project_repo(project)
    return "real" if own and own.lower() == destination.lower() else "test"


def build_payload(draft: dict, project: Project, finding: Finding, mode: str) -> dict:
    summary, description = draft["summary"], draft["description"]
    if mode == "test":
        summary = "[TEST] " + summary
        description = (f"> **TEST submission from Vuln Tracker** — not a report for this repository.\n"
                       f"> Original target: `{project.name}` · finding `{finding.id}`.\n\n" + description)
    vuln = {
        "package": {"ecosystem": draft["ecosystem"], "name": draft["package_name"]},
        "vulnerable_version_range": draft["vulnerable_version_range"],
    }
    if draft.get("patched_versions"):
        vuln["patched_versions"] = draft["patched_versions"]
    if draft.get("vulnerable_functions"):
        vuln["vulnerable_functions"] = draft["vulnerable_functions"]
    payload = {"summary": summary[:1024], "description": description, "vulnerabilities": [vuln],
               "cwe_ids": draft.get("cwe_ids") or []}
    # GitHub takes either a CVSS vector or a severity, not both
    if draft.get("cvss_vector"):
        payload["cvss_vector_string"] = draft["cvss_vector"]
    else:
        payload["severity"] = draft["severity"]
    return payload


def _gh_env(config: SubmitConfig) -> dict:
    """Environment for gh that acts as `config.account`, and only as that account.

    The token comes from gh's keyring (`gh auth token --user`) or, for an account that is only
    provided through the environment, from GITHUB_TOKEN/GH_TOKEN. Either way GitHub must confirm
    the login before anything is sent; there is no fallback to another account."""
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
    if not config.account:
        raise AdvisoryError("Chưa cấu hình tài khoản GitHub để submit (VULN_GH_ACCOUNT hoặc --submit-account)")
    r = subprocess.run([config.gh_bin, "auth", "token", "--user", config.account], env=env,
                       capture_output=True, text=True, timeout=config.timeout, stdin=subprocess.DEVNULL)
    token = r.stdout.strip() if r.returncode == 0 else ""
    source = "keyring"
    if not token:
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        source = "biến môi trường GH_TOKEN/GITHUB_TOKEN"
    if not token:
        raise AdvisoryError(f"Không có token cho tài khoản {config.account} (keyring hoặc GITHUB_TOKEN)")
    env["GH_TOKEN"] = token
    r = subprocess.run([config.gh_bin, "api", "user", "--jq", ".login"], env=env, capture_output=True,
                       text=True, timeout=config.timeout, stdin=subprocess.DEVNULL)
    login = r.stdout.strip()
    if r.returncode != 0 or login != config.account:
        raise AdvisoryError(f"Token lấy từ {source} thuộc về '{login or '?'}', không phải {config.account}; "
                            f"dừng để không submit bằng nhầm tài khoản")
    return env


def _check_destination(config: SubmitConfig, destination: str, method: str) -> None:
    if not REPO_NAME.fullmatch(destination or ""):
        raise AdvisoryError("repo đích phải có dạng owner/repo")
    if not config.allowed(destination):
        raise AdvisoryError(f"{destination} không nằm trong danh sách được phép submit "
                            f"({', '.join(config.repos) or 'trống: submit đang tắt'})")
    if method not in METHODS:
        raise AdvisoryError(f"method phải là một trong {list(METHODS)}")


def check_pvr(config: SubmitConfig, destination: str, env: dict) -> None:
    """Raise unless GitHub confirms private vulnerability reporting is on for `destination`."""
    try:
        enabled = pvr_queue.check_pvr(config.gh_bin, destination, env, config.timeout)
    except pvr_queue.QueueError as e:
        raise AdvisoryError(f"Không kiểm tra được private vulnerability reporting của {destination}: {e}. "
                            f"Chưa gửi gì; thử lại sau.") from None
    if not enabled:
        raise AdvisoryError(f"{destination} chưa bật private vulnerability reporting nên GitHub sẽ không nhận báo cáo. "
                            f"Chưa gửi gì. Tracker không chuyển sang pull request công khai (sẽ làm lộ lỗ hổng): "
                            f"dùng kênh trong SECURITY.md của repo (ví dụ /vuln-email), hoặc chờ maintainer bật PVR.")


def _already_sent(store: Store, project: Project, finding: Finding, destination: str, mode: str) -> str | None:
    for s in store.submissions(project.path, finding.id):
        if s["ok"] and s["destination"].lower() == destination.lower():
            return s["url"] or s["ghsa_id"] or "?"
    if mode == "real" and finding.get("advisory_url"):
        return str(finding.get("advisory_url"))
    return None


def _send(store: Store, config: SubmitConfig, project: Project, finding: Finding, destination: str, method: str,
          mode: str, payload: dict, actor: str, queued_by: str, fix_branch: str | None = None,
          expect_queued_at: str | None = None) -> tuple[pvr_queue.Outcome, dict | None, dict | None]:
    """Send through the queue module; record the result. Returns (outcome, submission record, queue entry)."""
    env = _gh_env(config)
    if method == "report":
        check_pvr(config, destination, env)
    outcome, entry = pvr_queue.attempt(
        project.path, finding_id=finding.id, repo=destination, method=method, mode=mode, account=config.account,
        payload=payload, gh_bin=config.gh_bin, env=env, timeout=config.timeout, queued_by=queued_by,
        severity=finding.severity, fix_branch=fix_branch, expect_queued_at=expect_queued_at)
    if outcome.result == pvr_queue.GONE:
        return outcome, None, None
    ok = outcome.result == pvr_queue.SENT
    error = outcome.error
    if outcome.result in (pvr_queue.RATE_LIMITED, pvr_queue.DEFERRED):
        error = f"{error} — đã đưa vào hàng đợi, gửi lại sau {outcome.retry_at}"
    record = None
    if outcome.result != pvr_queue.DEFERRED:      # a deferred report never reached GitHub
        record = store.add_submission(actor, project.path, finding.id, destination, method, mode, ok,
                                      outcome.ghsa_id, outcome.url, error)
    store.log_event(project.path, finding.id, "advisory_submit" if ok else "advisory_queue",
                    {"destination": destination, "method": method, "mode": mode, "ok": ok, "url": outcome.url,
                     "result": outcome.result, "error": error,
                     "not_before": entry.get("not_before") if entry else None}, actor)
    if ok and mode == "real":
        changes = {"status": "DISCLOSED", "advisory_url": outcome.url}
        if fix_branch and not finding.get("fix_branch"):
            changes["fix_branch"] = fix_branch
        if project.has_index:
            writer.update_finding(store, project, finding.id, changes, actor)
        kind = "private report" if method == "report" else "repository advisory draft"
        record_timeline(store, project, finding.id,
                        f"{finding.id} advisory submitted ({kind}, by {config.account}): {outcome.url or outcome.ghsa_id}",
                        actor)
    return outcome, record, entry


def submit(store: Store, config: SubmitConfig, project: Project, finding_id: str, destination: str,
           method: str, actor: str, allow_other_channel: bool = False) -> dict:
    """Submit the reviewed draft. Returns {"result": ..., "submission": ..., "queue": ...}.

    A rate-limited report is not an error: it is queued and the result says so."""
    destination = (destination or "").strip()
    _check_destination(config, destination, method)
    finding = project.finding(finding_id)
    if not finding:
        raise writer.NotFound(f"Không có finding {finding_id}")
    draft = load_draft(project, finding_id)
    if draft is None:
        raise AdvisoryError("Chưa có bản nháp advisory cho finding này")
    draft = validate_draft(draft)
    mode = submission_mode(project, destination)
    if sent := _already_sent(store, project, finding, destination, mode):
        raise writer.Conflict(f"{finding_id} đã được submit lên {destination} ({sent}); không submit trùng")
    if mode == "real" and finding.reported_via and not allow_other_channel:
        raise writer.Conflict(f"{finding_id} đã được gửi thật qua {', '.join(finding.reported_via)} "
                              f"(report/disclosure-log.md). Chỉ gửi thêm qua GitHub khi vendor yêu cầu: đánh dấu ô "
                              f"xác nhận gửi thêm kênh.")
    queued = pvr_queue.read_entry(project.path, finding_id, destination)
    if queued and queued["status"] == pvr_queue.WAITING:
        raise writer.Conflict(f"{finding_id} → {destination} đang trong hàng đợi, sẽ gửi sau {queued['not_before']}; "
                              f"không gửi thêm bản thứ hai")
    if queued and queued.get("reason") == pvr_queue.UNKNOWN:
        raise writer.Conflict(f"Lần gửi trước của {finding_id} → {destination} không rõ kết quả, GitHub có thể đã tạo "
                              f"báo cáo. Kiểm tra trên GitHub rồi dùng 'Gửi lại' hoặc 'Xóa' trong hàng đợi.")

    payload = build_payload(draft, project, finding, mode)
    outcome, record, entry = _send(store, config, project, finding, destination, method, mode, payload, actor,
                                   queued_by=actor, fix_branch=finding.get("fix_branch") or None)
    if mode == "real" and outcome.result in (pvr_queue.RATE_LIMITED, pvr_queue.DEFERRED):
        record_timeline(store, project, finding.id,
                        f"{finding.id} chưa gửi được (rate limit) — xem report/pvr-queue/, "
                        f"gửi lại sau {outcome.retry_at}", actor)
    if outcome.result in (pvr_queue.REJECTED, pvr_queue.UNKNOWN):
        hint = ("" if outcome.result == pvr_queue.REJECTED else
                " — không rõ GitHub đã nhận chưa; đã ghi vào hàng đợi để bạn kiểm tra, sẽ không tự gửi lại")
        raise AdvisoryError(f"Submit thất bại: {outcome.error}{hint}")
    return {"result": outcome.result, "submission": record, "queue": entry}


# ── the queue, from the tracker's side ────────────────────────────────────

def queue_blockers(config: SubmitConfig, project: Project, entry: dict) -> list[str]:
    """Why the tracker would not send this entry (empty list: it may)."""
    why = []
    if not config.allowed(entry["repo"]):
        why.append(f"{entry['repo']} chưa nằm trong --submit-repo")
    if entry.get("account") and config.account and entry["account"] != config.account:
        why.append(f"xếp hàng cho tài khoản {entry['account']}, tracker đang submit bằng {config.account}")
    if entry.get("mode") and entry["mode"] != submission_mode(project, entry["repo"]):
        why.append(f"chế độ khi xếp hàng ({entry['mode']}) khác chế độ hiện tại "
                   f"({submission_mode(project, entry['repo'])})")
    finding = project.finding(entry["finding_id"])
    if not finding:
        why.append(f"không còn finding {entry['finding_id']}")
    elif entry.get("mode", "real") == "real" and finding.reported_via:
        why.append(f"đã gửi thật qua {', '.join(finding.reported_via)} (disclosure-log.md); gửi thêm qua GitHub "
                   f"thì phải làm tay")
    return why


def send_queued(store: Store, config: SubmitConfig, project: Project, finding_id: str, destination: str, actor: str,
                checked_not_created: bool = False, force_now: bool = False) -> dict:
    """Send a queued entry with exactly the payload that was queued."""
    entry = pvr_queue.read_entry(project.path, finding_id, destination)
    if not entry:
        raise writer.NotFound(f"Không có {finding_id} → {destination} trong hàng đợi")
    _check_destination(config, entry["repo"], entry["method"])
    if blockers := queue_blockers(config, project, entry):
        raise AdvisoryError("Không gửi được: " + "; ".join(blockers))
    if entry["status"] == pvr_queue.WAITING and not force_now and not pvr_queue.is_due(entry):
        raise writer.Conflict(f"Chưa tới lúc gửi lại: {finding_id} → {destination} sau {entry['not_before']}")
    if entry.get("reason") == pvr_queue.UNKNOWN and not checked_not_created:
        raise AdvisoryError("Lần gửi trước không rõ kết quả. Hãy xem trên GitHub, và chỉ đánh dấu "
                            "'đã kiểm tra, báo cáo chưa được tạo' khi chắc chắn.")
    finding = project.finding(finding_id)
    if sent := _already_sent(store, project, finding, entry["repo"], entry.get("mode", "real")):
        with pvr_queue.queue_lock(project.path):
            pvr_queue.remove(project.path, finding_id, entry["repo"])
        store.log_event(project.path, finding_id, "advisory_queue",
                        {"destination": entry["repo"], "result": "dropped", "error": f"đã gửi trước đó: {sent}"}, actor)
        raise writer.Conflict(f"{finding_id} đã được gửi lên {entry['repo']} ({sent}); đã bỏ khỏi hàng đợi")
    outcome, record, new_entry = _send(store, config, project, finding, entry["repo"], entry["method"],
                                       entry.get("mode", "real"), entry["payload"], actor,
                                       queued_by=entry.get("queued_by", actor), fix_branch=entry.get("fix_branch"),
                                       expect_queued_at=entry["queued_at"])
    if outcome.result == pvr_queue.GONE:
        raise writer.Conflict("Mục này vừa được gửi hoặc xóa ở nơi khác")
    return {"result": outcome.result, "submission": record, "queue": new_entry, "error": outcome.error}


def remove_queued(store: Store, project: Project, finding_id: str, destination: str, actor: str) -> None:
    with pvr_queue.queue_lock(project.path):
        if not pvr_queue.remove(project.path, finding_id, destination):
            raise writer.NotFound(f"Không có {finding_id} → {destination} trong hàng đợi")
    store.log_event(project.path, finding_id, "advisory_queue",
                    {"destination": destination, "result": "removed"}, actor)


class QueueWorker:
    """Sends due queue entries in the background: one per repository per round, most severe first,
    only to allowed repositories, as the configured account, and never an 'unknown' one."""

    def __init__(self, store: Store, config: SubmitConfig, load_projects):
        self.store, self.config, self.load_projects = store, config, load_projects
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not (self.config.autosend and self.config.repos) or self._thread:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="pvr-queue", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop.wait(self.config.autosend_interval):
            try:
                self.run_once()
            except Exception as e:                      # keep the worker alive
                print(f"pvr-queue: {e}", file=sys.stderr)

    def run_once(self) -> list[tuple[str, str, str]]:
        """Returns (finding_id, repo, result) for each entry it tried."""
        done = []
        for project in self.load_projects():
            tried_repos: set[str] = set()
            for entry in sorted(pvr_queue.load_entries(project.path), key=pvr_queue.sort_key):
                repo = entry["repo"].lower()
                if repo in tried_repos or not pvr_queue.is_due(entry):
                    continue
                if queue_blockers(self.config, project, entry):
                    continue
                tried_repos.add(repo)
                try:
                    result = send_queued(self.store, self.config, project, entry["finding_id"], entry["repo"],
                                         "queue")["result"]
                except writer.WriteError as e:
                    result = f"error: {e}"
                done.append((entry["finding_id"], entry["repo"], result))
        return done
