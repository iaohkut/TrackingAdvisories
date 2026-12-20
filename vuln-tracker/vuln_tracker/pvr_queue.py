"""Queue for GitHub private vulnerability reports (PVR) that could not be sent yet.

Since 2026-10-01 GitHub rate-limits new private vulnerability reports: 25 per reporter per 24 h
across repositories, 5 per reporter per repository, and by default 10 per repository from all
reporters combined. A report that hits a limit is not created; it has to be sent again later.

This module is the one place that sends a report and decides what a failure means. It is used by
the tracker and, through its command line, by the vuln-* skills. It needs only the standard
library, so a skill can run it with a plain `python3 <path>/pvr_queue.py ...`.

The queue lives on disk, next to the research data, one JSON file per finding and destination:

    <target>/report/pvr-queue/<FINDING_ID>.<owner>.<repo>.json

Outcomes of a send:
  sent          GitHub returned a GHSA id. Any queue entry for it is removed.
  rate_limited  GitHub refused because of a rate limit. Nothing was created. The entry waits
                ("waiting") until `not_before`, then may be sent again.
  deferred      Not sent at all: another report to the same repository was rate-limited and its
                window has not passed yet. The entry waits like a rate-limited one.
  rejected      Any other 4xx. Nothing was created; fix the cause, then send again.
  unknown       Timeout, 5xx, network error or a reply without a GHSA id. GitHub may have
                created the report. It is never sent again automatically: a person has to look
                on GitHub first, otherwise the maintainer gets a duplicate.

Other channels: a finding already sent for real by email (a "Sent" row in
report/disclosure-log.md, written by /vuln-email) is not sent again through GitHub unless asked
explicitly. Before /vuln-email sends a finding, it withdraws the finding's waiting entries to
report/pvr-queue/withdrawn/, and restores them if the email could not be sent.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = "vuln-pvr-queue/1"
QUEUE_SUBDIR = Path("report") / "pvr-queue"
WITHDRAWN = "withdrawn"                           # subfolder of the queue, never sent from
DISCLOSURE_LOG = Path("report") / "disclosure-log.md"
ENDPOINTS = {
    # repository owner/admin: creates a private draft advisory on the repository
    "draft": "repos/{repo}/security-advisories",
    # external reporter: private vulnerability report (needs PVR enabled on the repository)
    "report": "repos/{repo}/security-advisories/reports",
}
REPO_NAME = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$")
FINDING_ID = re.compile(r"^[A-Z]+-\d+$")          # VULN-001, CHAIN-001
PVR_WINDOW = timedelta(hours=24)                  # GitHub's PVR limits reset 24 h after they start
API_WINDOW = timedelta(hours=1)                   # the general REST API limits reset hourly
_RATE_LIMIT_TEXT = re.compile(r"rate.?limit|try again later|too many (?:reports|requests)|abuse", re.I)
_API_LIMIT_TEXT = re.compile(r"API rate limit|secondary rate limit", re.I)
_HTTP_STATUS = re.compile(r"\(HTTP (\d{3})\)")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

SENT, RATE_LIMITED, DEFERRED, REJECTED, UNKNOWN, GONE = (
    "sent", "rate_limited", "deferred", "rejected", "unknown", "gone")
WAITING, FAILED = "waiting", "failed"             # entry status


class QueueError(Exception):
    pass


@dataclass
class Outcome:
    result: str
    ghsa_id: str | None = None
    url: str | None = None
    http_status: int | None = None
    error: str | None = None
    retry_at: str | None = None                   # ISO time, for rate_limited / deferred

    def to_dict(self) -> dict:
        return asdict(self)


# ── time ──────────────────────────────────────────────────────────────────

def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def parse_time(value) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── what did GitHub say? ──────────────────────────────────────────────────

def classify(returncode: int | None, stdout: str, stderr: str, now: datetime | None = None,
             timed_out: bool = False) -> Outcome:
    """Turn the result of `gh api --method POST ...` into an Outcome.

    gh prints the response body on stdout and `gh: <message> (HTTP <status>)` on stderr."""
    now = now or now_utc()
    if timed_out:
        return Outcome(UNKNOWN, error="hết thời gian chờ gh; GitHub có thể đã nhận báo cáo")
    try:
        body = json.loads(stdout) if stdout.strip() else None
    except ValueError:
        body = None
    body = body if isinstance(body, dict) else None
    if returncode == 0:
        if body and body.get("ghsa_id"):
            return Outcome(SENT, ghsa_id=str(body["ghsa_id"]), url=body.get("html_url"))
        return Outcome(UNKNOWN, error="GitHub trả lời thành công nhưng không có ghsa_id")

    status = None
    found = _HTTP_STATUS.findall(stderr or "")
    if found:
        status = int(found[-1])
    elif body and str(body.get("status", "")).isdigit():
        status = int(body["status"])
    message = str((body or {}).get("message") or "").strip()
    details = (body or {}).get("errors")
    if isinstance(details, list) and details:
        message += " — " + "; ".join(str(d.get("message", d)) if isinstance(d, dict) else str(d) for d in details)
    text = " ".join(x for x in (message, (stderr or "").strip()) if x) or (stdout or "").strip()
    error = (f"HTTP {status}: " if status else "") + (text or "gh lỗi không rõ lý do")
    error = error[:1000]

    if status == 429 or (status in (403, 422) and _RATE_LIMIT_TEXT.search(text)):
        window = API_WINDOW if _API_LIMIT_TEXT.search(text) else PVR_WINDOW
        return Outcome(RATE_LIMITED, http_status=status, error=error, retry_at=iso(now + window))
    if status is not None and 400 <= status < 500:
        return Outcome(REJECTED, http_status=status, error=error)
    return Outcome(UNKNOWN, http_status=status, error=error)


def post(gh_bin: str, method: str, repo: str, payload: dict, env: dict | None = None, timeout: int = 60,
         now: datetime | None = None) -> Outcome:
    cmd = [gh_bin, "api", "--method", "POST", ENDPOINTS[method].format(repo=repo), "--input", "-"]
    try:
        r = subprocess.run(cmd, input=json.dumps(payload), env=env, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return classify(None, "", "", now, timed_out=True)
    except OSError as e:
        return Outcome(REJECTED, error=f"không chạy được gh: {e}")
    return classify(r.returncode, r.stdout, r.stderr, now)


def check_pvr(gh_bin: str, repo: str, env: dict | None = None, timeout: int = 60) -> bool:
    """True/False when GitHub answers; QueueError otherwise (never guess: a wrong False would send
    the skill down the public-PR path)."""
    try:
        r = subprocess.run([gh_bin, "api", f"repos/{repo}/private-vulnerability-reporting"], env=env,
                           capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise QueueError(f"không hỏi được GitHub: {e}") from None
    if r.returncode != 0:
        raise QueueError((r.stderr or r.stdout).strip()[:500] or f"gh thoát với mã {r.returncode}")
    try:
        enabled = json.loads(r.stdout).get("enabled")
    except (ValueError, AttributeError):
        enabled = None
    if not isinstance(enabled, bool):
        raise QueueError(f"GitHub trả lời không có trường enabled: {r.stdout.strip()[:200]}")
    return enabled


# ── the queue on disk ─────────────────────────────────────────────────────

def queue_dir(target: Path) -> Path:
    return Path(target) / QUEUE_SUBDIR


def _check_ids(finding_id: str, repo: str) -> None:
    if not FINDING_ID.fullmatch(finding_id or ""):
        raise QueueError(f"finding id không hợp lệ: {finding_id!r}")
    if not REPO_NAME.fullmatch(repo or ""):
        raise QueueError(f"repo phải có dạng owner/repo: {repo!r}")


def entry_path(target: Path, finding_id: str, repo: str) -> Path:
    _check_ids(finding_id, repo)
    owner, name = repo.split("/")
    return queue_dir(target) / f"{finding_id}.{owner}.{name}.json"


@contextmanager
def queue_lock(target: Path):
    """Serialises everything that reads-then-sends, between the tracker and the skills."""
    d = queue_dir(target)
    d.mkdir(parents=True, exist_ok=True)
    with open(d / ".lock", "a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _valid(entry) -> bool:
    return (isinstance(entry, dict) and entry.get("schema") == SCHEMA
            and FINDING_ID.fullmatch(str(entry.get("finding_id", ""))) is not None
            and REPO_NAME.fullmatch(str(entry.get("repo", ""))) is not None
            and entry.get("method") in ENDPOINTS and isinstance(entry.get("payload"), dict)
            and entry.get("status") in (WAITING, FAILED))


def read_entry(target: Path, finding_id: str, repo: str) -> dict | None:
    path = entry_path(target, finding_id, repo)
    if not path.is_file() or path.is_symlink():
        return None
    try:
        entry = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    return entry if _valid(entry) else None


def load_entries(target: Path, invalid: list | None = None) -> list[dict]:
    d = queue_dir(target)
    if not d.is_dir():
        return []
    out = []
    for path in sorted(d.glob("*.json")):
        if path.name.startswith("."):          # files being written
            continue
        try:
            entry = None if path.is_symlink() else json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            entry = None
        if _valid(entry):
            out.append(entry)
        elif invalid is not None:
            invalid.append(path.name)
    return out


def _write(path: Path, entry: dict) -> None:
    if path.is_symlink():
        raise QueueError(f"{path.name} là symlink, không ghi")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(entry, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def remove(target: Path, finding_id: str, repo: str) -> bool:
    path = entry_path(target, finding_id, repo)
    if path.is_file() or path.is_symlink():
        path.unlink()
        return True
    return False


def sent_by_other_channel(target: Path, finding_id: str) -> list[str]:
    """Channels through which the finding was really sent, from report/disclosure-log.md
    (| Date | VULN-ID | Channel | Recipient | Status |; "Sent" counts, "Test" does not)."""
    log = Path(target) / DISCLOSURE_LOG
    if not log.is_file():
        return []
    channels = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.strip().startswith("|") else []
        if len(cells) < 5 or cells[1] != finding_id:
            continue
        status = cells[4].lower()
        if "sent" in status and "test" not in status:
            channels.append(cells[2])
    return channels


def withdraw(target: Path, finding_id: str, reason: str, repo: str | None = None,
             allow_unknown: bool = False, now: datetime | None = None) -> list[dict]:
    """Move the finding's queue entries to the withdrawn/ subfolder, so nothing sends them.
    An entry whose last send had an unknown outcome is refused unless allow_unknown:
    GitHub may already hold that report."""
    if not FINDING_ID.fullmatch(finding_id or ""):
        raise QueueError(f"finding id không hợp lệ: {finding_id!r}")
    now = now or now_utc()
    with queue_lock(target):
        entries = [e for e in load_entries(target) if e["finding_id"] == finding_id
                   and (repo is None or e["repo"].lower() == repo.lower())]
        unknown = [e for e in entries if e.get("reason") == UNKNOWN]
        if unknown and not allow_unknown:
            raise QueueError(f"{finding_id} → {', '.join(e['repo'] for e in unknown)}: lần gửi PVR trước không rõ "
                             f"kết quả, GitHub có thể đã có báo cáo. Kiểm tra trên GitHub trước.")
        out = []
        for e in entries:
            e = {**e, "withdrawn_at": iso(now), "withdraw_reason": reason}
            src = entry_path(target, e["finding_id"], e["repo"])
            _write(queue_dir(target) / WITHDRAWN / src.name, e)
            src.unlink()
            out.append(e)
        return out


def restore(target: Path, finding_id: str) -> list[dict]:
    """Undo withdraw(): put the finding's withdrawn entries back in the queue."""
    if not FINDING_ID.fullmatch(finding_id or ""):
        raise QueueError(f"finding id không hợp lệ: {finding_id!r}")
    d = queue_dir(target) / WITHDRAWN
    out = []
    with queue_lock(target):
        for path in sorted(d.glob(f"{finding_id}.*.json")) if d.is_dir() else []:
            try:
                e = json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if not _valid(e) or e["finding_id"] != finding_id:
                continue
            dest = entry_path(target, finding_id, e["repo"])
            if dest.exists():
                raise QueueError(f"{dest.name} đã có trong hàng đợi, không ghi đè")
            e.pop("withdrawn_at", None)
            e.pop("withdraw_reason", None)
            _write(dest, e)
            path.unlink()
            out.append(e)
    return out


def is_due(entry: dict, now: datetime | None = None) -> bool:
    if entry.get("status") != WAITING:
        return False
    nb = parse_time(entry.get("not_before"))
    return nb is None or nb <= (now or now_utc())


def blocked_until(target: Path, repo: str, now: datetime | None = None, ignore: str | None = None) -> datetime | None:
    """Latest time until which `repo` is known to be rate-limited, from the entries that were
    actually refused with a rate limit (not the ones merely deferred behind them)."""
    now = now or now_utc()
    latest = None
    for e in load_entries(target):
        if e["repo"].lower() != repo.lower() or e.get("reason") != RATE_LIMITED or e["finding_id"] == ignore:
            continue
        nb = parse_time(e.get("not_before"))
        if nb and nb > now and (latest is None or nb > latest):
            latest = nb
    return latest


def sort_key(entry: dict):
    return (SEVERITY_ORDER.get(str(entry.get("severity") or "").lower(), 9), entry.get("queued_at") or "",
            entry["finding_id"])


def _record(target: Path, outcome: Outcome, *, finding_id: str, repo: str, method: str, mode: str,
            account: str | None, payload: dict, queued_by: str, severity: str | None, fix_branch: str | None,
            now: datetime) -> dict:
    path = entry_path(target, finding_id, repo)
    entry = read_entry(target, finding_id, repo) or {
        "schema": SCHEMA, "finding_id": finding_id, "repo": repo, "queued_at": iso(now),
        "queued_by": queued_by, "attempts": 0, "last_attempt_at": None,
    }
    entry.update({"method": method, "mode": mode, "account": account, "payload": payload,
                  "severity": severity or entry.get("severity"),
                  "fix_branch": fix_branch or entry.get("fix_branch")})
    if outcome.result != DEFERRED:
        entry["attempts"] = int(entry.get("attempts") or 0) + 1
        entry["last_attempt_at"] = iso(now)
    if outcome.result in (RATE_LIMITED, DEFERRED):
        entry.update(status=WAITING, reason=outcome.result, not_before=outcome.retry_at)
    else:
        entry.update(status=FAILED, reason=outcome.result, not_before=None)
    entry.update(last_error=outcome.error, http_status=outcome.http_status)
    _write(path, entry)
    return entry


def attempt(target: Path, *, finding_id: str, repo: str, method: str, mode: str, account: str | None,
            payload: dict, gh_bin: str, env: dict | None = None, timeout: int = 60, queued_by: str = "?",
            severity: str | None = None, fix_branch: str | None = None, expect_queued_at: str | None = None,
            now: datetime | None = None) -> tuple[Outcome, dict | None]:
    """Send one report, or queue it. Returns the outcome and the queue entry (None once sent).

    expect_queued_at: when sending an entry from the queue, the entry must still be there and be
    the same one; if someone else has sent or removed it meanwhile, nothing is sent (GONE)."""
    _check_ids(finding_id, repo)
    if method not in ENDPOINTS:
        raise QueueError(f"method phải là một trong {list(ENDPOINTS)}")
    now = now or now_utc()
    common = dict(finding_id=finding_id, repo=repo, method=method, mode=mode, account=account, payload=payload,
                  queued_by=queued_by, severity=severity, fix_branch=fix_branch, now=now)
    with queue_lock(target):
        if expect_queued_at is not None:
            current = read_entry(target, finding_id, repo)
            if not current or current.get("queued_at") != expect_queued_at:
                return Outcome(GONE, error="mục này không còn trong hàng đợi"), None
        until = blocked_until(target, repo, now, ignore=finding_id)
        if until:
            outcome = Outcome(DEFERRED, retry_at=iso(until),
                              error=f"{repo} đang bị rate limit tới {iso(until)}; chưa gửi")
            return outcome, _record(target, outcome, **common)
        outcome = post(gh_bin, method, repo, payload, env, timeout, now)
        if outcome.result == SENT:
            remove(target, finding_id, repo)
            return outcome, None
        return outcome, _record(target, outcome, **common)


# ── command line, for the skills ──────────────────────────────────────────

EXIT_SENT, EXIT_USAGE, EXIT_CHECK_FAILED, EXIT_WAITING, EXIT_FAILED = 0, 1, 2, 3, 4


def _advisory_url_in_index(target: Path, finding_id: str) -> str | None:
    try:
        data = json.loads((Path(target) / "findings" / "findings.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    for e in data.get("findings", []) if isinstance(data, dict) else []:
        if isinstance(e, dict) and str(e.get("id")) == finding_id and e.get("advisory_url"):
            return str(e["advisory_url"])
    return None


def _verify_login(gh_bin: str, account: str) -> None:
    r = subprocess.run([gh_bin, "api", "user", "--jq", ".login"], capture_output=True, text=True, timeout=60,
                       stdin=subprocess.DEVNULL)
    login = r.stdout.strip()
    if r.returncode != 0 or login != account:
        raise QueueError(f"GH_TOKEN hiện tại thuộc về '{login or '?'}', không phải {account}; dừng để không "
                         f"submit bằng nhầm tài khoản")


def _print(outcome: Outcome, entry: dict | None, target: Path) -> None:
    out = outcome.to_dict()
    if entry is not None:
        out["queue_file"] = str(entry_path(target, entry["finding_id"], entry["repo"]))
        out["status"], out["not_before"], out["attempts"] = entry["status"], entry.get("not_before"), entry["attempts"]
    print(json.dumps(out, ensure_ascii=False, indent=2))


def _exit_code(outcome: Outcome) -> int:
    return {SENT: EXIT_SENT, RATE_LIMITED: EXIT_WAITING, DEFERRED: EXIT_WAITING}.get(outcome.result, EXIT_FAILED)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pvr_queue.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--gh", default=os.environ.get("GH_BIN", "/usr/bin/gh"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check-pvr", help="in true/false; thoát mã 2 nếu không hỏi được GitHub")
    c.add_argument("repo")

    s = sub.add_parser("submit", help="gửi một báo cáo; bị rate limit thì đưa vào hàng đợi")
    s.add_argument("--target", required=True, type=Path)
    s.add_argument("--id", required=True, dest="finding_id")
    s.add_argument("--repo", required=True)
    s.add_argument("--payload", required=True, type=Path)
    s.add_argument("--method", default="report", choices=list(ENDPOINTS))
    s.add_argument("--mode", default="real", choices=["real", "test"])
    s.add_argument("--account", default=os.environ.get("VULN_GH_ACCOUNT"))
    s.add_argument("--severity")
    s.add_argument("--fix-branch")
    s.add_argument("--queued-by", default="skill")

    r = sub.add_parser("retry", help="gửi lại một mục trong hàng đợi (đúng nội dung đã lưu)")
    r.add_argument("--target", required=True, type=Path)
    r.add_argument("--id", required=True, dest="finding_id")
    r.add_argument("--repo", required=True)
    r.add_argument("--account", default=os.environ.get("VULN_GH_ACCOUNT"))
    r.add_argument("--checked-not-created", action="store_true",
                   help="đã xem trên GitHub và chắc chắn báo cáo chưa được tạo (bắt buộc với mục 'unknown')")

    ls = sub.add_parser("list", help="liệt kê hàng đợi của một target")
    ls.add_argument("--target", required=True, type=Path)

    w = sub.add_parser("withdraw", help="rút các báo cáo của một finding khỏi hàng đợi (vd. trước khi gửi email)")
    w.add_argument("--target", required=True, type=Path)
    w.add_argument("--id", required=True, dest="finding_id")
    w.add_argument("--repo")
    w.add_argument("--reason", required=True)
    w.add_argument("--checked-not-created", action="store_true",
                   help="rút cả mục 'unknown' (đã xem trên GitHub, báo cáo chưa được tạo)")

    rs = sub.add_parser("restore", help="trả lại các báo cáo đã rút của một finding vào hàng đợi")
    rs.add_argument("--target", required=True, type=Path)
    rs.add_argument("--id", required=True, dest="finding_id")

    for sp in (s, r):
        sp.add_argument("--allow-other-channel", action="store_true",
                        help="vẫn gửi qua GitHub dù finding đã được gửi thật qua kênh khác (disclosure-log.md), "
                             "vd. vendor yêu cầu")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "check-pvr":
            if not REPO_NAME.fullmatch(args.repo):
                raise QueueError("repo phải có dạng owner/repo")
            try:
                print("true" if check_pvr(args.gh, args.repo) else "false")
            except QueueError as e:
                print(f"❌ Không kiểm tra được PVR của {args.repo}: {e}", file=sys.stderr)
                return EXIT_CHECK_FAILED
            return 0

        if args.cmd == "list":
            now = now_utc()
            entries = sorted(load_entries(args.target), key=sort_key)
            for e in entries:
                e = {k: v for k, v in e.items() if k != "payload"}
                e["due"] = is_due(e, now)
                print(json.dumps(e, ensure_ascii=False))
            return 0

        target = args.target.resolve()
        if not (target / "findings").is_dir():
            raise QueueError(f"{target} không phải target (thiếu findings/)")

        if args.cmd == "withdraw":
            out = withdraw(target, args.finding_id, args.reason, args.repo, args.checked_not_created)
            print(json.dumps([{k: v for k, v in e.items() if k != "payload"} for e in out], ensure_ascii=False))
            return 0
        if args.cmd == "restore":
            out = restore(target, args.finding_id)
            print(json.dumps([{k: v for k, v in e.items() if k != "payload"} for e in out], ensure_ascii=False))
            return 0

        def other_channels(finding_id: str, mode: str) -> None:
            channels = sent_by_other_channel(target, finding_id) if mode == "real" else []
            if channels and not args.allow_other_channel:
                raise QueueError(f"{finding_id} đã được gửi thật qua {', '.join(channels)} (report/disclosure-log.md); "
                                 f"không gửi thêm qua GitHub. Nếu vendor yêu cầu, chạy lại với --allow-other-channel")

        if args.cmd in ("submit", "retry") and not args.account:
            raise QueueError("thiếu tài khoản GitHub: đặt VULN_GH_ACCOUNT hoặc --account LOGIN")

        if args.cmd == "submit":
            _check_ids(args.finding_id, args.repo)
            existing = read_entry(target, args.finding_id, args.repo)
            if existing:
                raise QueueError(f"{args.finding_id} → {args.repo} đã nằm trong hàng đợi "
                                 f"({existing['status']}/{existing.get('reason')}); dùng lệnh retry")
            if args.mode == "real" and (url := _advisory_url_in_index(target, args.finding_id)):
                raise QueueError(f"{args.finding_id} đã có advisory_url = {url}; không gửi trùng")
            other_channels(args.finding_id, args.mode)
            payload = json.loads(args.payload.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or not payload.get("summary"):
                raise QueueError("payload phải là JSON object có summary")
            _verify_login(args.gh, args.account)
            outcome, entry = attempt(target, finding_id=args.finding_id, repo=args.repo, method=args.method,
                                     mode=args.mode, account=args.account, payload=payload, gh_bin=args.gh,
                                     queued_by=args.queued_by, severity=args.severity or payload.get("severity"),
                                     fix_branch=args.fix_branch)
            _print(outcome, entry, target)
            return _exit_code(outcome)

        if args.cmd == "retry":
            entry = read_entry(target, args.finding_id, args.repo)
            if not entry:
                raise QueueError(f"không có {args.finding_id} → {args.repo} trong hàng đợi")
            if entry.get("account") and entry["account"] != args.account:
                raise QueueError(f"mục này được xếp hàng cho tài khoản {entry['account']}, không phải {args.account}")
            if entry["status"] == WAITING and not is_due(entry):
                print(f"⏳ Chưa tới lúc gửi lại: {entry['finding_id']} → {entry['repo']} sau {entry['not_before']}",
                      file=sys.stderr)
                return EXIT_WAITING
            if entry["status"] == FAILED and entry.get("reason") == UNKNOWN and not args.checked_not_created:
                print("❌ Lần gửi trước không rõ kết quả: GitHub có thể đã tạo báo cáo. Kiểm tra trang Security của "
                      "repo (hoặc hỏi maintainer); chỉ khi chắc chắn chưa có thì chạy lại với --checked-not-created",
                      file=sys.stderr)
                return EXIT_FAILED
            if entry.get("mode") == "real" and (url := _advisory_url_in_index(target, entry["finding_id"])):
                raise QueueError(f"{entry['finding_id']} đã có advisory_url = {url}; không gửi trùng")
            other_channels(entry["finding_id"], entry.get("mode", "real"))
            _verify_login(args.gh, args.account)
            outcome, new_entry = attempt(target, finding_id=entry["finding_id"], repo=entry["repo"],
                                         method=entry["method"], mode=entry.get("mode", "real"),
                                         account=entry.get("account"), payload=entry["payload"], gh_bin=args.gh,
                                         queued_by=entry.get("queued_by", "skill"), severity=entry.get("severity"),
                                         fix_branch=entry.get("fix_branch"), expect_queued_at=entry["queued_at"])
            _print(outcome, new_entry, target)
            return _exit_code(outcome)
    except QueueError as e:
        print(f"❌ {e}", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
