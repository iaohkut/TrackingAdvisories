"""Write changes back into a target's own files, safely, while the vuln-* skills may write too.

- Every write holds an exclusive lock (per target, kept in the data dir, not in the target).
- findings.json is re-read under the lock and only the requested fields of one entry change,
  so a skill's concurrent edits to other findings or fields are not lost.
- Callers may pass the etag they read; if the file changed since, the write is refused.
- Files are replaced atomically (temp file + rename) and keep their JSON style
  (indent 2, ASCII escaping only if the file was pure ASCII, trailing newline).
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import date, timedelta
from pathlib import Path

from . import scanner
from .scanner import DISCLOSURE_WINDOW_DAYS, SEVERITIES, Project
from .store import Store

MAX_REPORT_BYTES = 1024 * 1024
MAX_NOTE_CHARS = 10_000
REPORT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.md$")


class WriteError(Exception):
    status = 400


class NotFound(WriteError):
    status = 404


class Conflict(WriteError):
    status = 409

    def __init__(self, message: str, current_etag: str | None = None):
        super().__init__(message)
        self.current_etag = current_etag


# ── field validation ──────────────────────────────────────────────────────

def _enum(*values):
    def check(v):
        if v not in values:
            raise WriteError(f"phải là một trong {list(values)}")
        return v
    return check


def _optional(pattern: str, hint: str, max_len: int = 300):
    rx = re.compile(pattern)

    def check(v):
        if v in (None, ""):
            return None
        if not isinstance(v, str) or len(v) > max_len or not rx.fullmatch(v.strip()):
            raise WriteError(hint)
        return v.strip()
    return check


def _optional_date(v):
    if v in (None, ""):
        return None
    try:
        return date.fromisoformat(str(v).strip()).isoformat()
    except ValueError:
        raise WriteError("phải là ngày dạng YYYY-MM-DD") from None


CHOICES = {
    "status": ["CANDIDATE", "CONFIRMED", "DISCLOSED"],
    "status_verify_vuln": ["NOT_VERIFIED", "VERIFIED", "NOT_REPRODUCIBLE"],
    "severity": list(SEVERITIES),
}
DATE_FIELDS = ("vendor_ack_date", "fix_released_date", "disclosure_deadline")

EDITABLE = {
    "status": _enum(*CHOICES["status"]),
    "status_verify_vuln": _enum(*CHOICES["status_verify_vuln"]),
    "severity": _enum(*CHOICES["severity"]),
    "advisory_url": _optional(r"https://\S+", "phải là URL https://…", 500),
    "cve_id": _optional(r"CVE-\d{4}-\d{4,}", "phải có dạng CVE-YYYY-NNNN"),
    "vendor_ack_date": _optional_date,
    "fix_released_date": _optional_date,
    "disclosure_deadline": _optional_date,
    "fix_branch": _optional(r"[\w./-]+", "tên branch không hợp lệ", 200),
    "affected_versions": _optional(r"[^\n]+", "không được xuống dòng", 200),
}


def validate_changes(changes: dict) -> dict:
    if not isinstance(changes, dict) or not changes:
        raise WriteError("không có thay đổi nào")
    unknown = sorted(set(changes) - set(EDITABLE))
    if unknown:
        raise WriteError(f"không được sửa trường {unknown}; chỉ được sửa {sorted(EDITABLE)}")
    clean = {}
    for key, value in changes.items():
        try:
            clean[key] = EDITABLE[key](value)
        except WriteError as e:
            raise WriteError(f"{key}: {e}") from None
    return clean


# ── low-level file helpers ────────────────────────────────────────────────

def etag_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def current_etag(project: Project) -> str | None:
    index = project.path / "findings" / "findings.json"
    return etag_of(index.read_bytes()) if index.is_file() else None


@contextmanager
def target_lock(store: Store, target: Path):
    with open(store.lock_path(target), "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _dump_like(original: bytes | None, data: dict) -> bytes:
    ascii_only = original is None or original.isascii()
    text = json.dumps(data, indent=2, ensure_ascii=ascii_only)
    if original is None or original.endswith(b"\n"):
        text += "\n"
    return text.encode("utf-8")


def _set_md_status(md_path: Path, status: str) -> bool:
    """Rewrite the status word in a finding .md (both the "## Status" and "**Status**:" shapes)."""
    text = md_path.read_text(encoding="utf-8")
    new, n = re.subn(r"(^##\s*Status\s*\n+\s*\**\s*)([A-Za-z_]+)", rf"\g<1>{status}", text, count=1, flags=re.M)
    if not n:
        new, n = re.subn(r"(^\s*(?:[-*]\s*)?\*\*Status\*\*\s*:\s*)([A-Za-z_]+)", rf"\g<1>{status}",
                         text, count=1, flags=re.M | re.I)
    if n and new != text:
        atomic_write(md_path, new.encode("utf-8"))
        return True
    return False


# ── operations ────────────────────────────────────────────────────────────

def update_finding(store: Store, project: Project, finding_id: str, changes: dict,
                   actor: str, expected_etag: str | None = None, note: str | None = None) -> dict:
    """Change some fields of one finding in findings.json. Returns {etag, changed, md_updated}."""
    changes = validate_changes(changes)
    index = project.path / "findings" / "findings.json"
    with target_lock(store, project.path):
        if not index.is_file():
            raise Conflict("Target chưa có findings/findings.json. Tạo nó trước (init_index), "
                           "rồi mới sửa được trạng thái.")
        original = index.read_bytes()
        etag = etag_of(original)
        if expected_etag and expected_etag != etag:
            raise Conflict("findings.json đã thay đổi kể từ lúc bạn đọc (có thể một skill vừa ghi). "
                           "Hãy đọc lại rồi thử lại.", etag)
        try:
            data = json.loads(original.decode("utf-8"))
        except ValueError as e:
            raise Conflict(f"findings.json không đọc được: {e}", etag) from None
        entry = next((e for e in data.get("findings", []) if isinstance(e, dict) and str(e.get("id")) == finding_id), None)
        if entry is None:
            raise NotFound(f"Không có {finding_id} trong findings.json")

        # Keep the pairs the skills' gates expect.
        if changes.get("status") in ("CONFIRMED", "DISCLOSED") and "status_verify_vuln" not in changes \
                and entry.get("status_verify_vuln") in (None, "NOT_VERIFIED"):
            changes["status_verify_vuln"] = "VERIFIED"
        if changes.get("vendor_ack_date") and "disclosure_deadline" not in changes and not entry.get("disclosure_deadline"):
            ack = date.fromisoformat(changes["vendor_ack_date"])
            changes["disclosure_deadline"] = (ack + timedelta(days=DISCLOSURE_WINDOW_DAYS)).isoformat()

        changed = {k: [entry.get(k), v] for k, v in changes.items() if entry.get(k) != v}
        md_updated = False
        if changed:
            for k, (_, new) in changed.items():
                entry[k] = new
            payload = _dump_like(original, data)
            atomic_write(index, payload)
            etag = etag_of(payload)
            if "status" in changed:
                finding = project.finding(finding_id)
                if finding and finding.md_rel:
                    md_updated = _set_md_status(project.path / finding.md_rel, changed["status"][1])
            store.log_event(project.path, finding_id, "update", {"changed": changed, "md_status_updated": md_updated}, actor)
    if note:
        add_note(store, project, finding_id, note, actor)
    return {"etag": etag, "changed": changed, "md_updated": md_updated}


def add_note(store: Store, project: Project, finding_id: str, text: str, actor: str) -> dict:
    text = (text or "").strip()
    if not text:
        raise WriteError("ghi chú trống")
    if len(text) > MAX_NOTE_CHARS:
        raise WriteError(f"ghi chú dài quá {MAX_NOTE_CHARS} ký tự")
    if not project.finding(finding_id):
        raise NotFound(f"Không có finding {finding_id}")
    return store.add_note(project.path, finding_id, text, actor)


def put_report(store: Store, project: Project, filename: str, content: str, actor: str,
               overwrite: bool = False) -> dict:
    if not REPORT_NAME.fullmatch(filename or ""):
        raise WriteError("tên file report phải là <chữ, số, . _ ->.md, không có thư mục")
    data = (content or "").encode("utf-8")
    if not data.strip():
        raise WriteError("nội dung report trống")
    if len(data) > MAX_REPORT_BYTES:
        raise WriteError("report lớn hơn 1 MB")
    if filename == "disclosure-log.md":
        raise WriteError("disclosure-log.md do skill /vuln-email quản lý, không ghi đè qua đây")
    path = project.path / "report" / filename
    with target_lock(store, project.path):
        existed = path.exists()
        if existed and not overwrite:
            raise Conflict(f"report/{filename} đã tồn tại; truyền overwrite=true nếu muốn ghi đè")
        if path.is_symlink():
            raise WriteError(f"report/{filename} là symlink, không ghi")
        atomic_write(path, data)
        store.log_event(project.path, None, "put_report",
                        {"file": f"report/{filename}", "bytes": len(data), "overwrote": existed}, actor)
    return {"path": f"report/{filename}", "bytes": len(data), "overwrote": existed}


INDEX_FIELDS = ["id", "title", "status", "status_verify_vuln", "vulnerability_class", "cwe_id", "severity",
                "cvss_score", "cvss_vector", "file", "line", "function_or_route", "discovered_by_tool",
                "discovered_at", "finding_file", "advisory_url", "fix_branch", "affected_versions",
                "vendor_ack_date", "fix_released_date", "cve_id", "disclosure_deadline"]


def init_index(store: Store, project: Project, actor: str) -> dict:
    """Create findings.json for an older target from what the dashboard rebuilt from its .md files."""
    index = project.path / "findings" / "findings.json"
    with target_lock(store, project.path):
        if index.exists():
            raise Conflict("findings/findings.json đã tồn tại")
        if not project.findings:
            raise WriteError("không có file VULN-*.md nào để dựng findings.json")
        entries = []
        for f in sorted(project.findings, key=lambda f: f.id):
            e = {k: f.fields.get(k) for k in INDEX_FIELDS}
            e["finding_file"] = f.md_rel
            entries.append(e)
        data = {"project": project.name, "scan_date": None, "findings": entries}
        payload = _dump_like(None, data)
        atomic_write(index, payload)
        store.log_event(project.path, None, "init_index", {"findings": [e["id"] for e in entries]}, actor)
    return {"etag": etag_of(payload), "findings": len(entries)}


def reload(project: Project) -> Project:
    return scanner.load_project(project.path, project.slug)
