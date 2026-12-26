"""Read research targets from disk. Never writes anything.

A target is a directory with a `findings/` folder, laid out by the vuln-* skills:

    <target>/findings/findings.json        index of all findings
    <target>/findings/VULN-001-<name>.md   one file per finding (also CHAIN-001-...)
    <target>/findings/<tool output>        semgrep.json, codeql.sarif, coverage_matrix.tsv, ...
    <target>/report/*.md                   CVE drafts, disclosure emails, disclosure-log.md
    <target>/catalog/                      endpoints.json, sinks.txt
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import pvr_queue

SEVERITIES = ["Critical", "High", "Medium", "Low"]

# Unified lifecycle, derived from findings.json `status` + `status_verify_vuln` + dates,
# plus disclosure-log.md (the email channel does not update findings.json).
LIFECYCLE = {
    "candidate": "Candidate",
    "not_reproducible": "Not reproducible",
    "verified": "Verified",
    "reported": "Reported",
    "acknowledged": "Acknowledged",
    "fixed": "Fixed",
    "cve": "CVE assigned",
}
REPORTED_STATES = {"reported", "acknowledged", "fixed", "cve"}
DEADLINE_CLOSED = {"fixed", "cve"}

VIEWABLE_DIRS = ("findings", "report", "catalog")
MAX_VIEW_BYTES = 2 * 1024 * 1024
DEADLINE_WARN_DAYS = 14
DISCLOSURE_WINDOW_DAYS = 90

_FINDING_MD = re.compile(r"^(VULN|CHAIN)-\d+.*\.md$")
_GHSA_URL = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/security/advisories/GHSA-[\w-]+")

# Finding .md files come in two shapes:
#   current:  "## Status\nCONFIRMED"  and  "- **Severity**: High"
#   older:    "**Status**: CONFIRMED (Dynamic Test — …)"  and  "**CVSS estimate**: 7.5 — CVSS:3.1/…"
_MD_TITLE = re.compile(r"^#\s+((?:VULN|CHAIN)-\d+)\s*[—–-]+\s*(.+?)\s*$", re.M)
_MD_STATUS_SECTION = re.compile(r"^##\s*Status\s*\n+\s*\**\s*([A-Za-z_]+)", re.M)


def _md_field(text: str, label: str) -> str | None:
    m = re.search(rf"^\s*(?:[-*]\s*)?\*\*{label}[^*\n]*\*\*\s*:\s*(.+?)\s*$", text, re.M | re.I)
    return m.group(1) if m else None


def _norm_status(word: str | None) -> str | None:
    if not word:
        return None
    w = re.split(r"[\s(—–-]", word.strip().strip("*`"), maxsplit=1)[0].upper()
    if w in ("CANDIDATE", "CONFIRMED", "DISCLOSED"):
        return w
    if w in ("UNCONFIRMED", "UNVERIFIED"):
        return "CANDIDATE"
    return None


def parse_finding_md(text: str) -> dict:
    """Pull the index fields out of a finding .md, whichever shape it has."""
    info: dict = {}
    m = _MD_TITLE.search(text)
    if m:
        info["id"], info["title"] = m.group(1), m.group(2)
    m = _MD_STATUS_SECTION.search(text)
    info["status"] = _norm_status(m.group(1) if m else _md_field(text, "Status"))

    sev = _md_field(text, "Severity")
    if sev:
        word = sev.strip("*` ").split()[0].capitalize() if sev.strip("*` ") else ""
        if word in SEVERITIES:
            info["severity"] = word

    for source in (_md_field(text, "CWE"), info.get("title")):
        m = re.search(r"CWE-\d+", source or "")
        if m:
            info["cwe_id"] = m.group(0)
            break

    cvss = _md_field(text, "CVSS")
    if cvss:
        m = re.search(r"\b(10\.0|\d\.\d)\b", cvss)
        if m:
            info["cvss_score"] = float(m.group(1))
        m = re.search(r"CVSS:3\.[01]/[A-Z:/]+|\bAV:[A-Z]/[A-Z:/]+", cvss)
        if m:
            info["cvss_vector"] = m.group(0)

    f = _md_field(text, "File")
    if f:
        m = re.search(r"`([^`]+)`", f)
        info["file"] = m.group(1) if m else f
    vc = _md_field(text, "Vulnerability")
    if vc:
        info["vulnerability_class"] = vc.strip("[]")
    return {k: v for k, v in info.items() if v not in (None, "")}


def severity_from_cvss(score) -> str | None:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    return "Low" if s > 0 else None


# Field names seen in real findings.json files that differ from the documented schema.
FIELD_ALIASES = {"cvss": "cvss_score", "cwe": "cwe_id"}
# Fields that may be filled from the .md (or reports) when findings.json leaves them empty.
MD_FILLABLE = ("title", "severity", "cwe_id", "cvss_score", "cvss_vector", "file", "vulnerability_class")


@dataclass
class Artifact:
    rel: str      # path relative to the target, e.g. "report/VULN-001-CVE-draft.md"
    name: str
    size: int


@dataclass
class Finding:
    raw: dict                       # the findings.json entry as written ({} when rebuilt from .md)
    fields: dict                    # raw + aliases + values filled from the .md / reports
    id: str
    title: str
    severity: str
    lifecycle: str
    md_rel: str | None              # finding .md, relative to the target
    md_status: str | None           # status written inside the .md
    deadline: date | None
    deadline_computed: bool         # deadline derived from vendor_ack_date + 90 days
    days_left: int | None
    reported_via: list[str] = field(default_factory=list)   # channels from disclosure-log.md
    derived: dict[str, str] = field(default_factory=dict)   # field -> where the value came from
    source: str = "json"            # "json", or "md" when the target has no findings.json

    @property
    def lifecycle_label(self) -> str:
        return LIFECYCLE[self.lifecycle]

    @property
    def deadline_level(self) -> str | None:
        if self.days_left is None:
            return None
        if self.lifecycle in DEADLINE_CLOSED:
            return "closed"   # fix released or CVE assigned: the deadline no longer applies
        if self.days_left < 0:
            return "overdue"
        if self.days_left <= DEADLINE_WARN_DAYS:
            return "soon"
        return "ok"

    @property
    def severity_rank(self) -> int:
        return SEVERITIES.index(self.severity) if self.severity in SEVERITIES else len(SEVERITIES)

    def get(self, key, default=None):
        value = self.fields.get(key)
        return default if value is None else value


@dataclass
class Project:
    slug: str
    name: str
    path: Path
    repo_url: str | None = None
    branch: str | None = None
    commit: str | None = None
    scan_date: str | None = None
    has_index: bool = False
    error: str | None = None
    findings: list[Finding] = field(default_factory=list)
    disclosure_log: list[dict] = field(default_factory=list)
    reports: list[Artifact] = field(default_factory=list)
    catalog: list[Artifact] = field(default_factory=list)
    tool_outputs: list[Artifact] = field(default_factory=list)
    advisory_links: list[str] = field(default_factory=list)   # GHSA URLs found in report/
    pvr_queue: list[dict] = field(default_factory=list)       # reports waiting in report/pvr-queue/
    warnings: list[str] = field(default_factory=list)
    phase: str = ""
    next_actions: list[str] = field(default_factory=list)

    def count(self, attr: str, value: str) -> int:
        return sum(1 for f in self.findings if getattr(f, attr) == value)

    @property
    def severity_counts(self) -> dict[str, int]:
        return {s: self.count("severity", s) for s in SEVERITIES}

    @property
    def lifecycle_counts(self) -> dict[str, int]:
        return {k: self.count("lifecycle", k) for k in LIFECYCLE}

    @property
    def next_deadline(self) -> Finding | None:
        open_ = [f for f in self.findings if f.deadline and f.lifecycle not in DEADLINE_CLOSED]
        return min(open_, key=lambda f: f.deadline) if open_ else None

    def finding(self, finding_id: str) -> Finding | None:
        return next((f for f in self.findings if f.id == finding_id), None)

    def queued(self, finding_id: str) -> list[dict]:
        return [e for e in self.pvr_queue if e["finding_id"] == finding_id]

    def reports_for(self, finding_id: str) -> list[Artifact]:
        pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(finding_id)}(?![0-9])")
        return [a for a in self.reports if pattern.search(a.name)]


# ── discovery ─────────────────────────────────────────────────────────────

def is_target(directory: Path) -> bool:
    return (directory / "findings").is_dir()


def discover(roots: list[Path]) -> list[Path]:
    """Each root is either a target itself or a folder of targets (one level deep)."""
    found: list[Path] = []
    seen: set[Path] = set()            # two roots may lead to the same folder (symlinks)

    def add(path: Path) -> None:
        real = path.resolve()
        if real not in seen:
            seen.add(real)
            found.append(path)

    for root in roots:
        root = root.expanduser()
        if not root.is_dir():
            continue
        if is_target(root):
            add(root)
            continue
        for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if child.is_dir() and not child.name.startswith(".") and is_target(child):
                add(child)
    return found


def load_all(roots: list[Path], today: date | None = None) -> list[Project]:
    projects: list[Project] = []
    taken: set[str] = set()
    for path in discover(roots):
        slug = path.name
        n = 2
        while slug in taken:
            slug = f"{path.name}-{n}"
            n += 1
        taken.add(slug)
        projects.append(load_project(path, slug, today))
    return projects


# ── one target ────────────────────────────────────────────────────────────

def load_project(path: Path, slug: str | None = None, today: date | None = None) -> Project:
    today = today or date.today()
    project = Project(slug=slug or path.name, name=path.name, path=path)
    project.repo_url, project.branch, project.commit = read_git_info(path)

    queue_prefix = pvr_queue.QUEUE_SUBDIR.name + "/"
    project.reports = [a for a in _list_artifacts(path, "report") if not a.name.startswith(queue_prefix)]
    bad_queue_files: list[str] = []
    project.pvr_queue = sorted(pvr_queue.load_entries(path, bad_queue_files), key=pvr_queue.sort_key)
    project.catalog = _list_artifacts(path, "catalog")
    project.tool_outputs = [
        a for a in _list_artifacts(path, "findings")
        if a.name != "findings.json" and not _FINDING_MD.match(a.name)
    ]
    project.disclosure_log = parse_disclosure_log(path / "report" / "disclosure-log.md")
    report_links = _advisory_links_by_report(path, project.reports)
    project.advisory_links = list(dict.fromkeys(u for links in report_links.values() for u in links))

    index = path / "findings" / "findings.json"
    data: dict = {}
    if index.is_file():
        project.has_index = True
        try:
            data = json.loads(index.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("findings", []), list):
                raise ValueError("expected an object with a 'findings' list")
        except (ValueError, UnicodeDecodeError) as e:
            project.error = f"findings.json không đọc được: {e}"
            data = {}

    project.name = str(data.get("project") or path.name)
    project.scan_date = data.get("scan_date")

    sent = _sent_channels(project.disclosure_log)
    if project.has_index:
        entries = [(e, "json") for e in data.get("findings", []) if isinstance(e, dict) and e.get("id")]
    else:
        # Older targets have only the .md files: rebuild the index from them.
        entries = []
        for a in _list_artifacts(path, "findings"):
            if _FINDING_MD.match(a.name) and "/" not in a.name:
                fid = re.match(r"^((?:VULN|CHAIN)-\d+)", a.name).group(1)
                entries.append(({"id": fid, "finding_file": a.rel}, "md"))

    for entry, source in entries:
        fid = str(entry["id"])
        project.findings.append(_build_finding(path, entry, source, sent.get(fid, []),
                                               project.reports_for(fid), report_links, today))
    project.findings.sort(key=lambda f: (f.severity_rank, f.id))

    project.warnings = _consistency_warnings(project)
    project.warnings += [f"report/pvr-queue/{n}: không đọc được mục hàng đợi" for n in bad_queue_files]
    project.phase, project.next_actions = _phase_and_next(project)
    return project


def _build_finding(path: Path, entry: dict, source: str, sent_channels: list[str],
                   related_reports: list[Artifact], report_links: dict[str, list[str]], today: date) -> Finding:
    fid = str(entry["id"])
    fields = dict(entry)
    derived: dict[str, str] = {}

    for alias, canonical in FIELD_ALIASES.items():
        if fields.get(canonical) in (None, "") and fields.get(alias) not in (None, ""):
            fields[canonical] = fields[alias]
    # Some findings.json files put the finding's own .md name in `file`.
    md_name = fields.get("file")
    if isinstance(md_name, str) and _FINDING_MD.match(Path(md_name).name):
        fields.setdefault("finding_file", md_name)
        del fields["file"]   # not a source location; the .md may provide the real one

    md_rel = _resolve_finding_md(path, fid, fields.get("finding_file"))
    info: dict = {}
    if md_rel:
        try:
            info = parse_finding_md((path / md_rel).read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    md_label = md_rel.split("/")[-1] if md_rel else ""
    fillable = MD_FILLABLE + (("status",) if source == "md" else ())
    for key in fillable:
        if fields.get(key) in (None, "", 0, 0.0) and info.get(key) not in (None, ""):
            fields[key] = info[key]
            derived[key] = md_label
    if source == "md":
        fields["status_verify_vuln"] = "VERIFIED" if fields.get("status") in ("CONFIRMED", "DISCLOSED") else "NOT_VERIFIED"
        derived["status_verify_vuln"] = md_label
    if not fields.get("severity"):
        sev = severity_from_cvss(fields.get("cvss_score"))
        if sev:
            fields["severity"] = sev
            derived["severity"] = "CVSS"
    if not fields.get("advisory_url"):
        # A GHSA link inside a report named after this finding means it was submitted.
        for a in related_reports:
            links = report_links.get(a.rel, [])
            if len(set(links)) == 1:
                fields["advisory_url"] = links[0]
                derived["advisory_url"] = a.rel
                break

    deadline, computed = _deadline(fields)
    return Finding(
        raw=entry if source == "json" else {},
        fields=fields,
        id=fid,
        title=str(fields.get("title") or "(không có tiêu đề)"),
        severity=str(fields.get("severity") or "?"),
        lifecycle=derive_lifecycle(fields, bool(sent_channels)),
        md_rel=md_rel,
        md_status=info.get("status"),
        deadline=deadline,
        deadline_computed=computed,
        days_left=(deadline - today).days if deadline else None,
        reported_via=sent_channels,
        derived=derived,
        source=source,
    )


def derive_lifecycle(entry: dict, sent_by_log: bool = False) -> str:
    status = str(entry.get("status") or "").upper()
    verify = str(entry.get("status_verify_vuln") or "").upper()
    if entry.get("cve_id"):
        return "cve"
    if status == "DISCLOSED" or entry.get("advisory_url") or sent_by_log:
        if entry.get("fix_released_date"):
            return "fixed"
        if entry.get("vendor_ack_date"):
            return "acknowledged"
        return "reported"
    if verify == "NOT_REPRODUCIBLE":
        return "not_reproducible"
    if verify == "VERIFIED" or status == "CONFIRMED":
        return "verified"
    return "candidate"


def _deadline(entry: dict) -> tuple[date | None, bool]:
    explicit = _parse_date(entry.get("disclosure_deadline"))
    if explicit:
        return explicit, False
    ack = _parse_date(entry.get("vendor_ack_date"))
    if ack:
        return ack + timedelta(days=DISCLOSURE_WINDOW_DAYS), True
    return None, False


def _parse_date(value) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _resolve_finding_md(path: Path, fid: str, finding_file) -> str | None:
    """finding_file is documented as relative to the target ("findings/VULN-001-x.md");
    also accept it relative to findings/, and fall back to findings/<ID>-*.md."""
    candidates = []
    if finding_file:
        candidates += [Path(str(finding_file)), Path("findings") / str(finding_file)]
    for rel in candidates:
        full = (path / rel).resolve()
        if full.is_file() and full.is_relative_to((path / "findings").resolve()):
            return full.relative_to(path.resolve()).as_posix()
    matches = sorted((path / "findings").glob(f"{fid}-*.md")) + sorted((path / "findings").glob(f"{fid}.md"))
    return f"findings/{matches[0].name}" if matches else None


# ── disclosure log & reports ──────────────────────────────────────────────

def parse_disclosure_log(log_path: Path) -> list[dict]:
    """report/disclosure-log.md: | Date | VULN-ID | Channel | Recipient | Status |"""
    if not log_path.is_file():
        return []
    rows = []
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("|") or re.match(r"^\|[\s:|-]+\|?$", line):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 5 or cells[0].lower() == "date":
            continue
        rows.append({"date": cells[0], "vuln_id": cells[1], "channel": cells[2],
                     "recipient": cells[3], "status": cells[4]})
    return rows


def _sent_channels(log: list[dict]) -> dict[str, list[str]]:
    """Rows whose status says Sent (not Test) count as a real disclosure."""
    sent: dict[str, list[str]] = {}
    for row in log:
        status = row["status"].lower()
        if "sent" in status and "test" not in status:
            sent.setdefault(row["vuln_id"], []).append(row["channel"])
    return sent


def _advisory_links_by_report(path: Path, reports: list[Artifact]) -> dict[str, list[str]]:
    """GHSA URLs per report file (template placeholders like GHSA-XXXX are skipped)."""
    found: dict[str, list[str]] = {}
    for a in reports:
        if not a.name.endswith((".md", ".txt")) or a.size > MAX_VIEW_BYTES:
            continue
        try:
            text = (path / a.rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        links = [u for u in dict.fromkeys(_GHSA_URL.findall(text)) if "GHSA-XXXX" not in u.upper()]
        if links:
            found[a.rel] = links
    return found


def _list_artifacts(path: Path, sub: str) -> list[Artifact]:
    base = path / sub
    if not base.is_dir():
        return []
    out = []
    for f in sorted(base.rglob("*")):
        if f.is_file() and not f.is_symlink():
            out.append(Artifact(rel=f.relative_to(path).as_posix(),
                                name=f.relative_to(base).as_posix(), size=f.stat().st_size))
    return out


# ── health & next step ────────────────────────────────────────────────────

def _consistency_warnings(project: Project) -> list[str]:
    w = []
    if not project.has_index and project.findings:
        w.append(f"Không có findings/findings.json: {len(project.findings)} finding được dựng lại từ file .md "
                 f"(định dạng cũ), các trường như hạn disclosure hay CVE sẽ trống")
    if project.has_index:
        indexed = {f.md_rel for f in project.findings if f.md_rel}
        for a in _list_artifacts(project.path, "findings"):
            if _FINDING_MD.match(a.name) and "/" not in a.name and a.rel not in indexed:
                w.append(f"{a.rel} không có entry tương ứng trong findings.json")
    for f in project.findings:
        if not f.md_rel:
            w.append(f"{f.id}: không tìm thấy file .md chi tiết")
        elif f.source == "json" and f.md_status and f.get("status") and f.md_status != str(f.get("status")).upper():
            w.append(f"{f.id}: file .md ghi {f.md_status} nhưng findings.json ghi {f.get('status')}")
        if f.source != "json":
            continue
        if f.reported_via and str(f.get("status") or "").upper() != "DISCLOSED":
            w.append(f"{f.id}: đã gửi qua {', '.join(f.reported_via)} (disclosure-log.md) "
                     f"nhưng findings.json vẫn ghi status={f.get('status')}")
        if "advisory_url" in f.derived:
            w.append(f"{f.id}: advisory_url trống trong findings.json, đang lấy từ {f.derived['advisory_url']}")
    for e in project.pvr_queue:
        f = project.finding(e["finding_id"])
        if f and f.reported_via and e["status"] == pvr_queue.WAITING and e.get("mode", "real") == "real":
            w.append(f"{e['finding_id']} → {e['repo']}: còn trong hàng đợi PVR nhưng đã gửi qua "
                     f"{', '.join(f.reported_via)}; sẽ không tự gửi, xóa khỏi hàng đợi nếu không cần")
        if e.get("reason") == pvr_queue.UNKNOWN:
            w.append(f"{e['finding_id']} → {e['repo']}: lần gửi trước không rõ kết quả, GitHub có thể đã tạo báo cáo; "
                     f"kiểm tra trên GitHub trước khi gửi lại")
        elif e.get("reason") == pvr_queue.REJECTED:
            w.append(f"{e['finding_id']} → {e['repo']}: GitHub từ chối báo cáo ({e.get('last_error') or '?'})")
    known = {str(f.get("advisory_url")) for f in project.findings if f.get("advisory_url")}
    for url in project.advisory_links:
        if url not in known:
            w.append(f"Link advisory trong report/ chưa gắn được vào finding nào: {url}")
    return w


def _phase_and_next(p: Project) -> tuple[str, list[str]]:
    """Same rules as /vuln-status, on the unified lifecycle."""
    slug = p.path.name  # the skills address a target by its folder name
    if not p.has_index and not p.findings:
        return "Chưa scan", [f"/vuln-full {p.repo_url or p.path}"]
    if p.error:
        return "Lỗi dữ liệu", ["Sửa findings/findings.json rồi tải lại trang"]
    if not p.findings:
        return "Phase 1 — Static scan (chưa có finding)", [f"/vuln-scan {p.path} <language> {slug}"]

    by = {k: [f for f in p.findings if f.lifecycle == k] for k in LIFECYCLE}
    reported = [f for f in p.findings if f.lifecycle in REPORTED_STATES]
    has_report = any(a.name.endswith("CVE-draft.md") for a in p.reports)

    if by["candidate"] and not by["verified"] and not reported:
        phase = "Phase 1 — Static scan (có findings, chưa verify)"
    elif by["candidate"]:
        phase = "Phase 3 — Dynamic confirmation (còn finding chưa verify)"
    elif by["verified"]:
        phase = "Phase 4 — Disclosure (sẵn sàng submit)"
    elif any(f.lifecycle in ("reported", "acknowledged", "fixed") for f in reported):
        phase = "Phase 4+ — Chờ vendor / CVE"
    else:
        phase = "Hoàn tất"

    actions = [f"/vuln-lab {slug} {f.id}" for f in by["candidate"]]
    waiting = {e["finding_id"] for e in p.pvr_queue if e["status"] == pvr_queue.WAITING}
    if by["verified"]:
        if not has_report:
            actions.append(f"/vuln-report {slug}")
        actions += [f"/vuln-pr {slug} {f.id}" for f in by["verified"] if f.id not in waiting]
    if waiting:
        first = min((e.get("not_before") or "") for e in p.pvr_queue if e["status"] == pvr_queue.WAITING)
        actions.append(f"Chờ gửi {len(waiting)} báo cáo đang bị rate limit ({', '.join(sorted(waiting))}), "
                       f"sớm nhất lúc {first or 'ngay'}")
    return phase, actions


# ── git metadata (read straight from .git, no subprocess) ─────────────────

def read_git_info(path: Path) -> tuple[str | None, str | None, str | None]:
    git = path / ".git"
    try:
        if git.is_file():  # worktree / submodule: "gitdir: <path>"
            content = git.read_text(encoding="utf-8").strip()
            if content.startswith("gitdir:"):
                git = (path / content[7:].strip()).resolve()
        if not git.is_dir():
            return None, None, None

        url = None
        config = git / "config"
        if config.is_file():
            m = re.search(r'\[remote "origin"\]([^\[]*)', config.read_text(encoding="utf-8", errors="replace"))
            if m:
                u = re.search(r"^\s*url\s*=\s*(\S+)", m.group(1), re.M)
                url = to_browser_url(u.group(1)) if u else None

        branch = commit = None
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref:"):
            ref = head[4:].strip()
            branch = ref.removeprefix("refs/heads/")
            ref_file = git / ref
            if ref_file.is_file():
                commit = ref_file.read_text(encoding="utf-8").strip()
            elif (git / "packed-refs").is_file():
                for line in (git / "packed-refs").read_text(encoding="utf-8").splitlines():
                    if line.endswith(" " + ref):
                        commit = line.split()[0]
        else:
            commit = head
        return url, branch, commit[:12] if commit else None
    except OSError:
        return None, None, None


def to_browser_url(remote: str) -> str | None:
    """git@github.com:o/r.git → https://github.com/o/r. Credentials are always dropped."""
    remote = remote.strip()
    m = re.match(r"^(?:ssh://)?[\w.-]+@([\w.-]+)[:/](.+?)(?:\.git)?/?$", remote)
    if m and not remote.startswith(("http://", "https://")):
        return f"https://{m.group(1)}/{m.group(2)}"
    if remote.startswith(("http://", "https://")):
        parts = urlsplit(remote)
        host = parts.hostname or ""
        if parts.port:
            host += f":{parts.port}"
        clean_path = re.sub(r"\.git/?$", "", parts.path)
        return urlunsplit((parts.scheme, host, clean_path, "", ""))
    return None
