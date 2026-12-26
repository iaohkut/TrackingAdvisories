# Skill: vuln-status — Research Dashboard

## Purpose
Hiển thị trạng thái hiện tại của một target research project mà không cần mở từng file.
Dùng khi bắt đầu một session mới hoặc cần biết bước tiếp theo cần làm gì.

## Usage
```
/vuln-status <project-name>
```

**Examples:**
```
/vuln-status firefly-iii
/vuln-status myapp
```

---

## Steps to Execute

### Step 0 — Set Variables
```bash
PROJECT=<project-name>           # tên target trong $VULN_TARGETS, hoặc đường dẫn
BASE="${VULN_TARGETS:-$HOME/Desktop/cve-research/targets}"   # thư mục chứa các target, chung cho mọi skill vuln-*
case "$PROJECT" in
    .|./|/*|./*|../*|"~"*) TARGET=$(realpath -m "${PROJECT/#\~/$HOME}"); PROJECT=$(basename "$TARGET") ;;
    *) TARGET="$BASE/$PROJECT" ;;
esac
[ -d "$TARGET" ] || { echo "❌ Không thấy thư mục $TARGET — thư mục target hiện là $BASE (đổi bằng biến VULN_TARGETS)"; exit 1; }

echo "Project : $PROJECT"
echo "Target  : $TARGET"
```

---

### Step 1 — Chạy dashboard

```bash
python3 << 'PYEOF'
import json, re, sys
from pathlib import Path
from datetime import date

TARGET   = Path("$TARGET")
proj_dir = TARGET

findings_json = proj_dir / "findings" / "findings.json"
report_dir    = proj_dir / "report"
catalog_dir   = proj_dir / "catalog"
findings_dir  = proj_dir / "findings"

SEP  = "═" * 60
sep2 = "─" * 60

print(SEP)
print(f"  vuln-status — $PROJECT")
print(SEP)

# ── 1. findings.json (hoặc dựng lại từ các file .md với target định dạng cũ) ──
FINDING_MD = re.compile(r"^((?:VULN|CHAIN)-\d+)")

def md_field(text, label):
    m = re.search(rf"^\s*(?:[-*]\s*)?\*\*{label}[^*\n]*\*\*\s*:\s*(.+?)\s*$", text, re.M | re.I)
    return m.group(1) if m else None

def md_status(text):
    """ "## Status\nCONFIRMED" (mới) hoặc "**Status**: CONFIRMED (Dynamic Test — …)" (cũ)."""
    m = re.search(r"^##\s*Status\s*\n+\s*\**\s*([A-Za-z_]+)", text, re.M)
    word = m.group(1) if m else (md_field(text, "Status") or "")
    word = re.split(r"[\s(—–-]", word.strip().strip("*`"), maxsplit=1)[0].upper()
    return {"UNCONFIRMED": "CANDIDATE", "UNVERIFIED": "CANDIDATE"}.get(word, word) \
        if word in ("CANDIDATE", "CONFIRMED", "DISCLOSED", "UNCONFIRMED", "UNVERIFIED") else None

def finding_from_md(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    f = {"id": FINDING_MD.match(path.name).group(1), "finding_file": f"findings/{path.name}"}
    m = re.search(r"^#\s+(?:VULN|CHAIN)-\d+\s*[—–-]+\s*(.+?)\s*$", text, re.M)
    f["title"] = m.group(1) if m else path.stem
    f["status"] = md_status(text) or "CANDIDATE"
    f["status_verify_vuln"] = "VERIFIED" if f["status"] in ("CONFIRMED", "DISCLOSED") else "NOT_VERIFIED"
    sev = (md_field(text, "Severity") or "").strip("*` ")
    if sev and sev.split()[0].capitalize() in ("Critical", "High", "Medium", "Low"):
        f["severity"] = sev.split()[0].capitalize()
    m = re.search(r"\b(10\.0|\d\.\d)\b", md_field(text, "CVSS") or "")
    if m:
        f["cvss_score"] = float(m.group(1))
    return f

md_only = not findings_json.exists()
if md_only:
    md_files = sorted(p for p in findings_dir.glob("*.md") if FINDING_MD.match(p.name)) if findings_dir.is_dir() else []
    if not md_files:
        print()
        print("  ⚠️  findings.json không tồn tại, findings/ cũng không có file VULN-*.md")
        print("     → Chưa bắt đầu scan. Chạy: /vuln-scan hoặc /vuln-full")
        print(SEP)
        sys.exit(0)
    findings, seen = [], set()
    for md in md_files:
        f = finding_from_md(md)
        if f["id"] not in seen:
            seen.add(f["id"])
            findings.append(f)
    scan_date = "? (không có findings.json)"

    # Target cũ không ghi DISCLOSED vào đâu cả: bằng chứng đã gửi nằm ở report/ —
    #   dòng "Sent" (không phải "Test") trong report/disclosure-log.md, hoặc
    #   đúng một link GHSA trong file report/ có tên chứa ID của finding (vd. CVE-draft-VULN-001.md)
    sent = set()
    log = report_dir / "disclosure-log.md"
    if log.is_file():
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if line.strip().startswith("|") and len(cells) >= 5 and "sent" in cells[4].lower() \
                    and "test" not in cells[4].lower():
                sent.add(cells[1])
    ghsa = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/security/advisories/GHSA-[\w-]+")
    reports = [r for r in report_dir.rglob("*") if r.is_file()] if report_dir.is_dir() else []
    for f in findings:
        name_has_id = re.compile(rf"(?<![A-Za-z0-9]){re.escape(f['id'])}(?![0-9])")
        for r in reports:
            if not name_has_id.search(r.name):
                continue
            try:
                links = set(ghsa.findall(r.read_text(encoding="utf-8", errors="replace")))
            except OSError:
                continue
            if len(links) == 1:
                f["advisory_url"] = links.pop()
                break
        if f["id"] in sent or f.get("advisory_url"):
            f["status"] = "DISCLOSED"
            f["status_verify_vuln"] = "VERIFIED"
else:
    data     = json.loads(findings_json.read_text())
    findings = [f for f in data.get("findings", []) if isinstance(f, dict) and f.get("id")]
    scan_date = data.get("scan_date", "?")

# Một số findings.json cũ dùng tên trường khác schema (cvss/cwe thay cho cvss_score/cwe_id) hoặc thiếu
# severity/title. Chỉ chuẩn hoá trong bộ nhớ để hiển thị — skill này không ghi file.
def severity_from_cvss(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low" if s > 0 else None

data_warnings = []
for f in findings:
    f["id"] = str(f["id"])
    f["title"] = str(f.get("title") or f["id"])
    f["severity"] = f.get("severity") or severity_from_cvss(f.get("cvss_score", f.get("cvss"))) or "?"
    if f.get("status_verify_vuln") not in ("NOT_VERIFIED", "VERIFIED", "NOT_REPRODUCIBLE"):
        data_warnings.append(f"{f['id']}: status_verify_vuln = {f.get('status_verify_vuln')!r} không hợp lệ — "
                             "coi như NOT_VERIFIED; sửa trong findings.json (gate của /vuln-full chỉ chặn đúng NOT_VERIFIED)")
        f["status_verify_vuln"] = "NOT_VERIFIED"

def finding_md(f):
    """File .md chi tiết của finding. finding_file theo schema tính từ thư mục target
    ("findings/VULN-001-x.md"), nhưng dữ liệu cũ có thể chỉ ghi tên file, hoặc để tên file trong `file`."""
    names = [str(f.get("finding_file") or "")]
    if str(f.get("file") or "").endswith(".md"):
        names.append(str(f["file"]))
    cands = [base / n for n in names if n for base in (proj_dir, findings_dir)]
    cands += sorted(findings_dir.glob(f"{f['id']}-*.md"))
    return next((c for c in cands if c.is_file()), None)

sev_order = ["Critical", "High", "Medium", "Low"]

not_verified  = [f for f in findings if f.get("status_verify_vuln") == "NOT_VERIFIED"]
verified      = [f for f in findings if f.get("status_verify_vuln") == "VERIFIED"]
not_repro     = [f for f in findings if f.get("status_verify_vuln") == "NOT_REPRODUCIBLE"]
disclosed     = [f for f in findings if f.get("status") == "DISCLOSED"]
has_cve       = [f for f in findings if f.get("cve_id")]

# ── 2. Phase detection ────────────────────────────────────
matrix_file   = findings_dir / "coverage_matrix.tsv"
has_catalog   = (catalog_dir / "endpoints.json").exists() or (catalog_dir / "sinks.txt").exists()
has_matrix    = matrix_file.exists()
has_lab_proof = any(
    "CONFIRMED" in md.read_text(encoding="utf-8", errors="replace")
    for md in (finding_md(f) for f in findings) if md
)
has_report    = any(report_dir.glob("*CVE-draft*.md")) if report_dir.exists() else False   # CVE-draft.md, CVE-draft-VULN-001.md

if not findings:
    current_phase = "Phase 1 — Static Scan (chưa có finding)"
elif not_verified and not verified:
    current_phase = "Phase 1 — Static Scan (có findings, chưa verify)"
elif not_verified:
    current_phase = "Phase 3 — Dynamic Confirmation (còn NOT_VERIFIED)"
elif verified and not disclosed:
    current_phase = "Phase 4 — Disclosure (sẵn sàng submit)"
elif disclosed and not has_cve:
    current_phase = "Phase 4+ — Chờ vendor / CVE assignment"
else:
    current_phase = "Hoàn tất"

# ── 3. Print summary ─────────────────────────────────────
print()
print(f"  📅 Scan date   : {scan_date}")
print(f"  🔄 Phase       : {current_phase}")
if md_only:
    print(f"  ℹ️  Không có findings/findings.json — {len(findings)} finding dựng lại từ file .md (định dạng cũ).")
    print(f"     Trạng thái đã gửi lấy từ report/ (link GHSA, disclosure-log.md); không có hạn disclosure / CVE.")
print()

print(f"  {sep2}")
print(f"  FINDINGS OVERVIEW ({len(findings)} total)")
print(f"  {sep2}")
print(f"  {'ID':<12} {'Severity':<10} {'Verify Status':<20} {'CVE ID':<18} Title")
print(f"  {'─'*10:<12} {'─'*8:<10} {'─'*18:<20} {'─'*16:<18} {'─'*20}")

for f in sorted(findings, key=lambda x: (sev_order.index(x["severity"]) if x["severity"] in sev_order else 99, x["id"])):
    v = f.get("status_verify_vuln", "?")
    icon = {"VERIFIED": "✅", "NOT_REPRODUCIBLE": "⬜", "NOT_VERIFIED": "❌"}.get(v, "?")
    cve = f.get("cve_id") or "—"
    title = f["title"][:35] + "…" if len(f["title"]) > 35 else f["title"]
    print(f"  {icon} {f['id']:<10} {f['severity']:<10} {v:<20} {cve:<18} {title}")

print()
print(f"  Verified : {len(verified)}  |  Not verified : {len(not_verified)}  |  Not reproducible : {len(not_repro)}")
print(f"  Disclosed: {len(disclosed)}  |  CVE assigned : {len(has_cve)}")
for w in data_warnings:
    print(f"  ⚠️  {w}")

# ── 4. Deadlines ─────────────────────────────────────────
deadlines = [(f["id"], f["disclosure_deadline"]) for f in findings if f.get("disclosure_deadline")]
if deadlines:
    print()
    print(f"  {sep2}")
    print(f"  DISCLOSURE DEADLINES (90-day)")
    print(f"  {sep2}")
    today = date.today()
    for vuln_id, dl in sorted(deadlines, key=lambda x: str(x[1])):
        try:
            dl_date = date.fromisoformat(str(dl)[:10])
        except ValueError:
            print(f"  {vuln_id:<12} {dl}  ⚠️  ngày không hợp lệ (cần YYYY-MM-DD)")
            continue
        days_left = (dl_date - today).days
        if days_left < 0:
            flag = f"❗ OVERDUE {abs(days_left)} ngày"
        elif days_left <= 14:
            flag = f"⚠️  CÒN {days_left} NGÀY"
        else:
            flag = f"   còn {days_left} ngày"
        print(f"  {vuln_id:<12} {dl}  {flag}")

# ── 5. Artifacts check ───────────────────────────────────
print()
print(f"  {sep2}")
print(f"  ARTIFACTS")
print(f"  {sep2}")

def check(label, exists):
    icon = "✅" if exists else "⬜"
    print(f"  {icon} {label}")

check("catalog/  (endpoint + sink catalog)",  has_catalog)
check("findings/coverage_matrix.tsv",         has_matrix)
check("findings/findings.json",               not md_only)
check("report/*-CVE-draft.md",                has_report)

# ── 6. Next action ───────────────────────────────────────
print()
print(f"  {sep2}")
print(f"  NEXT ACTION")
print(f"  {sep2}")

if not findings:
    print("  → /vuln-scan $TARGET <language> $PROJECT")
elif not_verified:
    for f in not_verified:
        print(f"  → /vuln-lab $PROJECT {f['id']}   # verify: {f['title'][:40]}")
elif [f for f in verified if f.get("status") != "DISCLOSED"] and not has_report:
    print(f"  → /vuln-report $PROJECT   # generate CVE-draft.md")
elif verified and not disclosed:
    for f in verified:
        if f.get("status") != "DISCLOSED":
            print(f"  → /vuln-pr $PROJECT {f['id']}   # submit advisory: {f['title'][:35]}")
elif disclosed and not has_cve:
    print("  → Chờ vendor acknowledge → request CVE ID từ GitHub Advisory page")
else:
    print("  ✅ Không có pending action")
if md_only:
    print("  → Tạo findings/findings.json từ các file .md để theo dõi hạn disclosure / CVE")
    print("    (vuln-tracker: nút \"Tạo findings.json\" ở trang project, hoặc tool MCP init_index)")

print()
print(SEP)
PYEOF
```

---

## Notes
- Skill này **chỉ đọc**, không thay đổi bất kỳ file nào
- Target định dạng cũ (không có `findings.json`, chỉ có `findings/VULN-*.md`): finding được dựng lại từ các
  file `.md` (tiêu đề, Status, Severity, CVSS); đã gửi = dòng "Sent" trong `report/disclosure-log.md` hoặc đúng
  một link GHSA trong file `report/` có tên chứa ID — cùng quy tắc với vuln-tracker
- File `.md` của finding được tìm theo thứ tự: `finding_file` tính từ thư mục target → tính từ `findings/` →
  trường `file` (nếu là tên `.md`) → `findings/<ID>-*.md`. findings.json thiếu `severity` thì suy từ CVSS
- Deadline hiển thị màu ⚠️ khi còn ≤ 14 ngày, ❗ khi đã quá hạn
- "NEXT ACTION" đề xuất lệnh tiếp theo cần chạy dựa trên trạng thái thực tế
- Chạy `/vuln-status` mỗi khi bắt đầu session mới để orient nhanh
