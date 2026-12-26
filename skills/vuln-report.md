# Skill: vuln-report — Generate CVE Report from Confirmed Findings

## Purpose
Tổng hợp findings đã CONFIRMED thành file `CVE-draft.md` chuẩn để gửi vendor / nộp MITRE.
Đọc `findings.json` + từng `VULN-*.md` rồi điền vào CVE report template.

## Usage
```
/vuln-report <project-name>              # generate report cho tất cả VERIFIED findings
/vuln-report <project-name> <VULN-ID>   # generate report cho một finding cụ thể
```

**Examples:**
```
/vuln-report firefly-iii
/vuln-report firefly-iii VULN-001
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
[ -d "$TARGET/findings" ] || { echo "❌ Không thấy target $TARGET (thiếu findings/) — thư mục target hiện là $BASE (đổi bằng biến VULN_TARGETS)"; exit 1; }
FINDINGS_JSON=$TARGET/findings/findings.json
REPORT_DIR=$TARGET/report

mkdir -p $REPORT_DIR

echo "Project : $PROJECT"
echo "Findings: $FINDINGS_JSON"
echo "Report  : $REPORT_DIR"
```

---

### Step 1 — Gate: Kiểm tra findings.json và chọn findings cần report

```bash
python3 << 'PYEOF'
import json, sys, re
from pathlib import Path

TARGET        = Path("$TARGET")
findings_file = Path("$FINDINGS_JSON")
findings_dir  = TARGET / "findings"

errors   = []
warnings = []

print("╔══════════════════════════════════════════════════════╗")
print("║      GATE — Pre-Report Check (vuln-report)           ║")
print("╚══════════════════════════════════════════════════════╝")

# ── 0. findings.json tồn tại ─────────────────────────────────
print("\n── 0. findings.json ──")
if not findings_file.exists():
    print("  ❌  findings.json không tồn tại")
    print("\n❌  GATE FAILED — chạy /vuln-scan hoặc /vuln-full trước")
    sys.exit(1)

data     = json.loads(findings_file.read_text())
findings = data.get("findings", [])

verified  = [f for f in findings if f.get("status_verify_vuln") == "VERIFIED"]
not_verif = [f for f in findings if f.get("status_verify_vuln") == "NOT_VERIFIED"]
not_repro = [f for f in findings if f.get("status_verify_vuln") == "NOT_REPRODUCIBLE"]

print(f"  Project  : {data.get('project','?')}  |  Scan: {data.get('scan_date','?')}")
print(f"  VERIFIED         : {len(verified)}  ← sẽ generate report")
print(f"  NOT_REPRODUCIBLE : {len(not_repro)}  ← bỏ qua")
print(f"  NOT_VERIFIED     : {len(not_verif)}  ← bỏ qua (chưa verify động)")

if not verified:
    print("\n❌  GATE FAILED — không có finding VERIFIED nào")
    print("   Chạy /vuln-lab để confirm finding trước, rồi chạy lại /vuln-report")
    sys.exit(1)

# ── Per-finding quality checks ────────────────────────────────
SEV_ORDER    = ["Critical", "High", "Medium", "Low"]
PLACEHOLDERS = [
    "[exact curl commands used]",
    "[exact commands]",
    "*(Để trống",
    "*(điền sau",
]

ready    = []
blocked  = []

for entry in sorted(verified, key=lambda x: SEV_ORDER.index(x["severity"]) if x["severity"] in SEV_ORDER else 99):
    vid    = entry["id"]
    title  = entry["title"]
    issues = []

    print(f"\n── {vid} — {title} ──")

    # Check 1: file .md tồn tại
    md_rel  = entry.get("finding_file", "")
    md_file = (TARGET / md_rel) if md_rel else None
    if not md_file or not md_file.exists():
        # Try glob fallback
        matches = list(findings_dir.glob(f"{vid}-*.md")) or list(findings_dir.glob(f"{vid}*.md"))
        md_file = matches[0] if matches else None

    if not md_file or not md_file.exists():
        issues.append("finding .md file not found — check finding_file path in findings.json")
        print(f"  ❌  .md file      : NOT FOUND")
    else:
        print(f"  ✅  .md file      : {md_file.name}")
        md_text = md_file.read_text()

        # Check 2: Dynamic Test Proof điền đủ
        if "## Dynamic Test Proof" not in md_text:
            issues.append("'## Dynamic Test Proof' section missing — complete /vuln-lab Step 6")
            print(f"  ❌  Proof section : MISSING")
        else:
            proof_start   = md_text.index("## Dynamic Test Proof")
            proof_section = md_text[proof_start:proof_start + 800]
            unfilled = [p for p in PLACEHOLDERS if p in proof_section]
            if unfilled:
                issues.append(
                    f"Dynamic Test Proof has unfilled placeholders — "
                    "paste real commands and server response from /vuln-lab"
                )
                print(f"  ❌  Proof section : has unfilled placeholders")
            else:
                print(f"  ✅  Proof section : filled")

    # Check 3: cvss_score > 0
    cvss = entry.get("cvss_score", 0.0)
    if not cvss or float(cvss) == 0.0:
        issues.append(
            f"cvss_score is {cvss} — calculate CVSS at https://www.first.org/cvss/calculator/3.1 "
            "and update findings.json"
        )
        print(f"  ❌  CVSS score    : {cvss} (not calculated)")
    else:
        print(f"  ✅  CVSS score    : {cvss}")

    # Check 4: affected_versions điền đủ
    affected = entry.get("affected_versions", "")
    if not affected or "?" in affected:
        issues.append(
            f"affected_versions='{affected}' — set the correct version range in findings.json "
            "(e.g. '<= 6.6.2')"
        )
        print(f"  ❌  affected_ver  : '{affected}' (not set)")
    else:
        print(f"  ✅  affected_ver  : {affected}")

    if issues:
        blocked.append((vid, issues))
        errors.extend([f"[{vid}] {issue}" for issue in issues])
    else:
        ready.append(entry)

# ── Final Verdict ─────────────────────────────────────────────
print("\n══════════════════════════════════════════════════════════")
if blocked:
    print(f"❌  GATE FAILED — {len(errors)} blocker(s) across {len(blocked)} finding(s):")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    print()
    print("   Fix all blockers above, then re-run /vuln-report.")
    sys.exit(1)

print(f"✅  GATE PASSED — {len(ready)} finding(s) ready for report generation:")
for f in ready:
    print(f"   {f['id']:<12} {f['severity']:<10} {f['title']}")
print()
print("   Proceed to Step 2 — generate CVE-draft.md")
PYEOF
```

---

### Step 2 — Generate CVE-draft.md cho từng finding

Chạy script Python bên dưới. Với mỗi VERIFIED finding, nó đọc file `.md` chi tiết và điền vào template CVE chuẩn.

```bash
python3 << 'PYEOF'
import json, re, sys
from pathlib import Path
from datetime import date

TARGET       = Path("$TARGET")
FINDINGS_JSON = TARGET / "findings" / "findings.json"
REPORT_DIR   = TARGET / "report"
REPORT_DIR.mkdir(exist_ok=True)

# Nếu chỉ muốn generate 1 finding cụ thể, điền ID vào đây (None = tất cả VERIFIED)
ONLY_ID = None   # ví dụ: "VULN-001"

data     = json.loads(FINDINGS_JSON.read_text())
project  = data["project"]
findings = data["findings"]

def read_section(md_text: str, heading: str) -> str:
    """Trích nội dung của một section trong file .md (từ heading đến heading tiếp theo)."""
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=\n## |\Z)"
    m = re.search(pattern, md_text, re.S | re.M)
    return m.group(1).strip() if m else ""

def read_code_block(md_text: str, heading: str) -> str:
    """Lấy nội dung trong block code đầu tiên sau heading."""
    section = read_section(md_text, heading)
    m = re.search(r"```[a-z]*\n(.*?)```", section, re.S)
    return m.group(1).strip() if m else section

severity_order = ["Critical", "High", "Medium", "Low"]

targets = [f for f in findings if f.get("status_verify_vuln") == "VERIFIED"]
if ONLY_ID:
    targets = [f for f in targets if f["id"] == ONLY_ID]

if not targets:
    print("Không có finding VERIFIED nào để generate")
    sys.exit(0)

for entry in sorted(targets, key=lambda x: severity_order.index(x["severity"]) if x["severity"] in severity_order else 99):
    vuln_id   = entry["id"]
    title     = entry["title"]
    severity  = entry["severity"]
    cwe_id    = entry.get("cwe_id", "CWE-???")
    cvss_score  = entry.get("cvss_score", 0.0)
    cvss_vector = entry.get("cvss_vector", "CVSS:3.1/...")
    vuln_class  = entry.get("vulnerability_class", "Unknown")
    file_path   = entry.get("file", "")
    line_no     = entry.get("line", "")
    route       = entry.get("function_or_route", "")
    affected    = entry.get("affected_versions", "<= ?.?.?")
    advisory_url = entry.get("advisory_url") or "*(chưa submit)*"
    cve_id      = entry.get("cve_id") or "*(chưa assign)*"
    disc_deadline = entry.get("disclosure_deadline") or "*(chưa tính)*"
    vendor_ack  = entry.get("vendor_ack_date") or "*(chưa nhận)*"
    fix_date    = entry.get("fix_released_date") or "*(chưa release)*"
    discovered  = entry.get("discovered_at", str(date.today()))

    # Đọc file .md chi tiết
    md_file_rel = entry.get("finding_file", "")
    md_file     = TARGET / md_file_rel if md_file_rel else None
    md_text     = md_file.read_text() if md_file and md_file.exists() else ""

    why_vuln      = read_section(md_text, "Why It's Vulnerable") or "*(xem finding file)*"
    attack_scen   = read_section(md_text, "Attack Scenario") or "*(xem finding file)*"
    impact        = read_section(md_text, "Impact") or "*(xem finding file)*"
    vuln_code     = read_code_block(md_text, "Vulnerable Code") or "*(xem finding file)*"
    fix_code      = read_code_block(md_text, "Recommended Fix") or "*(xem finding file)*"
    dyn_proof     = read_section(md_text, "Dynamic Test Proof") or "*(chưa điền)*"

    # Lấy language từ extension file
    lang = Path(file_path).suffix.lstrip(".") if file_path else "text"
    lang_map = {"php": "php", "py": "python", "js": "javascript", "ts": "typescript",
                "java": "java", "go": "go", "rb": "ruby", "c": "c", "cpp": "cpp"}
    lang = lang_map.get(lang, lang)

    report_file = REPORT_DIR / f"{vuln_id}-CVE-draft.md"

    content = f"""# Vulnerability Report — {project} / {vuln_id}

## Summary
- **Product**        : {project}
- **Version**        : {affected}
- **Vulnerability**  : {title}
- **Severity**       : {severity}
- **CVSS Score**     : {cvss_score} — {cvss_vector}
- **CWE**            : {cwe_id}
- **CVE ID**         : {cve_id}
- **Discovered by**  : *(your name / handle)*
- **Disclosure date**: {discovered}

---

## Vulnerability Details

### Description
{why_vuln}

### Affected Code
**File**: `{file_path}`
**Line**: {line_no}
**Route / Function**: `{route}`

```{lang}
{vuln_code}
```

### Root Cause
*(copy từ "Why It's Vulnerable" trong {vuln_id}.md — giải thích ngắn gọn)*

---

## Proof of Concept

### Attack Scenario
{attack_scen}

### Steps to Reproduce
*(từ Dynamic Test Proof trong {vuln_id}.md)*
{dyn_proof}

### Impact
{impact}

---

## CVSS Vector Breakdown

| Metric | Value | Reason |
|---|---|---|
| Attack Vector | *(Network / Local / Physical)* | *(điền lý do)* |
| Attack Complexity | *(Low / High)* | *(điền lý do)* |
| Privileges Required | *(None / Low / High)* | *(điền lý do)* |
| User Interaction | *(None / Required)* | *(điền lý do)* |
| Scope | *(Unchanged / Changed)* | *(điền lý do)* |
| Confidentiality | *(None / Low / High)* | *(điền lý do)* |
| Integrity | *(None / Low / High)* | *(điền lý do)* |
| Availability | *(None / Low / High)* | *(điền lý do)* |

> Tính CVSS chính xác tại: https://www.first.org/cvss/calculator/3.1

---

## Remediation

### Recommended Fix

```{lang}
{fix_code}
```

### References
- {cwe_id}: https://cwe.mitre.org/data/definitions/{cwe_id.replace("CWE-","")}.html
- OWASP: *(điền link liên quan nếu có)*
- Similar CVE: *(điền nếu có)*

---

## Disclosure Timeline

| Date | Action |
|---|---|
| {discovered} | Vulnerability discovered |
| *(YYYY-MM-DD)* | Vendor contacted |
| {vendor_ack} | Vendor acknowledged |
| {disc_deadline} | 90-day disclosure deadline |
| {fix_date} | Fix released |
| *(YYYY-MM-DD)* | CVE ID assigned: {cve_id} |
| *(YYYY-MM-DD)* | Public disclosure |

**Advisory**: {advisory_url}
"""

    report_file.write_text(content)
    print(f"✅  Generated: {report_file}")

print()
print(f"Reports saved to: {REPORT_DIR}/")
PYEOF
```

---

### Step 3 — Điền CVSS Vector Breakdown thủ công

Sau khi file được generate, mở từng `VULN-XXX-CVE-draft.md` và điền bảng CVSS Vector Breakdown.
Tham khảo hướng dẫn trong `vuln-full.md` (section CVSS guidance) hoặc dùng calculator online.

```bash
ls $REPORT_DIR/*.md
```

---

### Step 4 — Review checklist trước khi gửi vendor

```
□ Tất cả section đã được điền đầy đủ (không còn *(điền...)*)
□ CVSS score và vector khớp nhau
□ CWE ID chính xác
□ affected_versions khớp với latest stable release
□ Steps to Reproduce đủ chi tiết để vendor reproduce được
□ Recommended Fix đúng và minimal
□ Disclosure Timeline có ngày thực tế (không để YYYY-MM-DD)
```

---

## Notes
- File output: `$TARGET/report/<VULN-ID>-CVE-draft.md`
- Script tự động đọc các section từ `VULN-*.md` — nếu section trống thì ghi `*(xem finding file)*`
- CVSS Vector Breakdown phải điền thủ công (cần judgement của người nghiên cứu)
- Sau khi hoàn chỉnh report, dùng `/vuln-pr` để submit private advisory
- CVE ID chỉ request được sau khi vendor release bản vá
