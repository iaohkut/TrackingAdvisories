# Skill: vuln-email — Submit Confirmed Vulnerabilities via Email

## Purpose
Tự động tìm security contact email từ source code (SECURITY.md, security.txt, v.v.),
soạn email disclosure cho tất cả findings có status **CONFIRMED** trong `findings/`,
lưu ra `report/`, và gửi qua msmtp.

## Environment (pre-configured)
- **Mail CLI** : msmtp 1.8.32 (`/usr/bin/msmtp`)
- **Account**  : gmail (default)
- **Sender**   : `$VULN_SENDER_EMAIL` (trùng tài khoản trong ~/.msmtprc), ký tên `$VULN_SENDER_NAME`
- **Config**   : ~/.msmtprc (chmod 600)
- **Log**      : ~/.msmtp.log

## Usage
```
/vuln-email <project-name-or-path> [--test <your-email>]
```

**Examples:**
```
# Gửi thật tới vendor
/vuln-email bagisto

# Gửi test tới email của bạn trước khi gửi vendor
/vuln-email bagisto --test you@example.com

/vuln-email ~/Desktop/cve-research/targets/firefly-iii
/vuln-email .    ← chạy từ trong thư mục target
```

---

## Steps to Execute

### Step 0 — Resolve Project Path & Arguments
```bash
INPUT="<project argument>"
TEST_EMAIL=""   # set nếu có --test <email>
BASE="${VULN_TARGETS:-$HOME/Desktop/cve-research/targets}"   # thư mục chứa các target, chung cho mọi skill vuln-*
SENDER_EMAIL="${VULN_SENDER_EMAIL:?đặt VULN_SENDER_EMAIL = email gửi (trùng tài khoản trong ~/.msmtprc)}"
SENDER_NAME="${VULN_SENDER_NAME:?đặt VULN_SENDER_NAME = tên ký cuối email}"

# Parse --test flag từ arguments
# Ví dụ: /vuln-email bagisto --test you@example.com
if echo "<tất cả arguments>" | grep -q "\-\-test"; then
    TEST_EMAIL=$(echo "<tất cả arguments>" | grep -oE "\-\-test\s+\S+" | awk '{print $2}')
    INPUT=$(echo "<tất cả arguments>" | sed 's/--test\s*\S*//' | xargs)
fi

if echo "$INPUT" | grep -qE "^\./?$"; then
    TARGET=$(pwd)
    PROJECT=$(basename $TARGET)
elif echo "$INPUT" | grep -qE "^/|^~/"; then
    TARGET=$(realpath $INPUT)
    PROJECT=$(basename $TARGET)
else
    PROJECT=$INPUT
    TARGET=$BASE/$PROJECT
fi

if [ ! -d "$TARGET" ]; then
    echo "ERROR: Project not found at $TARGET"
    exit 1
fi

# Nếu có --test: gửi tới email test thay vì vendor
if [ -n "$TEST_EMAIL" ]; then
    echo "🧪 TEST MODE — email sẽ gửi tới: $TEST_EMAIL (không phải vendor)"
fi

echo "Project : $PROJECT"
echo "Target  : $TARGET"
echo "Sender  : $SENDER_EMAIL"
```

---

### Step 1 — Find Security Contact Email

Tìm theo thứ tự ưu tiên trong source code:

```bash
SECURITY_EMAIL=""

# 1. SECURITY.md ở root
SECURITY_EMAIL=$(grep -ihoE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" \
    $TARGET/SECURITY.md 2>/dev/null \
    | grep -iv "example\|noreply\|github\|test" | head -1)

# 2. .github/SECURITY.md
[ -z "$SECURITY_EMAIL" ] && \
SECURITY_EMAIL=$(grep -ihoE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" \
    $TARGET/.github/SECURITY.md 2>/dev/null \
    | grep -iv "example\|noreply\|github\|test" | head -1)

# 3. security.txt (RFC 9116)
for f in "$TARGET/.well-known/security.txt" "$TARGET/security.txt"; do
    [ -z "$SECURITY_EMAIL" ] && [ -f "$f" ] && \
    SECURITY_EMAIL=$(grep -iE "^Contact:\s*mailto:" "$f" \
        | sed 's/.*mailto://i' | tr -d ' ' | head -1)
done

# 4. README.md fallback
[ -z "$SECURITY_EMAIL" ] && \
SECURITY_EMAIL=$(grep -ihoE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" \
    $TARGET/README.md 2>/dev/null \
    | grep -iv "example\|noreply\|github\|test" | head -1)

if [ -z "$SECURITY_EMAIL" ]; then
    echo "⚠️  Không tìm thấy security contact email trong source code."
    echo "    Kiểm tra thủ công: SECURITY.md / .github/SECURITY.md / security.txt"
    echo "    Hoặc dùng /vuln-pr để tạo GitHub Private Advisory thay thế."
    exit 1
fi

echo "✅ Security contact (vendor): $SECURITY_EMAIL"

# Override recipient nếu đang ở TEST MODE
RECIPIENT_EMAIL="$SECURITY_EMAIL"
if [ -n "$TEST_EMAIL" ]; then
    RECIPIENT_EMAIL="$TEST_EMAIL"
    echo "🧪 TEST MODE: gửi tới $RECIPIENT_EMAIL thay vì $SECURITY_EMAIL"
fi
```

---

### Step 2 — Gate: Kiểm tra và chọn findings sẵn sàng gửi email

Script sẽ `exit 1` nếu bất kỳ finding nào chưa đủ điều kiện — vì **email đã gửi không thể undo**.

```bash
python3 << 'GATE_EOF'
import json, sys
from pathlib import Path

TARGET       = Path("$TARGET")
findings_dir = TARGET / "findings"
fj_path      = findings_dir / "findings.json"

errors   = []
warnings = []

print("╔══════════════════════════════════════════════════════╗")
print("║      GATE — Pre-Email Check (vuln-email)             ║")
print("╚══════════════════════════════════════════════════════╝")

# ── 0. findings.json tồn tại ─────────────────────────────────
print("\n── 0. findings.json ──")
if not fj_path.exists():
    print("  ❌  findings.json không tồn tại")
    print("\n❌  GATE FAILED — chạy /vuln-scan hoặc /vuln-full trước")
    sys.exit(1)

data      = json.loads(fj_path.read_text())
findings  = data.get("findings", [])
verified  = [f for f in findings if f.get("status_verify_vuln") == "VERIFIED"]
not_verif = [f for f in findings if f.get("status_verify_vuln") == "NOT_VERIFIED"]
not_repro = [f for f in findings if f.get("status_verify_vuln") == "NOT_REPRODUCIBLE"]

print(f"  Project          : {data.get('project','?')}  |  Scan: {data.get('scan_date','?')}")
print(f"  VERIFIED         : {len(verified)}  ← candidates for email")
print(f"  NOT_REPRODUCIBLE : {len(not_repro)}  ← bỏ qua")
print(f"  NOT_VERIFIED     : {len(not_verif)}  ← bỏ qua (chưa verify động)")

if not verified:
    print("\n❌  GATE FAILED — không có finding VERIFIED nào")
    print("   Chạy /vuln-lab để confirm finding trước, rồi chạy lại /vuln-email")
    sys.exit(1)

# ── Per-finding quality checks ────────────────────────────────
SEV_ORDER    = ["Critical", "High", "Medium", "Low"]
PLACEHOLDERS = [
    "[exact curl commands used]",
    "[exact commands]",
    "*(Để trống",
    "*(điền sau",
]

ready   = []
blocked = []

for entry in sorted(verified, key=lambda x: SEV_ORDER.index(x["severity"]) if x["severity"] in SEV_ORDER else 99):
    vid    = entry["id"]
    title  = entry["title"]
    issues = []
    warns  = []

    print(f"\n── {vid} — {title} ──")

    # Check 1: file .md tồn tại
    md_rel  = entry.get("finding_file", "")
    md_file = (TARGET / md_rel) if md_rel else None
    if not md_file or not md_file.exists():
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
            unfilled      = [p for p in PLACEHOLDERS if p in proof_section]
            if unfilled:
                issues.append(
                    "Dynamic Test Proof has unfilled placeholders — "
                    "paste real commands and server response from /vuln-lab"
                )
                print(f"  ❌  Proof section : has unfilled placeholders")
            else:
                print(f"  ✅  Proof section : filled")

    # Check 3: cvss_score > 0
    cvss = entry.get("cvss_score", 0.0)
    if not cvss or float(cvss) == 0.0:
        issues.append(
            f"cvss_score is {cvss} — calculate at https://www.first.org/cvss/calculator/3.1 "
            "and update findings.json"
        )
        print(f"  ❌  CVSS score    : {cvss} (not calculated)")
    else:
        print(f"  ✅  CVSS score    : {cvss}")

    # Check 4: affected_versions điền đủ
    affected = entry.get("affected_versions", "")
    if not affected or "?" in affected:
        issues.append(
            f"affected_versions='{affected}' — set correct version range in findings.json "
            "(e.g. '<= 6.6.2')"
        )
        print(f"  ❌  affected_ver  : '{affected}' (not set)")
    else:
        print(f"  ✅  affected_ver  : {affected}")

    # Check 5: advisory_url — warning nếu đã disclose qua GitHub Advisory
    advisory_url = entry.get("advisory_url")
    if advisory_url:
        warns.append(
            f"advisory_url already set: {advisory_url} — "
            "finding was disclosed via GitHub Advisory. "
            "Sending email too may cause double disclosure. Confirm this is intentional."
        )
        print(f"  ⚠️   advisory_url  : already set → double disclosure risk")
        print(f"       {advisory_url}")
    else:
        print(f"  ✅  advisory_url  : null (not yet disclosed)")

    # Check 6: hàng đợi PVR (report/pvr-queue/, do /vuln-pr, /vuln-full hoặc vuln-tracker ghi khi GitHub rate limit)
    queue_dir = TARGET / "report" / "pvr-queue"
    queued = sorted(queue_dir.glob(f"{vid}.*.json")) if queue_dir.is_dir() else []
    for qf in queued:
        try:
            q = json.loads(qf.read_text())
        except Exception:
            issues.append(f"không đọc được report/pvr-queue/{qf.name}")
            print(f"  ❌  PVR queue     : {qf.name} hỏng")
            continue
        if q.get("reason") == "unknown":
            issues.append(
                f"lần gửi PVR tới {q.get('repo')} không rõ kết quả — GitHub có thể đã có báo cáo này. "
                "Kiểm tra trên GitHub trước; nếu chắc chắn chưa có thì xóa mục đó khỏi hàng đợi (trang advisory "
                "của tracker) rồi chạy lại /vuln-email"
            )
            print(f"  ❌  PVR queue     : {q.get('repo')} — không rõ đã tới GitHub chưa")
        else:
            warns.append(
                f"đang trong hàng đợi PVR tới {q.get('repo')} ({q.get('status')}/{q.get('reason')}, "
                f"gửi lại sau {q.get('not_before') or '—'}). Gửi email THẬT sẽ rút báo cáo này khỏi hàng đợi "
                "(Step 4) để vendor không nhận cùng một lỗi qua 2 kênh."
            )
            print(f"  ⚠️   PVR queue     : {q.get('repo')} — {q.get('status')}/{q.get('reason')}")
    if not queued:
        print(f"  ✅  PVR queue     : không có")

    if issues:
        blocked.append((vid, issues))
        errors.extend([f"[{vid}] {issue}" for issue in issues])
    if warns:
        warnings.extend([f"[{vid}] {w}" for w in warns])
    if not issues:
        ready.append((vid, str(md_file) if md_file else ""))

# Write ready finding paths to temp file for Step 3 bash loop
if ready:
    Path("/tmp/vuln_email_ready.txt").write_text(
        "\n".join(path for _, path in ready if path)
    )

# ── Final Verdict ─────────────────────────────────────────────
print("\n══════════════════════════════════════════════════════════")
if warnings:
    print("⚠️  Warnings (non-blocking):")
    for w in warnings:
        print(f"   • {w}")
    print()

if errors:
    print(f"❌  GATE FAILED — {len(errors)} blocker(s) across {len(blocked)} finding(s):")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    print()
    print("   Email không thể undo sau khi gửi. Resolve all blockers trước.")
    sys.exit(1)
else:
    print(f"✅  GATE PASSED — {len(ready)} finding(s) ready to send:")
    for vid, _ in ready:
        e = next(f for f in verified if f["id"] == vid)
        print(f"   {vid:<12} {e['severity']:<10} {e['title']}")
    print("\n   Proceed to Step 3.")
GATE_EOF

# Đọc lại danh sách findings đã pass gate vào bash array cho Step 3
CONFIRMED_FINDINGS=()
if [ -f /tmp/vuln_email_ready.txt ]; then
    while IFS= read -r line; do
        [ -n "$line" ] && CONFIRMED_FINDINGS+=("$line")
    done < /tmp/vuln_email_ready.txt
fi

echo "Findings ready for email: ${#CONFIRMED_FINDINGS[@]}"
```

---

### Step 3 — Compose & Save Email Per Finding

Với mỗi file trong `$CONFIRMED_FINDINGS`, đọc toàn bộ nội dung và extract:

```
VULN_ID        ← VULN-001, VULN-002, ... (từ tên file hoặc dòng H1)
VULN_TITLE     ← dòng H1: # VULN-00N — <Title>
CWE            ← **CWE**: CWE-XX — ...
SEVERITY       ← **Severity**: High / Medium / ...
CVSS_SCORE     ← CVSS:3.1/AV:...
AFFECTED_FILE  ← **File**: `path/to/file:line`
ATTACK_SCENARIO ← nội dung section ## Attack Scenario
IMPACT         ← nội dung section ## Impact
FIX            ← nội dung section ## Fix / Fix Recommendation
DYNAMIC_PROOF  ← nội dung section ## Dynamic Test Proof (nếu có)
DEADLINE       ← date +%Y-%m-%d của ngày hôm nay + 90 ngày
```

Soạn email và lưu ra `$TARGET/report/disclosure-email-<VULN_ID>.md`:

```markdown
To: <SECURITY_EMAIL>
Subject: [Security Vulnerability] <VULN_TITLE> (<CWE>, <SEVERITY>)

---

Hello <PROJECT> Security Team,

I am writing to responsibly disclose a security vulnerability I discovered
in <PROJECT> (latest version at time of discovery).

## Summary

- **Vulnerability** : <VULN_TITLE>
- **Severity**      : <SEVERITY>
- **CVSS Score**    : <CVSS_SCORE>
- **CWE**           : <CWE>

## Affected Code

**File**: <AFFECTED_FILE>

<vulnerable code snippet từ finding>

## Attack Scenario

<ATTACK_SCENARIO>

## Impact

<IMPACT>

## Proof of Concept

<DYNAMIC_PROOF nếu có, nếu không thì static PoC từ Attack Scenario>

## Recommended Fix

<FIX>

## Disclosure Timeline

I follow the standard 90-day responsible disclosure policy.
I will not publish details of this vulnerability before **<DEADLINE>**.

Please confirm receipt of this report.

Best regards,
<SENDER_NAME>
<SENDER_EMAIL>
```

```bash
EMAIL_FILE="$TARGET/report/disclosure-email-${VULN_ID}.md"
# write content above to $EMAIL_FILE
echo "✅ Saved: $EMAIL_FILE"
```

---

### Step 4 — Send via msmtp

Khi gửi THẬT (không có `--test`) mà finding còn trong hàng đợi PVR (`report/pvr-queue/`), báo cáo đó được rút
ra **trước** khi gửi email — nếu không, vuln-tracker có thể tự gửi nó lên GitHub khi hết rate limit và vendor
nhận cùng một lỗi qua 2 kênh. Gửi email lỗi thì trả báo cáo về hàng đợi. Tất cả nằm trong một khối lệnh vì
biến shell không giữ được giữa các lần chạy.

```bash
SUBJECT="[Security Vulnerability] ${VULN_TITLE} (${CWE}, ${SEVERITY})"

# Bỏ 3 dòng header (To/Subject/---) lấy phần body
BODY=$(tail -n +4 "$EMAIL_FILE")

PVR_QUEUE="${VULN_PVR_QUEUE:-$HOME/Desktop/Tools/vuln-tracker/vuln_tracker/pvr_queue.py}"
WITHDRAWN=""
if [ -z "$TEST_EMAIL" ] && find "$TARGET/report/pvr-queue" -maxdepth 1 -name "${VULN_ID}.*.json" 2>/dev/null | grep -q .; then
    [ -f "$PVR_QUEUE" ] || { echo "❌ $VULN_ID đang trong hàng đợi PVR nhưng không thấy $PVR_QUEUE — không gửi email (tránh báo cáo 2 kênh)"; exit 1; }
    python3 -I "$PVR_QUEUE" withdraw --target "$TARGET" --id "$VULN_ID" --reason "email tới $SECURITY_EMAIL" >/dev/null \
      || { echo "❌ Không rút được $VULN_ID khỏi hàng đợi PVR — không gửi email"; exit 1; }
    WITHDRAWN=1
    echo "↪ Đã rút báo cáo PVR của $VULN_ID khỏi hàng đợi (gửi qua email thay thế)"
fi

{
    printf "To: %s\n" "$SECURITY_EMAIL"
    printf "From: %s\n" "$SENDER_EMAIL"
    printf "Subject: %s\n" "$SUBJECT"
    printf "Content-Type: text/plain; charset=UTF-8\n"
    printf "\n"
    printf "%s\n" "$BODY"
} | msmtp "$RECIPIENT_EMAIL"
SEND_RC=$?

if [ $SEND_RC -eq 0 ]; then
    echo "✅ Sent → $RECIPIENT_EMAIL"
    if [ -n "$WITHDRAWN" ]; then
        echo "   Báo cáo PVR của $VULN_ID đã rút khỏi hàng đợi → report/pvr-queue/withdrawn/"
    fi
else
    echo "❌ Send failed — kiểm tra: cat ~/.msmtp.log | tail -20"
    if [ -n "$WITHDRAWN" ]; then
        python3 -I "$PVR_QUEUE" restore --target "$TARGET" --id "$VULN_ID" >/dev/null \
          && echo "↩️  Đã trả báo cáo PVR của $VULN_ID về hàng đợi" \
          || echo "⚠️  Không trả được báo cáo PVR về hàng đợi — xem report/pvr-queue/withdrawn/"
    fi
    exit 1
fi
```

---

### Step 5 — Record Sent Status

```bash
LOG="$TARGET/report/disclosure-log.md"

if [ ! -f "$LOG" ]; then
    printf "# Disclosure Log\n\n| Date | VULN-ID | Channel | Recipient | Status |\n|---|---|---|---|---|\n" > "$LOG"
fi

MODE_TAG=$([ -n "$TEST_EMAIL" ] && echo "Test ✅" || echo "Sent ✅")
printf "| %s | %s | Email (msmtp) | %s | %s |\n" \
    "$(date +%Y-%m-%d)" "$VULN_ID" "$RECIPIENT_EMAIL" "$MODE_TAG" >> "$LOG"

echo "✅ Logged: $LOG"

# Gửi THẬT → cập nhật findings.json (status = DISCLOSED) và dòng Status trong file .md của finding.
# Gửi --test thì không đổi gì. findings.json không có trường cho email: bằng chứng gửi là dòng "Sent" ở trên
# trong disclosure-log.md (vuln-tracker đọc cả hai). Không đụng advisory_url.
if [ -z "$TEST_EMAIL" ]; then
TARGET="$TARGET" VULN_ID="$VULN_ID" python3 -I - <<'UPDATE_EOF'
import json, os, re, tempfile
from pathlib import Path

target, vid = Path(os.environ["TARGET"]), os.environ["VULN_ID"]
fj = target / "findings" / "findings.json"

def atomic_write(path, data: bytes):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data); fh.flush(); os.fsync(fh.fileno())
        os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True); raise

entry = None
if not fj.is_file():
    # target định dạng cũ (chỉ có file .md): vuln-tracker dựng trạng thái từ .md, nên chỉ cần sửa .md
    print(f"ℹ️  Không có findings/findings.json — chỉ cập nhật file .md")
else:
    raw = fj.read_bytes()
    data = json.loads(raw)
    entry = next((e for e in data.get("findings", []) if str(e.get("id")) == vid), None)
    if entry is None:
        print(f"⚠️  {vid} không có trong findings.json — thêm entry bằng tay (disclosure-log.md đã ghi nhận lần gửi)")
    elif entry.get("status") != "DISCLOSED":
        old_status = entry.get("status")
        entry["status"] = "DISCLOSED"
        # giữ kiểu file: indent 2, chỉ escape ASCII nếu file vốn toàn ASCII, giữ newline cuối
        text = json.dumps(data, indent=2, ensure_ascii=raw.isascii()) + ("\n" if raw.endswith(b"\n") else "")
        atomic_write(fj, text.encode("utf-8"))
        print(f"✅ findings.json: {vid} status {old_status} → DISCLOSED")
    else:
        print(f"✅ findings.json: {vid} đã là DISCLOSED")

# Dòng Status trong file .md: "## Status\nCONFIRMED" hoặc "**Status**: CONFIRMED (...)"
ff = str((entry or {}).get("finding_file") or "")
cands = [target / ff, target / "findings" / ff] if ff else []
cands += sorted((target / "findings").glob(f"{vid}-*.md"))
md = next((c for c in cands if c.is_file() and c.suffix == ".md"), None)
if md is None:
    print(f"⚠️  Không tìm thấy file .md của {vid} — sửa dòng Status bằng tay")
else:
    t = md.read_text(encoding="utf-8")
    new, n = re.subn(r"(^##\s*Status\s*\n+\s*\**\s*)([A-Za-z_]+)", r"\g<1>DISCLOSED", t, count=1, flags=re.M)
    if not n:
        new, n = re.subn(r"(^\s*(?:[-*]\s*)?\*\*Status\*\*\s*:\s*)([A-Za-z_]+)", r"\g<1>DISCLOSED",
                         t, count=1, flags=re.M | re.I)
    if n and new != t:
        atomic_write(md, new.encode("utf-8"))
        print(f"✅ {md.relative_to(target)}: Status → DISCLOSED")
    elif n:
        print(f"✅ {md.relative_to(target)}: Status đã là DISCLOSED")
    else:
        print(f"⚠️  {md.relative_to(target)}: không thấy dòng Status — sửa bằng tay")
UPDATE_EOF
fi
```

---

### Step 6 — Final Summary

```
═══════════════════════════════════════════
  vuln-email — <project>
═══════════════════════════════════════════

Security contact : <SECURITY_EMAIL> (vendor)
Recipient        : <RECIPIENT_EMAIL>  ← test email nếu --test, vendor nếu không
Sender           : <SENDER_EMAIL> (msmtp)
Mode             : 🧪 TEST  /  🚀 LIVE

Findings processed:
  [VULN-001] <title> → Sent ✅ → report/disclosure-email-VULN-001.md (findings.json: DISCLOSED)
  [VULN-002] <title> → Skipped (not CONFIRMED)

Disclosure log   : report/disclosure-log.md
PVR queue        : [VULN-001] rút khỏi hàng đợi (đã gửi email) / không có

Next steps:
  □ Chờ vendor phản hồi (thường 1-5 ngày làm việc)
  □ Nếu không có phản hồi sau 14 ngày → gửi follow-up
  □ Deadline 90 ngày: <DATE + 90 days>
  □ Sau khi vendor confirm fix → request CVE ID
═══════════════════════════════════════════
```

---

## Notes

- Chỉ gửi findings có status **CONFIRMED** — không gửi candidates chưa verify động
- Nếu không tìm được email trong source → dừng và gợi ý dùng `/vuln-pr`
- Mỗi finding gửi trong **một email riêng** để vendor dễ track
- `disclosure-email-VULN-00N.md` lưu lại nội dung chính xác đã gửi
- `disclosure-log.md` là audit trail của toàn bộ quá trình disclosure
- Gửi thật xong, Step 5 đặt `status = DISCLOSED` trong `findings.json` và dòng Status của file `.md` (không đổi `advisory_url`); gửi `--test` không đổi gì
- Không bao giờ public disclose trước khi vendor xác nhận fix đã merge
- Deadline 90 ngày tính từ ngày gửi email đầu tiên

## Email và hàng đợi PVR (GitHub rate limit)

Từ 01/10/2026 GitHub giới hạn báo cáo PVR mới (25/ngày mỗi tài khoản, 5/ngày vào một repo, mặc định 10/ngày mỗi
repo cho mọi người cộng lại). `/vuln-pr`, `/vuln-full` và vuln-tracker giữ các báo cáo bị chặn trong
`report/pvr-queue/` rồi gửi lại khi hết 24 giờ. Email không bị giới hạn này, nên là kênh thay thế hợp lệ khi
dự án có email bảo mật trong SECURITY.md — nhưng mỗi finding chỉ nên báo qua **một** kênh:
- Gate (Step 2) cảnh báo finding đang trong hàng đợi PVR, và **chặn** finding có lần gửi PVR "không rõ kết quả"
  (GitHub có thể đã có báo cáo) cho tới khi bạn kiểm tra trên GitHub.
- Gửi email thật → báo cáo PVR của finding được rút sang `report/pvr-queue/withdrawn/` trước khi gửi; email lỗi
  thì trả lại hàng đợi. Chế độ `--test` không đụng tới hàng đợi.
- Sau khi email thật được ghi "Sent" vào `disclosure-log.md`, `pvr_queue.py` từ chối gửi finding đó qua GitHub
  và vuln-tracker không tự gửi. Nếu vendor yêu cầu gửi thêm qua GitHub Security Advisory: dùng
  `--allow-other-channel` với `pvr_queue.py`, hoặc ô xác nhận "Vendor yêu cầu gửi thêm qua GitHub" trên trang
  advisory của tracker.
