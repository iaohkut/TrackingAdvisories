# Skill: vuln-pr — Disclose a Confirmed Vulnerability (Private Advisory or PR Fallback)

## Purpose
Apply a surgical fix for a confirmed vulnerability and disclose it responsibly.
**Default**: GitHub Private Security Advisory (keeps vuln details private until vendor patches).
**Fallback**: Public Pull Request — only when repo does not support private reporting and no other channel exists.

## Usage
```
/vuln-pr <project-name> <VULN-ID> [base-branch]
```

**Examples:**
```
/vuln-pr firefly-iii VULN-002
/vuln-pr myapp VULN-001 develop
```

Default `base-branch` is `main`. Pass `develop` or another branch if the project uses a different integration branch.

## Steps to Execute

### Step 0 — Set Variables
```bash
PROJECT=<project-name>           # từ argument đầu tiên: tên target trong $VULN_TARGETS, hoặc đường dẫn
VULN_ID=<VULN-ID>               # từ argument thứ hai
BASE="${VULN_TARGETS:-$HOME/Desktop/cve-research/targets}"   # thư mục chứa các target, chung cho mọi skill vuln-*
case "$PROJECT" in
    .|./|/*|./*|../*|"~"*) TARGET_PATH=$(realpath -m "${PROJECT/#\~/$HOME}"); PROJECT=$(basename "$TARGET_PATH") ;;
    *) TARGET_PATH="$BASE/$PROJECT" ;;
esac
[ -d "$TARGET_PATH/findings" ] || { echo "❌ Không thấy target $TARGET_PATH (thiếu findings/) — thư mục target hiện là $BASE (đổi bằng biến VULN_TARGETS)"; exit 1; }

echo "Project : $PROJECT"
echo "Finding : $VULN_ID"
echo "Target  : $TARGET_PATH"
```

### Step 1 — Read the Finding
Read `$TARGET_PATH/findings/$VULN_ID-*.md` to understand:
- Exact file and line numbers to change
- The fix recommendation (Option A/B/C)
- Root cause (needed for PR description)

### Step 1.G — Gate: Pre-Disclosure Check

Chạy script này sau Step 1, **trước bất kỳ hành động nào** (tạo branch, commit, submit advisory).
Script sẽ `exit 1` nếu finding chưa sẵn sàng để disclose — vì advisory đã submit không thể undo.

```bash
python3 << 'GATE_EOF'
import json, sys
from pathlib import Path

TARGET_PATH  = Path("$TARGET_PATH")
VULN_ID      = "$VULN_ID"
findings_dir = TARGET_PATH / "findings"

errors   = []
warnings = []

print("╔══════════════════════════════════════════════════════╗")
print("║      GATE — Pre-Disclosure Check (vuln-pr)           ║")
print("╚══════════════════════════════════════════════════════╝")

# ── 1. Finding file tồn tại ──────────────────────────────────
print("\n── 1. Finding File ──")
md_matches = list(findings_dir.glob(f"{VULN_ID}-*.md"))
if not md_matches:
    md_matches = list(findings_dir.glob(f"{VULN_ID}*.md"))

if not md_matches:
    errors.append(
        f"Finding file not found: findings/{VULN_ID}-*.md\n"
        "   Run /vuln-scan then /vuln-lab to generate and confirm the finding first."
    )
    print(f"  ❌  {VULN_ID}-*.md  not found in findings/")
    # Cannot continue checks without the file
    print("\n══════════════════════════════════════════════════════════")
    print(f"❌  GATE FAILED — {len(errors)} blocker(s):")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    sys.exit(1)

md_file = md_matches[0]
content = md_file.read_text()
print(f"  ✅  {md_file.name}")

# ── 2. Status = CONFIRMED ─────────────────────────────────────
print("\n── 2. Confirmation Status ──")
top = content[:400]
if "DISCLOSED" in top:
    errors.append(
        f"{VULN_ID} status is DISCLOSED — already reported to vendor. "
        "Check findings.json for advisory_url. Do not submit a duplicate advisory."
    )
    print(f"  ❌  Status: DISCLOSED — already disclosed, do not resubmit")
elif "CONFIRMED" in top:
    print(f"  ✅  Status: CONFIRMED")
elif "CANDIDATE" in top:
    errors.append(
        f"{VULN_ID} status is still CANDIDATE — not dynamically confirmed. "
        "Run /vuln-lab to reproduce the finding before disclosing."
    )
    print(f"  ❌  Status: CANDIDATE — run /vuln-lab first")
else:
    errors.append(
        f"Could not detect status in top of {md_file.name}. "
        "Ensure the first line after '## Status' is CONFIRMED."
    )
    print(f"  ❌  Status: unreadable — check top of {md_file.name}")

# ── 3. Dynamic Test Proof filled ─────────────────────────────
print("\n── 3. Dynamic Test Proof ──")
if "## Dynamic Test Proof" not in content:
    errors.append(
        f"'## Dynamic Test Proof' section missing in {md_file.name}. "
        "Complete /vuln-lab Step 6 — paste exact commands, response, and verdict."
    )
    print(f"  ❌  '## Dynamic Test Proof' section missing")
else:
    proof_start   = content.index("## Dynamic Test Proof")
    proof_section = content[proof_start:proof_start + 800]
    placeholders  = [
        "[exact curl commands used]",
        "[exact commands]",
        "*(Để trống",
        "*(điền sau",
    ]
    unfilled = [p for p in placeholders if p in proof_section]
    if unfilled:
        errors.append(
            f"Dynamic Test Proof in {md_file.name} still has unfilled placeholders. "
            "Fill in exact commands, raw server response, and Verdict before disclosing."
        )
        print(f"  ❌  Section has unfilled placeholders — complete /vuln-lab Step 6 first")
    else:
        if "Verdict" in proof_section or "CONFIRMED" in proof_section:
            print(f"  ✅  Dynamic Test Proof: filled with evidence and verdict")
        else:
            warnings.append(
                f"Dynamic Test Proof section may lack a clear Verdict in {md_file.name} — verify content"
            )
            print(f"  ⚠️   Dynamic Test Proof: no clear Verdict line found — verify content")

# ── 4. findings.json: VERIFIED + not already disclosed ───────
print("\n── 4. findings.json State ──")
fj_path = findings_dir / "findings.json"
if not fj_path.exists():
    errors.append(
        "findings.json not found. "
        "Create it in /vuln-scan Phase 1.5 and ensure VULN_ID entry has status_verify_vuln=VERIFIED."
    )
    print(f"  ❌  findings.json not found")
else:
    try:
        data  = json.loads(fj_path.read_text())
        entry = next((f for f in data.get("findings", []) if f["id"] == VULN_ID), None)
        if not entry:
            errors.append(
                f"{VULN_ID} not in findings.json. "
                "Add the entry with status=CONFIRMED and status_verify_vuln=VERIFIED."
            )
            print(f"  ❌  {VULN_ID} missing from findings.json")
        else:
            verify       = entry.get("status_verify_vuln", "?")
            status       = entry.get("status", "?")
            advisory_url = entry.get("advisory_url")

            # Check verify_vuln
            if verify == "VERIFIED":
                print(f"  ✅  status_verify_vuln: VERIFIED")
            elif verify == "NOT_VERIFIED":
                errors.append(
                    f"findings.json shows status_verify_vuln=NOT_VERIFIED for {VULN_ID}. "
                    "Run /vuln-lab and set status_verify_vuln=VERIFIED before disclosing."
                )
                print(f"  ❌  status_verify_vuln: NOT_VERIFIED — run /vuln-lab first")
            else:
                # null, thiếu trường, NOT_REPRODUCIBLE hay gõ sai: đều CHẶN — chỉ VERIFIED mới được disclose
                verify = entry.get("status_verify_vuln")
                errors.append(
                    f"status_verify_vuln={verify!r} for {VULN_ID} — only VERIFIED findings can be disclosed. "
                    "Run /vuln-lab, then set status_verify_vuln=VERIFIED (or NOT_REPRODUCIBLE and do not disclose)."
                )
                print(f"  ❌  status_verify_vuln: {verify!r} — không phải VERIFIED, không disclose")
                print(f"  ⚠️   status_verify_vuln: {verify}")

            # Check not already disclosed
            if advisory_url:
                errors.append(
                    f"{VULN_ID} already has advisory_url in findings.json: {advisory_url}\n"
                    "   Do not submit a duplicate advisory. "
                    "If the previous advisory was rejected, clear advisory_url first."
                )
                print(f"  ❌  advisory_url already set: {advisory_url}")
            else:
                print(f"  ✅  advisory_url: null (not yet disclosed)")

            print(f"       status={status}  status_verify_vuln={verify}")
    except Exception as e:
        errors.append(f"findings.json malformed: {e}")
        print(f"  ❌  findings.json malformed: {e}")

# ── Final Verdict ─────────────────────────────────────────────
print("\n══════════════════════════════════════════════════════════")
if warnings:
    print("⚠️  Warnings (non-blocking):")
    for w in warnings:
        print(f"   • {w}")
    print()

if errors:
    print(f"❌  GATE FAILED — {len(errors)} blocker(s) — DO NOT proceed to disclosure:")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    print()
    print("   Advisory submissions cannot be undone. Resolve all blockers first.")
    sys.exit(1)
else:
    print(f"✅  GATE PASSED — {VULN_ID} ready for disclosure. Proceed to Step 2.")
GATE_EOF
```

### Step 2 — Verify gh CLI is Available
```bash
/usr/bin/gh --version || echo "gh chưa cài — cài bằng: sudo apt install gh"

# Login if needed:
/usr/bin/gh auth login
/usr/bin/gh auth status
# Tài khoản GitHub để submit advisory: biến VULN_GH_ACCOUNT (bắt buộc, thiếu thì dừng; biến này
# đặt trước khi chạy claude). Token lấy từ keyring của gh, nếu không có thì từ GITHUB_TOKEN; chỉ dùng khi
# GitHub xác nhận đúng tài khoản, không bao giờ tự chuyển sang tài khoản khác. Token không ghi vào file.
GH_ACCOUNT="${VULN_GH_ACCOUNT:?đặt VULN_GH_ACCOUNT = tài khoản GitHub dùng để submit advisory}"
GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "$GH_ACCOUNT" 2>/dev/null)"
[ -n "$GH_TOKEN" ] || GH_TOKEN="${GITHUB_TOKEN:-}"
export GH_TOKEN
[ "$(/usr/bin/gh api user --jq .login 2>/dev/null)" = "$GH_ACCOUNT" ] || { echo "❌ Không có token của tài khoản $GH_ACCOUNT (keyring hoặc GITHUB_TOKEN) — dừng để không submit bằng nhầm tài khoản"; exit 1; }
echo "✅ Submit bằng tài khoản GitHub: $GH_ACCOUNT"
```

### Step 3 — Create Fix Branch
```bash
cd $TARGET_PATH

# Name branch clearly
git checkout -b fix/<short-vuln-description>
# e.g. fix/stored-xss-ale-piggy-name
#      fix/ssrf-webhook-private-ip
#      fix/sensitive-data-error-email
```

### Step 4 — Apply the Fix
Read the target file first, then apply the minimal surgical change:
- Fix only the vulnerable code — do not refactor surrounding code
- Do not add comments unless the fix logic is non-obvious
- Verify the diff looks exactly right before committing

### Step 5 — Commit
```bash
git add <changed-file>
git commit -m "$(cat <<'EOF'
Fix <vulnerability class> in <component> (<CWE-ID>)

<One paragraph: what was wrong and why. Reference the file and the
root cause. Explain why the fix is correct and minimal.>
EOF
)" ${VULN_COAUTHOR:+--trailer "Co-Authored-By: $VULN_COAUTHOR"}
```

### Step 6 — Check Private Vulnerability Reporting
```bash
OWNER=<upstream-owner>   # owner của upstream repo (không phải fork của bạn)
REPO=$PROJECT            # lấy từ biến đã set ở Step 0

# Tài khoản GitHub để submit advisory: biến VULN_GH_ACCOUNT (bắt buộc, thiếu thì dừng; biến này
# đặt trước khi chạy claude). Token lấy từ keyring của gh, nếu không có thì từ GITHUB_TOKEN; chỉ dùng khi
# GitHub xác nhận đúng tài khoản, không bao giờ tự chuyển sang tài khoản khác. Token không ghi vào file.
GH_ACCOUNT="${VULN_GH_ACCOUNT:?đặt VULN_GH_ACCOUNT = tài khoản GitHub dùng để submit advisory}"
GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "$GH_ACCOUNT" 2>/dev/null)"
[ -n "$GH_TOKEN" ] || GH_TOKEN="${GITHUB_TOKEN:-}"
export GH_TOKEN
[ "$(/usr/bin/gh api user --jq .login 2>/dev/null)" = "$GH_ACCOUNT" ] || { echo "❌ Không có token của tài khoản $GH_ACCOUNT (keyring hoặc GITHUB_TOKEN) — dừng để không submit bằng nhầm tài khoản"; exit 1; }
# Module gửi báo cáo + hàng đợi rate limit, dùng chung với vuln-tracker. Không có thì dừng, không gửi "trần".
PVR_QUEUE="${VULN_PVR_QUEUE:-$HOME/Desktop/Tools/vuln-tracker/vuln_tracker/pvr_queue.py}"
[ -f "$PVR_QUEUE" ] || { echo "❌ Không thấy $PVR_QUEUE — đặt VULN_PVR_QUEUE trỏ tới pvr_queue.py của vuln-tracker rồi chạy lại"; exit 1; }
# Hỏi GitHub repo có bật PVR không. Không hỏi được (mạng, token, rate limit API...) thì DỪNG:
# không bao giờ coi "không hỏi được" là "PVR tắt" rồi rẽ sang public PR (lộ lỗ hổng ra public).
PRIVATE_ENABLED=$(python3 -I "$PVR_QUEUE" check-pvr "$OWNER/$REPO") \
  || { echo "❌ Không kiểm tra được PVR của $OWNER/$REPO — dừng, thử lại sau"; exit 1; }

if [ "$PRIVATE_ENABLED" = "true" ]; then
    echo "✅ Private vulnerability reporting ENABLED — dùng private advisory"
else
    echo "⚠️  Private vulnerability reporting DISABLED — kiểm tra kênh thay thế trước"
    # Kiểm tra SECURITY.md
    /usr/bin/gh api repos/$OWNER/$REPO/contents/SECURITY.md --jq '.download_url' 2>/dev/null \
      | xargs curl -s 2>/dev/null | head -20
fi
```

### Step 7A — Path A: Private Security Advisory (khi PRIVATE_ENABLED = true)

> Dùng endpoint `/reports` — dành cho **external reporter**, chỉ cần `repo` scope.
> (Endpoint `/security-advisories` yêu cầu quyền admin/maintainer → 403 với external reporter.)

```bash
# Build JSON payload — dùng python3 để đảm bảo vulnerabilities là array thực sự
# (gh api --field treat '[...]' như string → 422 error)
python3 -c "
import json, sys
desc = sys.stdin.read()
payload = {
    'summary': '<one-line: Stored XSS in X via Y / SSRF in Z endpoint>',
    'severity': '<critical|high|medium|low>',
    'description': desc,
    'vulnerabilities': [{'package':{'name':'<component-name>','ecosystem':'pip'},'vulnerable_version_range':'<= <version>'}]
}
print(json.dumps(payload))
" <<'BODY' > /tmp/report_payload.json
## Vulnerability Details

**File**: `path/to/vulnerable/file.ext`
**Line**: <line number>
**CWE**: <CWE-ID — CWE Name>
**Severity**: Critical / High / Medium / Low
**CVSS**: <X.X — vector string>

### Root Cause
<Explain WHY the code was vulnerable>

### Attack Scenario
1. <Step 1>
2. <Step 2>
3. <Step 3 — result>

### Impact
- **Type**: <CWE-ID — name>
- **Auth required**: Yes/No
- **Consequence**: <session hijack / data leak / RCE / etc.>

### Vulnerable Code (`file.ext` lines N-M)
```
<vulnerable snippet>
```

### Recommended Fix
```
<fixed snippet>
```

### Verification
Confirmed on v<version> — <brief description of dynamic proof>
BODY

# Tài khoản GitHub để submit advisory: biến VULN_GH_ACCOUNT (bắt buộc, thiếu thì dừng; biến này
# đặt trước khi chạy claude). Token lấy từ keyring của gh, nếu không có thì từ GITHUB_TOKEN; chỉ dùng khi
# GitHub xác nhận đúng tài khoản, không bao giờ tự chuyển sang tài khoản khác. Token không ghi vào file.
GH_ACCOUNT="${VULN_GH_ACCOUNT:?đặt VULN_GH_ACCOUNT = tài khoản GitHub dùng để submit advisory}"
GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "$GH_ACCOUNT" 2>/dev/null)"
[ -n "$GH_TOKEN" ] || GH_TOKEN="${GITHUB_TOKEN:-}"
export GH_TOKEN
[ "$(/usr/bin/gh api user --jq .login 2>/dev/null)" = "$GH_ACCOUNT" ] || { echo "❌ Không có token của tài khoản $GH_ACCOUNT (keyring hoặc GITHUB_TOKEN) — dừng để không submit bằng nhầm tài khoản"; exit 1; }
# ⚠️ Kiểm tra duplicate trước khi submit — tránh tạo advisory trùng
SUMMARY='<one-line: Stored XSS in X via Y / SSRF in Z endpoint>'   # phải khớp với summary ở trên
EXISTING=$(/usr/bin/gh api repos/$OWNER/$REPO/security-advisories \
  --jq ".[] | select(.summary == \"$SUMMARY\") | .ghsa_id" 2>/dev/null | head -1)

PVR_QUEUE="${VULN_PVR_QUEUE:-$HOME/Desktop/Tools/vuln-tracker/vuln_tracker/pvr_queue.py}"
[ -f "$PVR_QUEUE" ] || { echo "❌ Không thấy $PVR_QUEUE — dừng"; exit 1; }
ADVISORY_URL=""; GHSA_ID=""
if [ -n "$EXISTING" ]; then
    echo "⚠️  Advisory đã tồn tại: $EXISTING — bỏ qua để tránh duplicate"
    GHSA_ID=$EXISTING
    ADVISORY_URL="https://github.com/$OWNER/$REPO/security/advisories/$EXISTING"
else
    # Gửi qua pvr_queue.py — payload đọc thẳng từ file (không qua shell variable → không word-splitting).
    # Module này:
    #   - kiểm tra lại GH_TOKEN đúng là $GH_ACCOUNT
    #   - từ chối nếu findings.json đã có advisory_url, hoặc finding đã nằm trong hàng đợi (chống gửi trùng)
    #   - GitHub chặn vì rate limit → KHÔNG có gì được tạo; lưu nguyên payload vào report/pvr-queue/ để gửi lại sau
    #   - repo vừa bị rate limit ở một finding trước → không gửi nữa, xếp hàng luôn (không "dội" GitHub)
    python3 -I "$PVR_QUEUE" submit --target "$TARGET_PATH" --id "$VULN_ID" --repo "$OWNER/$REPO" \
      --payload /tmp/report_payload.json --account "$GH_ACCOUNT" --fix-branch "fix/<branch-name>" \
      > /tmp/advisory_response.json
    SUBMIT_RC=$?
    cat /tmp/advisory_response.json
    case $SUBMIT_RC in
      0) ADVISORY_URL=$(jq -r '.url' /tmp/advisory_response.json)
         GHSA_ID=$(jq -r '.ghsa_id' /tmp/advisory_response.json) ;;
      3) echo "⏳ $VULN_ID chưa gửi được: GitHub đang rate limit. Đã vào hàng đợi, gửi lại sau $(jq -r '.not_before' /tmp/advisory_response.json) (UTC)" ;;
      4) echo "❌ $VULN_ID: $(jq -r '.error' /tmp/advisory_response.json)"
         echo "   result=$(jq -r '.result' /tmp/advisory_response.json) — 'unknown' = GitHub CÓ THỂ đã nhận báo cáo: kiểm tra trước khi gửi lại" ;;
      *) echo "❌ $VULN_ID: không gửi (xem lỗi ở trên)" ;;
    esac
fi

if [ -n "$GHSA_ID" ] && [ "$GHSA_ID" != "null" ]; then
    echo "Advisory (private draft): $ADVISORY_URL"
    echo "GHSA ID: $GHSA_ID"
else
    echo "→ $VULN_ID KHÔNG được ghi là DISCLOSED. Không chuyển sang public PR — rate limit/lỗi gửi không phải lý do fallback."
fi
```

Advisory ở trạng thái **draft, private** — chỉ bạn và maintainer được mời mới thấy.

#### Nếu maintainer tạo private fork để collaborate:
```bash
# Tài khoản GitHub để submit advisory: biến VULN_GH_ACCOUNT (bắt buộc, thiếu thì dừng; biến này
# đặt trước khi chạy claude). Token lấy từ keyring của gh, nếu không có thì từ GITHUB_TOKEN; chỉ dùng khi
# GitHub xác nhận đúng tài khoản, không bao giờ tự chuyển sang tài khoản khác. Token không ghi vào file.
GH_ACCOUNT="${VULN_GH_ACCOUNT:?đặt VULN_GH_ACCOUNT = tài khoản GitHub dùng để submit advisory}"
GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "$GH_ACCOUNT" 2>/dev/null)"
[ -n "$GH_TOKEN" ] || GH_TOKEN="${GITHUB_TOKEN:-}"
export GH_TOKEN
[ "$(/usr/bin/gh api user --jq .login 2>/dev/null)" = "$GH_ACCOUNT" ] || { echo "❌ Không có token của tài khoản $GH_ACCOUNT (keyring hoặc GITHUB_TOKEN) — dừng để không submit bằng nhầm tài khoản"; exit 1; }
# Khi maintainer grant access vào private fork
PRIVATE_FORK_URL=$(/usr/bin/gh api repos/$OWNER/$REPO/security-advisories \
  --jq ".[] | select(.ghsa_id==\"$GHSA_ID\") | .private_fork.html_url" 2>/dev/null)

echo "Private fork: $PRIVATE_FORK_URL"

# Push fix branch lên private fork
git remote add private-fix "${PRIVATE_FORK_URL}.git" 2>/dev/null
git push private-fix fix/<branch-name>
```

### Step 7B — Path B: Fallback Public PR (khi PRIVATE_ENABLED = false)

**In cảnh báo trước khi tiếp tục:**
```
⚠️  SECURITY RISK: Repo này không hỗ trợ private vulnerability reporting.
    Public PR sẽ lộ chi tiết vuln cho toàn bộ internet ngay lập tức.

    Hãy thử các kênh thay thế trước:
      1. Email maintainer trực tiếp (xem SECURITY.md ở trên)
      2. HackerOne / bug bounty nếu dự án có chương trình
      3. security.txt tại /.well-known/security.txt

    Chỉ tạo public PR nếu không có kênh nào khác VÀ đã quá 90 ngày deadline.
```

```bash
# Tài khoản GitHub để submit advisory: biến VULN_GH_ACCOUNT (bắt buộc, thiếu thì dừng; biến này
# đặt trước khi chạy claude). Token lấy từ keyring của gh, nếu không có thì từ GITHUB_TOKEN; chỉ dùng khi
# GitHub xác nhận đúng tài khoản, không bao giờ tự chuyển sang tài khoản khác. Token không ghi vào file.
GH_ACCOUNT="${VULN_GH_ACCOUNT:?đặt VULN_GH_ACCOUNT = tài khoản GitHub dùng để submit advisory}"
GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "$GH_ACCOUNT" 2>/dev/null)"
[ -n "$GH_TOKEN" ] || GH_TOKEN="${GITHUB_TOKEN:-}"
export GH_TOKEN
[ "$(/usr/bin/gh api user --jq .login 2>/dev/null)" = "$GH_ACCOUNT" ] || { echo "❌ Không có token của tài khoản $GH_ACCOUNT (keyring hoặc GITHUB_TOKEN) — dừng để không submit bằng nhầm tài khoản"; exit 1; }
# Fork và push
/usr/bin/gh repo fork $OWNER/$REPO --clone=false 2>/dev/null
GITHUB_USER=$(/usr/bin/gh api user --jq '.login')
git remote add fork https://github.com/$GITHUB_USER/$REPO.git 2>/dev/null

/usr/bin/gh auth token | git -c credential.helper='!f() { echo "username='$GITHUB_USER'"; echo "password=$(cat -)"; }; f' \
  push fork fix/<branch-name>

BASE_BRANCH=$(/usr/bin/gh api repos/$OWNER/$REPO/branches/develop &>/dev/null && echo develop || echo main)

/usr/bin/gh pr create \
  --repo $OWNER/$REPO \
  --head $GITHUB_USER:fix/<branch-name> \
  --base $BASE_BRANCH \
  --title "<Short title — what is fixed and where>" \
  --body "$(cat <<'EOF'
## Security Fix — <Vulnerability Class> (<CWE-ID>)

### Summary
<2-3 sentences: what the vulnerability is, where it is, what triggers it>

### Root Cause
<Explain WHY the code was vulnerable>

**Vulnerable code (`file.ext` lines N-M):**
\`\`\`<lang>
<vulnerable snippet>
\`\`\`

### Fix
<Explain WHY the fix works>

\`\`\`<lang>
<fixed snippet>
\`\`\`

### Attack Scenario
1. <Step 1>
2. <Step 2>
3. <Step 3 — result>

### Impact
- **Type**: <CWE-79 Stored XSS / CWE-918 SSRF / etc.>
- **Auth required**: <Yes/No — privilege level>
- **User interaction**: <Required/None>
- **Consequence**: <session hijack / internal network access / etc.>

### Verification
Confirmed on vX.X.X — <brief description of dynamic proof>
EOF
)"
```

### Step 8 — Record Advisory / PR URL
Chỉ làm bước này khi Step 7A có `GHSA_ID` thật (hoặc Step 7B có URL PR):
- Save the URL to `$TARGET_PATH/report/CVE-draft.md` under the Disclosure Timeline section.
- Cập nhật `findings.json`: `status = DISCLOSED`, `advisory_url`, `fix_branch`.

Nếu finding đang nằm trong hàng đợi (rate limit) hoặc gửi thất bại: chỉ ghi một dòng vào Disclosure Timeline
(`| <ngày> | <VULN-ID> chưa gửi được (rate limit/lỗi) — xem report/pvr-queue/ |`) và dừng.
Không ghi DISCLOSED, không ghi advisory_url. Xem mục "Rate limit của GitHub PVR" ở cuối.

## Advisory / PR Title Guidelines

Dùng cho cả `summary` field của Private Advisory lẫn `--title` của public PR fallback:

| Finding type | Title format |
|---|---|
| XSS | `Fix stored XSS in <view> via <input field>` |
| SSRF | `Fix SSRF in webhook URL validation — block private IP ranges` |
| Info disclosure | `Redact sensitive fields from exception notification emails` |
| SQLi | `Fix SQL injection in <endpoint> via parameterized query` |
| Auth bypass | `Fix authentication bypass in <component>` |

## Notes
- Keep the fix **minimal and surgical** — only change the vulnerable code
- Do not include unrelated cleanup or refactoring in a security fix
- **Luôn ưu tiên Private Advisory** — public PR lộ attack details cho toàn bộ internet trước khi vendor patch
- Fallback sang public PR chỉ khi: không có private reporting VÀ không có kênh nào khác VÀ đã quá 90 ngày deadline
  ("không hỗ trợ" = `check-pvr` in ra `false`. Rate limit, lỗi gửi, hay không hỏi được GitHub KHÔNG BAO GIỜ là lý do fallback)
- Không bao giờ public disclose trước khi vendor xác nhận fix đã merge
- Sau khi advisory được acknowledge: request CVE ID trực tiếp từ trang advisory trên GitHub

## Rate limit của GitHub PVR (từ 01/10/2026)

GitHub giới hạn báo cáo mới qua Private Vulnerability Reporting (comment trên advisory đã có thì không tính):
- mỗi tài khoản tối đa **25 báo cáo / 24 giờ** trên mọi repo, và **5 báo cáo / 24 giờ** vào cùng một repo;
- mỗi repo mặc định nhận tối đa **10 báo cáo / 24 giờ từ tất cả mọi người cộng lại** (maintainer chỉnh được),
  nên repo đông người báo cáo có thể hết suất trước khi bạn gửi;
- khung 24 giờ tính từ báo cáo đầu tiên được đếm; hết khung thì reset toàn bộ;
- maintainer có thể thêm bạn vào danh sách **trusted reporter** → không bị giới hạn ở repo đó.
Nguồn: https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately

Cách skill xử lý:
- Gửi bằng `pvr_queue.py submit` (module của vuln-tracker). Bị rate limit thì báo cáo **không** được tạo trên GitHub,
  nguyên payload được lưu vào `report/pvr-queue/<ID>.<owner>.<repo>.json` (trạng thái `waiting`, kèm `not_before`).
  Không ghi DISCLOSED, không ghi advisory_url, không chuyển sang public PR.
- Repo đã bị rate limit thì các finding sau tới cùng repo được xếp hàng luôn, không gửi thêm request.
- Gửi theo severity giảm dần (Critical → Low) để finding quan trọng dùng suất trước.
- Gửi lại khi hết thời gian chờ, chọn một trong hai:
  - vuln-tracker đang chạy với `--submit-repo <owner>/<repo>` sẽ tự gửi lại (trừ khi chạy với `--no-queue-autosend`),
    tự cập nhật findings.json; hoặc bấm "Gửi lại ngay" ở trang advisory của finding;
  - chạy tay: `python3 -I "$PVR_QUEUE" retry --target <target> --id <VULN-ID> --repo <owner>/<repo>`
    (cùng khối lấy GH_TOKEN như trên), rồi làm bước ghi URL với GHSA vừa nhận.
  - Xem hàng đợi: `python3 -I "$PVR_QUEUE" list --target <target>`
- Kết quả `unknown` (timeout, lỗi 5xx, không có ghsa_id): GitHub **có thể đã tạo** báo cáo. Không bao giờ tự gửi lại;
  xem trên GitHub trước, chỉ khi chắc chắn chưa có mới `retry ... --checked-not-created`.
- Finding đã gửi thật qua email (`disclosure-log.md` có dòng "Sent") → `pvr_queue.py submit/retry` từ chối gửi
  qua GitHub để vendor không nhận 2 lần; vendor yêu cầu thêm GHSA thì thêm `--allow-other-channel`.
  Ngược lại, `/vuln-email` rút báo cáo khỏi hàng đợi PVR trước khi gửi email thật.
- **Không đổi sang tài khoản GitHub khác để gửi tiếp** — dùng nhiều tài khoản để né giới hạn chống lạm dụng vi phạm
  điều khoản của GitHub và có thể khiến tài khoản bị khóa. Muốn gửi nhanh hơn: xin maintainer thêm làm trusted
  reporter, hoặc gửi qua email trong SECURITY.md (/vuln-email).
