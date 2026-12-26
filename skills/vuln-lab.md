# Skill: vuln-lab — Spin Up Lab and Dynamically Confirm a Finding

## Purpose
Set up a local Docker-based test environment for a target application, then dynamically confirm a specific finding (from findings/*.md) by reproducing the vulnerability end-to-end.

## Usage
```
/vuln-lab <project-name-or-github-url> <VULN-ID>
```

**Examples:**
```
# Project name (source đã có ở local, trong $VULN_TARGETS) hoặc đường dẫn
/vuln-lab firefly-iii VULN-002
/vuln-lab myapp VULN-001

# GitHub URL (tự clone nếu chưa có local)
/vuln-lab https://github.com/firefly-iii/firefly-iii VULN-002
/vuln-lab https://github.com/firefly-iii/firefly-iii.git VULN-001
```

## Steps to Execute

### Step 0 — Resolve Project (GitHub URL hoặc Project Name)
```bash
INPUT="<input từ người dùng>"
BASE="${VULN_TARGETS:-$HOME/Desktop/cve-research/targets}"   # thư mục chứa các target, chung cho mọi skill vuln-*

if echo "$INPUT" | grep -qE "^https://github\.com/.+/.+"; then
    # GitHub URL — clone nếu chưa có
    PROJECT=$(echo $INPUT | sed 's|.*/||; s|\.git$||')
    TARGET_PATH=$BASE/$PROJECT
    if [ ! -d "$TARGET_PATH/.git" ]; then
        git clone $INPUT $TARGET_PATH
        mkdir -p $TARGET_PATH/{findings,report}
        echo "Cloned to: $TARGET_PATH"
    else
        echo "Already cloned at: $TARGET_PATH"
    fi
else
    # Tên target (tìm trong $BASE), đường dẫn, hoặc "."
    case "$INPUT" in
        .|./|/*|./*|../*|"~"*) TARGET_PATH=$(realpath -m "${INPUT/#\~/$HOME}") ;;
        *) TARGET_PATH="$BASE/$INPUT" ;;
    esac
    PROJECT=$(basename "$TARGET_PATH")
    if [ ! -d "$TARGET_PATH" ]; then
        echo "ERROR: Project not found at $TARGET_PATH — provide GitHub URL to auto-clone (thư mục target: $BASE, đổi bằng VULN_TARGETS)"
        exit 1
    fi
fi

echo "Project : $PROJECT"
echo "Target  : $TARGET_PATH"
```

### Step 1 — Read the Finding
Read `$TARGET_PATH/findings/<VULN-ID>-*.md` to understand:
- Vulnerability class and location
- Data flow: source → sink
- What needs to happen to trigger it

### Step 1.G — Gate 1: Pre-Lab Check

Chạy script này trước khi spin up lab. Script sẽ `exit 1` nếu:
- File finding `VULN-ID` không tồn tại
- Finding đã ở trạng thái `DISCLOSED` (không cần test lại)
- Các section bắt buộc trong file `.md` chưa được điền

```bash
VULN_ID="<VULN-ID từ người dùng>"   # ví dụ: VULN-002

python3 << 'GATE_EOF'
import json, sys
from pathlib import Path

TARGET_PATH  = Path("$TARGET_PATH")
VULN_ID      = "$VULN_ID"
findings_dir = TARGET_PATH / "findings"

errors   = []
warnings = []

print("╔══════════════════════════════════════════════════════╗")
print("║      GATE 1 — Pre-Lab Check (vuln-lab)               ║")
print("╚══════════════════════════════════════════════════════╝")

# ── 1. Finding file tồn tại ──────────────────────────────────
print("\n── 1. Finding File ──")
md_matches = list(findings_dir.glob(f"{VULN_ID}-*.md"))
if not md_matches:
    md_matches = list(findings_dir.glob(f"{VULN_ID}*.md"))

if not md_matches:
    errors.append(
        f"Finding file not found: findings/{VULN_ID}-*.md\n"
        "   Run /vuln-scan first to generate findings, then re-run /vuln-lab."
    )
    print(f"  ❌  {VULN_ID}-*.md  not found in findings/")
else:
    md_file = md_matches[0]
    print(f"  ✅  {md_file.name}")
    content = md_file.read_text()

    # ── 2. Status check ──────────────────────────────────────
    print("\n── 2. Status Check ──")
    top = content[:400]
    if "DISCLOSED" in top:
        errors.append(
            f"{VULN_ID} status is DISCLOSED — already reported to vendor. "
            "No need to re-confirm in lab."
        )
        print(f"  ❌  Status: DISCLOSED — already disclosed, skip lab")
    elif "CONFIRMED" in top:
        warnings.append(
            f"{VULN_ID} is already CONFIRMED. "
            "Re-running lab will overwrite existing Dynamic Test Proof section."
        )
        print(f"  ⚠️   Status: CONFIRMED — re-running will overwrite existing proof")
    elif "CANDIDATE" in top:
        print(f"  ✅  Status: CANDIDATE — ready for lab confirmation")
    else:
        warnings.append(f"Could not detect status at top of {md_file.name} — check manually")
        print(f"  ⚠️   Status: unknown — verify top of {md_file.name}")

    # ── 3. Required sections present ─────────────────────────
    print("\n── 3. Required Sections ──")
    required = ["## Data Flow", "## Why It's Vulnerable", "## Attack Scenario"]
    for section in required:
        if section in content:
            print(f"  ✅  {section}")
        else:
            warnings.append(
                f"Section '{section}' missing in {md_file.name} — "
                "complete Phase 1.5 (trace source→sink) before running lab"
            )
            print(f"  ⚠️   {section}  ← missing")

# ── 4. findings.json entry ───────────────────────────────────
print("\n── 4. findings.json Entry ──")
fj_path = findings_dir / "findings.json"
if not fj_path.exists():
    warnings.append("findings.json not found — create it in Phase 1.5 to track lifecycle")
    print(f"  ⚠️   findings.json not found")
else:
    try:
        data  = json.loads(fj_path.read_text())
        entry = next((f for f in data.get("findings", []) if f["id"] == VULN_ID), None)
        if not entry:
            warnings.append(
                f"{VULN_ID} not in findings.json — "
                "add entry before proceeding to disclosure"
            )
            print(f"  ⚠️   {VULN_ID} missing from findings.json")
        else:
            status = entry.get("status", "?")
            verify = entry.get("status_verify_vuln", "?")
            print(f"  ✅  findings.json: status={status}  status_verify_vuln={verify}")
    except Exception as e:
        warnings.append(f"findings.json malformed: {e}")
        print(f"  ⚠️   findings.json malformed: {e}")

# ── Final Verdict ─────────────────────────────────────────────
print("\n══════════════════════════════════════════════════════════")
if warnings:
    print("⚠️  Warnings (non-blocking):")
    for w in warnings:
        print(f"   • {w}")
    print()

if errors:
    print(f"❌  GATE 1 FAILED — {len(errors)} blocker(s):")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    sys.exit(1)
else:
    print(f"✅  GATE 1 PASSED — {VULN_ID} ready for lab. Proceed to Step 2.")
GATE_EOF
```

### Step 2 — Spin Up the Lab

#### ⚠️ TRƯỚC KHI CHỌN VERSION: Luôn detect latest release

> **Không được hardcode version từ memory** — knowledge cutoff của model có thể
> không biết các release mới. Version sai làm mất credibility của report.

```bash
OWNER=<upstream-owner>   # GitHub org/user, ví dụ: directus, firefly-iii
REPO=$PROJECT            # tên repo

# Cách 1: Lấy từ GitHub Releases API (ưu tiên)
# Chỉ đọc: ưu tiên token của tài khoản $VULN_GH_ACCOUNT (keyring, nếu không có thì GITHUB_TOKEN); thiếu token thì dùng Cách 2
LATEST_TAG=$(GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "${VULN_GH_ACCOUNT:-}" 2>/dev/null || echo "${GITHUB_TOKEN:-}")" /usr/bin/gh api repos/$OWNER/$REPO/releases/latest --jq '.tag_name' 2>/dev/null)
LATEST_VER=$(echo $LATEST_TAG | sed 's/^v//')
echo "Latest stable release: $LATEST_TAG  →  Docker tag: $LATEST_VER"

# Cách 2: Nếu không có gh CLI hoặc API fail, dùng Docker Hub
# curl -s "https://hub.docker.com/v2/repositories/<org>/<image>/tags?ordering=last_updated&page_size=5" \
#   | python3 -c "import sys,json; [print(t['name']) for t in json.load(sys.stdin)['results'] if t['name']!='latest']" | head -3

# Sau khi có $LATEST_VER, dùng biến này ở mọi chỗ
echo "Sẽ dùng image: <org>/<image>:$LATEST_VER"
```

#### Option A — Docker Compose (preferred)
```bash
cd $TARGET_PATH
# Check if docker-compose.yml exists
ls docker-compose*.yml

# Start services
docker compose up -d
docker compose ps   # confirm all services healthy

# Check which port the app is on
docker compose ps | grep -E "0\.0\.0\.0"
```

#### Option B — Docker run (single image)
```bash
# Dùng $LATEST_VER đã detect ở bước trên — KHÔNG hardcode version
docker run -d --name lab-app \
  -p 8080:8080 \
  -e APP_KEY=<generate> \
  <image-name>:${LATEST_VER}
```

#### Option C — Build from source
```bash
cd $TARGET_PATH

# PHP / Laravel
composer install --no-dev
cp .env.example .env && php artisan key:generate
php artisan migrate --seed

# Python
pip install -r requirements.txt
python manage.py migrate

# Node
npm install && npm run build
```

### Step 3 — Initialize the App
Common setup steps for web apps:

```bash
# Laravel / PHP
docker exec <app-container> php artisan migrate --force
docker exec <app-container> php artisan passport:keys --force
docker exec <app-container> php artisan db:seed

# Fix permission issues
docker exec <app-container> chown -R www-data:www-data /var/www/html/storage
```

### Step 4 — Create Test Account
```bash
# Via web registration
curl -c cookies.txt -b cookies.txt http://localhost:8080/register \
  -d "email=test@test.com&password=Password1!&..."

# If registration fails (CSRF/419) — insert directly into DB
docker exec <db-container> mysql -u <user> -p<pass> <db> -e "
  INSERT INTO users (email, password, created_at, updated_at)
  VALUES ('test@test.com', '<bcrypt-hash>', NOW(), NOW());
"

# Get API token
curl -X POST http://localhost:8080/api/v1/token \
  -d "email=test@test.com&password=Password1!"
```

### Step 5 — Reproduce the Vulnerability

#### For Stored XSS
```bash
# Step 1: Store the payload
curl -X POST http://localhost:8080/api/v1/<endpoint> \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"name": "<img src=x onerror=alert(document.cookie)>", ...}'

# Step 2: Trigger the condition that creates the sink
# (fire a rule, create a transaction, etc.)

# Step 3: Fetch the vulnerable page and check response
curl -s -b cookies.txt http://localhost:8080/<vulnerable-path> -o /tmp/output.html
grep -n "onerror\|<script\|&lt;" /tmp/output.html | head -20

# If payload appears UNESCAPED → confirmed
# If payload appears as &lt;img → NOT vulnerable
```

#### For SSRF
```bash
# Start a listener
nc -lvnp 9999 &

# Trigger the SSRF
curl -X POST http://localhost:8080/api/v1/<endpoint> \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"url": "http://127.0.0.1:9999/test"}'

# Check if listener received a request
```

#### For SQL Injection
```bash
# Use sqlmap or manual payload
curl "http://localhost:8080/<endpoint>?id=1' OR '1'='1"
```

### Step 6 — Document the Proof
Update `$TARGET_PATH/findings/<VULN-ID>-*.md` with:

```markdown
## Dynamic Test Proof (v<version> — <date>)

### Environment
- App version: vX.X.X at http://localhost:8080 (Docker)
- Stack: PHP X.X / MariaDB X / Nginx

### Steps Executed
1. [exact curl commands used]
2. [exact payloads]

### Result
[paste the raw server response or relevant HTML snippet]

### Verdict
CONFIRMED — payload appears unescaped in server response at line <N>:
[paste the specific line of evidence]
```

Update the status at the top of the finding file to **CONFIRMED**.

### Step 6.G — Gate 2: Post-Confirmation Check

Chạy script này sau Step 6 trước khi plan disclosure. Script sẽ `exit 1` nếu:
- Status trong file `.md` vẫn còn `CANDIDATE`
- Section `## Dynamic Test Proof` chưa được điền
- `findings.json` chưa được cập nhật `VERIFIED`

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
print("║      GATE 2 — Post-Confirmation Check (vuln-lab)     ║")
print("╚══════════════════════════════════════════════════════╝")

# ── 1. Finding file status = CONFIRMED ───────────────────────
print("\n── 1. Confirmation Status ──")
md_matches = list(findings_dir.glob(f"{VULN_ID}-*.md"))
if not md_matches:
    md_matches = list(findings_dir.glob(f"{VULN_ID}*.md"))

if not md_matches:
    errors.append(f"Finding file {VULN_ID}-*.md not found in findings/")
    print(f"  ❌  Finding file not found")
else:
    md_file = md_matches[0]
    content = md_file.read_text()
    top     = content[:400]

    if "CONFIRMED" in top:
        print(f"  ✅  Status: CONFIRMED in {md_file.name}")
    elif "CANDIDATE" in top:
        errors.append(
            f"{md_file.name} status is still CANDIDATE. "
            "Change status to CONFIRMED at the top of the file after successful reproduction."
        )
        print(f"  ❌  Status: still CANDIDATE — update to CONFIRMED in {md_file.name}")
    else:
        warnings.append(f"Could not detect CONFIRMED status at top of {md_file.name}")
        print(f"  ⚠️   Status: unclear — verify top of {md_file.name}")

    # ── 2. Dynamic Test Proof section filled ─────────────────
    print("\n── 2. Dynamic Test Proof Section ──")
    if "## Dynamic Test Proof" not in content:
        errors.append(
            f"'## Dynamic Test Proof' section missing in {md_file.name}. "
            "Complete Step 6 — paste exact commands, server response, and verdict."
        )
        print(f"  ❌  '## Dynamic Test Proof' section missing")
    else:
        proof_start   = content.index("## Dynamic Test Proof")
        proof_section = content[proof_start:proof_start + 800]

        placeholders = [
            "[exact curl commands used]",
            "[exact commands]",
            "*(Để trống",
            "*(điền sau",
        ]
        unfilled = [p for p in placeholders if p in proof_section]
        if unfilled:
            errors.append(
                f"Dynamic Test Proof in {md_file.name} still has unfilled placeholders. "
                "Fill in exact commands, raw server response, and Verdict."
            )
            print(f"  ❌  Section has unfilled placeholders: {unfilled}")
        else:
            if "CONFIRMED" in proof_section or "Verdict" in proof_section:
                print(f"  ✅  Dynamic Test Proof: filled with evidence and verdict")
            else:
                warnings.append(
                    f"Dynamic Test Proof section may lack a clear Verdict in {md_file.name}"
                )
                print(f"  ⚠️   Dynamic Test Proof: no clear Verdict line found — verify content")

# ── 3. findings.json synced ───────────────────────────────────
print("\n── 3. findings.json Sync ──")
fj_path = findings_dir / "findings.json"
if not fj_path.exists():
    warnings.append("findings.json not found — create and sync before disclosure")
    print(f"  ⚠️   findings.json not found")
else:
    try:
        data  = json.loads(fj_path.read_text())
        entry = next((f for f in data.get("findings", []) if f["id"] == VULN_ID), None)
        if not entry:
            warnings.append(
                f"{VULN_ID} not in findings.json — add entry before disclosure"
            )
            print(f"  ⚠️   {VULN_ID} missing from findings.json")
        else:
            verify = entry.get("status_verify_vuln", "?")
            status = entry.get("status", "?")
            if verify == "VERIFIED" and status == "CONFIRMED":
                print(f"  ✅  findings.json: status=CONFIRMED  status_verify_vuln=VERIFIED")
            elif verify == "NOT_VERIFIED":
                errors.append(
                    f"findings.json still shows status_verify_vuln=NOT_VERIFIED for {VULN_ID}. "
                    "Update: set status='CONFIRMED' and status_verify_vuln='VERIFIED'."
                )
                print(f"  ❌  findings.json: status_verify_vuln=NOT_VERIFIED — update it")
            else:
                warnings.append(
                    f"Unexpected state in findings.json for {VULN_ID}: "
                    f"status={status}, status_verify_vuln={verify}"
                )
                print(f"  ⚠️   findings.json: status={status}  status_verify_vuln={verify}")
    except Exception as e:
        warnings.append(f"findings.json malformed: {e}")
        print(f"  ⚠️   findings.json malformed: {e}")

# ── Final Verdict ─────────────────────────────────────────────
print("\n══════════════════════════════════════════════════════════")
if warnings:
    print("⚠️  Warnings (non-blocking):")
    for w in warnings:
        print(f"   • {w}")
    print()

if errors:
    print(f"❌  GATE 2 FAILED — {len(errors)} blocker(s) before disclosure:")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    print()
    print("   Complete Step 6, update findings.json, then re-run this gate.")
    sys.exit(1)
else:
    print(f"✅  GATE 2 PASSED — {VULN_ID} confirmed. Proceed to Step 7 (disclosure planning).")
GATE_EOF
```

### Step 7 — Plan Disclosure (CONFIRMED findings only)

Sau khi finding được CONFIRMED, kiểm tra kênh disclosure an toàn trước khi làm bất cứ điều gì public:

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
# Kiểm tra private vulnerability reporting
PRIVATE_ENABLED=$(/usr/bin/gh api repos/$OWNER/$REPO/private-vulnerability-reporting \
  --jq '.enabled' 2>/dev/null)

# Kiểm tra SECURITY.md
/usr/bin/gh api repos/$OWNER/$REPO/contents/SECURITY.md \
  --jq '.download_url' 2>/dev/null | xargs curl -s 2>/dev/null | head -10

if [ "$PRIVATE_ENABLED" = "true" ]; then
    echo "✅ Dùng: /vuln-pr $PROJECT <VULN-ID>  → tạo Private Security Advisory"
else
    echo "⚠️  Private reporting bị tắt — xem SECURITY.md để tìm security contact"
    echo "    Fallback: /vuln-pr $PROJECT <VULN-ID> → public PR (last resort)"
fi
```

**Thứ tự ưu tiên disclosure:**
1. GitHub Private Security Advisory (`/vuln-pr` sẽ tự xử lý nếu repo hỗ trợ)
2. Email security contact từ SECURITY.md
3. HackerOne / bug bounty program
4. Public PR — **chỉ sau 90 ngày không nhận được phản hồi**

> Không bao giờ public disclose trước khi vendor xác nhận fix đã merge.

## Common Pitfalls & Fixes

| Problem | Fix |
|---|---|
| HTTP 419 (CSRF) on registration | Insert user directly into DB with bcrypt hash |
| OAuth/Passport keys missing | `php artisan passport:keys --force` |
| Assets not built (Vite error) | `cd resources/assets/v2 && npm install && npm run build` |
| Permission denied on storage | `chown -R www-data:www-data storage/` |
| Rule engine skips trigger | Inject the AuditLogEntry/event directly into DB to test sink |
| `tinker` not available in container | Use direct SQL via docker exec |

## Notes
- Always confirm with the actual server response — not just "the code looks vulnerable"
- If the full exploit chain cannot be triggered, test the sink directly (e.g. inject into DB, then fetch the page)
- Document exactly what was and was not confirmed
- **Không tạo public PR** ngay sau khi confirm — luôn dùng `/vuln-pr` để disclose qua Private Advisory trước
- Chỉ findings với status **CONFIRMED** mới được disclose — không gửi unconfirmed candidates
