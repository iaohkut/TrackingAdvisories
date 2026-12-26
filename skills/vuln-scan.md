# Skill: vuln-scan — Static Vulnerability Scan on a Target

## Purpose
Perform automated + manual static analysis on a target codebase to find vulnerabilities suitable for responsible disclosure. Output structured findings in the workspace format.

## Usage
```
/vuln-scan <target-path-or-github-url> <language> [project-name]
```

**Examples:**
```
# Local path
/vuln-scan ./targets/firefly-iii php firefly-iii
/vuln-scan ./targets/myapp python,js myapp

# GitHub URL (cả hai dạng đều được chấp nhận)
/vuln-scan https://github.com/firefly-iii/firefly-iii php firefly-iii
/vuln-scan https://github.com/firefly-iii/firefly-iii.git php firefly-iii
```

## Steps to Execute

### Step 0 — Resolve Input (GitHub URL hoặc Local Path)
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
    # Local: tên target (tìm trong $BASE), đường dẫn, hoặc "."
    case "$INPUT" in
        .|./|/*|./*|../*|"~"*) TARGET_PATH=$(realpath -m "${INPUT/#\~/$HOME}") ;;
        *) TARGET_PATH="$BASE/$INPUT" ;;
    esac
    [ -d "$TARGET_PATH" ] || { echo "❌ Không thấy $TARGET_PATH — đưa GitHub URL, đường dẫn, hoặc tên target trong $BASE (đổi bằng VULN_TARGETS)"; exit 1; }
    PROJECT=$(basename $TARGET_PATH)
    mkdir -p $TARGET_PATH/{findings,report}
    echo "Using local source: $TARGET_PATH"
fi

echo "Project : $PROJECT"
echo "Target  : $TARGET_PATH"
```

> **Binary targets (Docker image / JAR / WAR)**: Nếu target không có source code, chạy `/vuln-extract` trước:
> ```bash
> /vuln-extract --docker-image <image>:<tag> --out $TARGET_PATH
> ```
> Sau khi decompile xong, dùng `$TARGET_PATH/decompiled` làm thư mục input và tiếp tục từ Step 1.

### Step 1 — Codebase Mapping
```bash
# Map all source files
find $TARGET_PATH -type f | grep -E "\.(c|cpp|py|java|go|php|js|rb|ts|twig|blade)$" | head -50

# Count by language
find $TARGET_PATH -type f | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -15

# Architecture detection
ls $TARGET_PATH
```

### Step 2 — Language Detection
```bash
HAS_PY=$(find $TARGET_PATH -name "*.py" | head -1)
HAS_PHP=$(find $TARGET_PATH -name "*.php" | head -1)
HAS_JS=$(find $TARGET_PATH -name "*.js" -o -name "*.ts" | head -1)
HAS_JAVA=$(find $TARGET_PATH -name "*.java" | head -1)
HAS_GO=$(find $TARGET_PATH -name "*.go" | head -1)
HAS_C=$(find $TARGET_PATH -name "*.c" -o -name "*.cpp" | head -1)
HAS_RB=$(find $TARGET_PATH -name "*.rb" | head -1)
HAS_RUST=$(find $TARGET_PATH -name "Cargo.toml" | head -1)
HAS_DOCKER=$(find $TARGET_PATH -name "Dockerfile" -o -name "docker-compose*.yml" | head -1)

echo "Languages detected:"
[ -n "$HAS_PY" ]     && echo "  ✓ Python"
[ -n "$HAS_PHP" ]    && echo "  ✓ PHP"
[ -n "$HAS_JS" ]     && echo "  ✓ JS/TS"
[ -n "$HAS_JAVA" ]   && echo "  ✓ Java"
[ -n "$HAS_GO" ]     && echo "  ✓ Go"
[ -n "$HAS_C" ]      && echo "  ✓ C/C++"
[ -n "$HAS_RB" ]     && echo "  ✓ Ruby"
[ -n "$HAS_RUST" ]   && echo "  ✓ Rust"
[ -n "$HAS_DOCKER" ] && echo "  ✓ Container files"
```

### Step 2.5 — Endpoint & Sink Catalog

Xây catalog **trước khi** chạy SAST tools. Giúp phát hiện endpoints ẩn (servlet mounts, programmatic routes) và tạo work queue có cấu trúc cho manual review.

```bash
CATALOG_DIR=$TARGET_PATH/catalog
mkdir -p $CATALOG_DIR

# Endpoint enumeration via noir — 60+ frameworks (Spring, JAX-RS, Flask, Express, Rails, Laravel…)
if command -v noir >/dev/null 2>&1; then
    noir -b $TARGET_PATH -f json -o $CATALOG_DIR/endpoints.json 2>/dev/null
    echo "Endpoints: $(jq 'length' $CATALOG_DIR/endpoints.json 2>/dev/null || echo '?') (noir)"
else
    echo "⚠️  noir not installed — skip endpoint catalog"
    echo "    Install: https://github.com/noir-cr/noir/releases"
fi

# Sink inventory — dangerous function calls, grouped by vulnerability category
{
printf "# SINK CATALOG — %s\n" "$PROJECT"
printf "\n## rce.exec\n"
rg -n 'Runtime\.exec|ProcessBuilder|shell_exec|os\.system|subprocess\.(run|call|Popen)' "$TARGET_PATH" 2>/dev/null
printf "\n## rce.eval\n"
rg -n 'eval\s*\(|new Function\s*\(' "$TARGET_PATH" 2>/dev/null
printf "\n## rce.deser\n"
rg -n 'ObjectInputStream|readObject\b|pickle\.loads|yaml\.load\b|unserialize\s*\(' "$TARGET_PATH" 2>/dev/null
printf "\n## sqli\n"
rg -n 'executeQuery|whereRaw\b|DB::select|DB::statement|prepareStatement' "$TARGET_PATH" 2>/dev/null
printf "\n## ssrf\n"
rg -n 'HttpURLConnection|curl_init\b|requests\.(get|post|put)\s*\(|new URL\s*\(' "$TARGET_PATH" 2>/dev/null
printf "\n## lfr\n"
rg -n 'include\s*\(\s*\$|require\s*\(\s*\$|fopen\s*\(\s*\$|readFile\s*\(|fs\.createReadStream' "$TARGET_PATH" 2>/dev/null
printf "\n## xss\n"
rg -n 'innerHTML\s*=|document\.write\s*\(|render_template_string\s*\(' "$TARGET_PATH" 2>/dev/null
printf "\n## secrets\n"
rg -n 'password\s*=\s*"[^"]{4,}' "$TARGET_PATH" 2>/dev/null
rg -n 'api_key\s*=\s*"[^"]{8,}' "$TARGET_PATH" 2>/dev/null
} > "$CATALOG_DIR/sinks.txt"

# Source inventory — user input entry points
{
printf "# SOURCE CATALOG — %s\n" "$PROJECT"
rg -n '\$_GET|\$_POST|\$_REQUEST|\$_COOKIE' "$TARGET_PATH" 2>/dev/null
rg -n 'request\.getParameter\b|HttpServletRequest\b' "$TARGET_PATH" 2>/dev/null
rg -n 'req\.(params|query|body)\b|ctx\.(query|params)\b' "$TARGET_PATH" 2>/dev/null
rg -n 'request\.(args|form|json|data)\b' "$TARGET_PATH" 2>/dev/null
rg -n 'params\[:|params\.permit\b' "$TARGET_PATH" 2>/dev/null
} > "$CATALOG_DIR/sources.txt"

echo "Catalog: $CATALOG_DIR/"
echo "  endpoints.json  (noir endpoint list)"
echo "  sinks.txt       (dangerous sinks by category)"
echo "  sources.txt     (user input entry points)"
echo ""
echo "Quick query:"
echo "  grep -A20 '## sqli' $CATALOG_DIR/sinks.txt"
echo "  grep -A20 '## ssrf' $CATALOG_DIR/sinks.txt"
```

### Step 3 — Automated Scan

**Universal — chạy cho mọi target:**
```bash
# Semgrep auto + language packs
semgrep --config=auto $TARGET_PATH --json 2>/dev/null > $TARGET_PATH/findings/semgrep-auto.json
semgrep --config=auto $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-auto.txt
[ -n "$HAS_PHP" ]  && semgrep --config=p/php    $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-php.txt
[ -n "$HAS_PY" ]   && semgrep --config=p/python  $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-py.txt
[ -n "$HAS_JS" ]   && semgrep --config=p/nodejs  $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-js.txt
[ -n "$HAS_JAVA" ] && semgrep --config=p/java    $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-java.txt
[ -n "$HAS_GO" ]   && semgrep --config=p/golang  $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-go.txt
[ -n "$HAS_C" ]    && semgrep --config=p/c       $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-c.txt
[ -n "$HAS_RB" ]   && semgrep --config=p/ruby    $TARGET_PATH 2>/dev/null | tee $TARGET_PATH/findings/semgrep-ruby.txt
[ -d ~/cve-research/tools/semgrep-rules ] && \
  semgrep --config=~/cve-research/tools/semgrep-rules $TARGET_PATH 2>/dev/null \
  | tee $TARGET_PATH/findings/semgrep-custom.txt

# Trivy — dependency CVEs + secrets + misconfigs
trivy fs $TARGET_PATH --format json --output $TARGET_PATH/findings/trivy-fs.json 2>/dev/null
trivy fs $TARGET_PATH --severity HIGH,CRITICAL 2>/dev/null | tee $TARGET_PATH/findings/trivy-summary.txt

# Checkov — Dockerfile / docker-compose misconfigs
if [ -n "$HAS_DOCKER" ]; then
    checkov -d $TARGET_PATH --framework dockerfile docker_compose \
      --output json 2>/dev/null > $TARGET_PATH/findings/checkov.json
fi
```

**Python:**
```bash
if [ -n "$HAS_PY" ]; then
    bandit -r $TARGET_PATH -f json -o $TARGET_PATH/findings/bandit.json 2>/dev/null
    bandit -r $TARGET_PATH -ll 2>/dev/null | tee $TARGET_PATH/findings/bandit-summary.txt

    pip-audit --requirement $TARGET_PATH/requirements.txt \
      --format json 2>/dev/null > $TARGET_PATH/findings/pip-audit.json \
      || echo "pip-audit: no requirements.txt"

    safety scan --file $TARGET_PATH/requirements.txt \
      --output json 2>/dev/null > $TARGET_PATH/findings/safety.json \
      || echo "Safety: no requirements.txt"

    pylint $(find $TARGET_PATH -name "*.py" | head -50 | tr '\n' ' ') \
      --output-format=json 2>/dev/null > $TARGET_PATH/findings/pylint.json
fi
```

**PHP:**
```bash
if [ -n "$HAS_PHP" ]; then
    psalm --taint-analysis --report=$TARGET_PATH/findings/psalm-taint.xml \
      --root=$TARGET_PATH 2>/dev/null \
      || psalm --taint-analysis $TARGET_PATH 2>/dev/null \
      | tee $TARGET_PATH/findings/psalm-taint.txt

    progpilot $TARGET_PATH 2>/dev/null > $TARGET_PATH/findings/progpilot.json \
      || progpilot --configuration /dev/null $TARGET_PATH 2>/dev/null \
      | tee $TARGET_PATH/findings/progpilot.txt

    phpcs --standard=Security $TARGET_PATH \
      --report=json 2>/dev/null > $TARGET_PATH/findings/phpcs-security.json \
      || echo "phpcs-security-audit: run 'composer global require pheromone/phpcs-security-audit'"
fi
```

**JavaScript / TypeScript / Node.js:**
```bash
if [ -n "$HAS_JS" ]; then
    njsscan $TARGET_PATH --json -o $TARGET_PATH/findings/njsscan.json 2>/dev/null

    (cd $TARGET_PATH && eslint . --format json 2>/dev/null \
      > $TARGET_PATH/findings/eslint-security.json) \
      || echo "ESLint: run 'npm install eslint eslint-plugin-security' first"

    retire --path $TARGET_PATH --outputformat json \
      --outputpath $TARGET_PATH/findings/retire.json 2>/dev/null \
      || (cd $TARGET_PATH && retire --outputformat json \
      --outputpath $TARGET_PATH/findings/retire.json 2>/dev/null)
fi
```

**Go:**
```bash
if [ -n "$HAS_GO" ]; then
    (cd $TARGET_PATH && gosec -fmt json -out $TARGET_PATH/findings/gosec.json ./... 2>/dev/null)
    gosec -fmt text $TARGET_PATH/... 2>/dev/null | tee $TARGET_PATH/findings/gosec-summary.txt

    (cd $TARGET_PATH && govulncheck ./... 2>/dev/null \
      | tee $TARGET_PATH/findings/govulncheck.txt) \
      || echo "govulncheck: needs go.mod in source root"
fi
```

**Ruby:**
```bash
if [ -n "$HAS_RB" ]; then
    brakeman $TARGET_PATH --format json \
      --output $TARGET_PATH/findings/brakeman.json --no-exit-on-warn 2>/dev/null
    brakeman $TARGET_PATH --no-exit-on-warn 2>/dev/null \
      | tee $TARGET_PATH/findings/brakeman-summary.txt

    (cd $TARGET_PATH && bundler-audit check --update 2>/dev/null \
      | tee $TARGET_PATH/findings/bundler-audit.txt) \
      || echo "bundler-audit: needs Gemfile.lock"
fi
```

**Java:**
```bash
if [ -n "$HAS_JAVA" ]; then
    pmd check --dir $TARGET_PATH \
      --rulesets category/java/security.xml,category/java/errorprone.xml \
      --format json --report-file $TARGET_PATH/findings/pmd.json 2>/dev/null

    dependency-check --project "$PROJECT" --scan $TARGET_PATH \
      --out $TARGET_PATH/findings/ --format JSON 2>/dev/null \
      | tee $TARGET_PATH/findings/dependency-check-log.txt

    CLASS_DIR=$(find $TARGET_PATH -type d -name "classes" | head -1)
    JAR_FILE=$(find $TARGET_PATH -name "*.jar" ! -name "*sources*" ! -name "*javadoc*" | head -1)
    if [ -n "$CLASS_DIR" ] || [ -n "$JAR_FILE" ]; then
        FINDSECBUGS_JAR=$(find ~/.m2 /opt -name "findsecbugs-plugin*.jar" 2>/dev/null | head -1)
        spotbugs -textui -effort:max -high -xml:withMessages \
          -output $TARGET_PATH/findings/spotbugs.xml \
          ${FINDSECBUGS_JAR:+-pluginList $FINDSECBUGS_JAR} \
          ${CLASS_DIR:-$JAR_FILE} 2>/dev/null
    else
        echo "SpotBugs: no compiled classes — build first (mvn compile / gradle build)"
    fi
fi
```

**Rust:**
```bash
if [ -n "$HAS_RUST" ]; then
    (cd $TARGET_PATH && cargo audit --json 2>/dev/null \
      > $TARGET_PATH/findings/cargo-audit.json) \
      || echo "cargo-audit: needs Cargo.lock — run 'cargo build' first"
    (cd $TARGET_PATH && cargo audit 2>/dev/null \
      | tee $TARGET_PATH/findings/cargo-audit-summary.txt) || true
fi
```

**C/C++:**
```bash
if [ -n "$HAS_C" ]; then
    cppcheck --enable=all --xml $TARGET_PATH 2> $TARGET_PATH/findings/cppcheck.xml
    flawfinder $TARGET_PATH > $TARGET_PATH/findings/flawfinder.txt
fi
```

**Scan Summary:**
```bash
echo ""
echo "=== SCAN SUMMARY ==="
echo "Semgrep auto     : $(grep -c 'check_id' $TARGET_PATH/findings/semgrep-auto.json 2>/dev/null || echo 'N/A') findings"
echo "Trivy            : $(jq '[.Results[].Vulnerabilities // [] | .[]] | length' $TARGET_PATH/findings/trivy-fs.json 2>/dev/null || echo 'skipped') CVEs"
[ -n "$HAS_PY" ] && echo "Bandit           : $(jq '.results | length' $TARGET_PATH/findings/bandit.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_PY" ] && echo "pip-audit        : $(jq '.dependencies | map(.vulns | length) | add // 0' $TARGET_PATH/findings/pip-audit.json 2>/dev/null || echo 'skipped') CVEs"
[ -n "$HAS_PY" ] && echo "Safety           : $(jq '.vulnerabilities | length' $TARGET_PATH/findings/safety.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_PHP" ] && echo "Psalm (taint)   : $([ -f $TARGET_PATH/findings/psalm-taint.txt ] && grep -c 'ERROR\|WARN' $TARGET_PATH/findings/psalm-taint.txt || echo 'skipped')"
[ -n "$HAS_PHP" ] && echo "Progpilot       : $(jq '.vulnerabilities | length' $TARGET_PATH/findings/progpilot.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_PHP" ] && echo "phpcs-security  : $(jq '[.files[].messages] | flatten | length' $TARGET_PATH/findings/phpcs-security.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_JS" ]  && echo "njsscan          : $(jq '[.results | to_entries | .[].value | .[]?.files | length] | add // 0' $TARGET_PATH/findings/njsscan.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_JS" ]  && echo "retire.js        : $(jq '[.data[].results | select(. != null) | .[].vulnerabilities | length] | add // 0' $TARGET_PATH/findings/retire.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_GO" ]  && echo "gosec            : $(jq '.Issues | length' $TARGET_PATH/findings/gosec.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_GO" ]  && echo "govulncheck      : $(grep -c 'Vulnerability #' $TARGET_PATH/findings/govulncheck.txt 2>/dev/null || echo 'skipped/0')"
[ -n "$HAS_RB" ]  && echo "Brakeman         : $(jq '.warnings | length' $TARGET_PATH/findings/brakeman.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_JAVA" ] && echo "PMD             : $(jq '.files | map(.violations | length) | add // 0' $TARGET_PATH/findings/pmd.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_JAVA" ] && echo "SpotBugs        : $(grep -c '<BugInstance' $TARGET_PATH/findings/spotbugs.xml 2>/dev/null || echo 'skipped')"
[ -n "$HAS_JAVA" ] && echo "Dep-Check       : $(jq '.dependencies | map(select(.vulnerabilities)) | length' $TARGET_PATH/findings/dependency-check-report.json 2>/dev/null || echo 'skipped') deps with CVEs"
[ -n "$HAS_RUST" ] && echo "cargo-audit     : $(jq '.vulnerabilities.count' $TARGET_PATH/findings/cargo-audit.json 2>/dev/null || echo 'skipped')"
[ -n "$HAS_C" ]   && echo "Cppcheck         : $(grep -c '<error ' $TARGET_PATH/findings/cppcheck.xml 2>/dev/null || echo 'skipped')"
echo "===================="
```

### Step 4 — Manual Pattern Search
Search for dangerous sinks by language:

```bash
# XSS / output
grep -rn "|raw\|innerHTML\|document.write\|echo \$_GET\|echo \$_POST" $TARGET_PATH --include="*.php" --include="*.twig" --include="*.js"

# SQL Injection
grep -rn "query\|where\|select\|insert" $TARGET_PATH --include="*.php" | grep "\$_\|request()\|input("

# Command injection / RCE
grep -rn "exec\|system\|shell_exec\|popen\|eval\|passthru" $TARGET_PATH --include="*.php"

# SSRF / URL validation
grep -rn "filter_var\|FILTER_VALIDATE_URL\|curl_init\|file_get_contents" $TARGET_PATH --include="*.php"

# Insecure deserialization
grep -rn "unserialize\|pickle.loads\|yaml.load\b" $TARGET_PATH

# Sensitive data in logs
grep -rn "request()->all()\|json_encode.*request\|log.*password" $TARGET_PATH --include="*.php"

# Hardcoded secrets
grep -rn "password\s*=\s*['\"][^'\"]\|api_key\s*=\s*['\"]" $TARGET_PATH
```

### Step 5 — Trace Source → Sink
For each candidate finding:
- [ ] Trace user input from entry point (GET/POST param, API request) to dangerous sink
- [ ] Check if any sanitization/validation exists in between
- [ ] Determine realistic attack scenario
- [ ] Estimate CVSS score

### Step 6 — Write Findings

**Rule bắt buộc**: Mỗi finding — dù chỉ là candidate, chưa confirm — phải có file `.md` riêng.
Không được giữ finding trong bộ nhớ hay ghi chung vào một file tổng. Một file = một finding.

#### Naming convention
```
$TARGET_PATH/findings/VULN-001-<ShortName>.md
$TARGET_PATH/findings/VULN-002-<ShortName>.md
```

`<ShortName>` dùng kebab-case, mô tả vắn tắt lỗ hổng:
- `stored-xss-piggy-name`
- `ssrf-webhook-url`
- `sqli-search-endpoint`
- `hardcoded-db-password`

#### Status lifecycle
```
CANDIDATE   → tìm thấy qua static analysis, chưa confirm động
CONFIRMED   → đã reproduce end-to-end trong lab (/vuln-lab)
DISCLOSED   → đã gửi Private Advisory hoặc PR (/vuln-pr)
```

#### Template — tạo ngay khi tìm thấy candidate

```bash
cat > $TARGET_PATH/findings/VULN-001-<short-name>.md << 'EOF'
# VULN-001 — <One-line title: e.g. Stored XSS via Piggy Bank Name Field>

## Status
CANDIDATE

## Classification
- **Vulnerability**: [SQL Injection / Stored XSS / SSRF / Path Traversal / ...]
- **CWE**: [CWE-89 — Improper Neutralization of Special Elements in SQL Command]
- **Severity**: Critical / High / Medium / Low
- **CVSS (estimate)**: [X.X — CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N]

## Location
- **File**: `path/to/vulnerable/file.ext`
- **Line**: [line number]
- **Function / Route / Endpoint**: [function name or HTTP route]

## Vulnerable Code
```[language]
[paste the exact vulnerable snippet — enough context to understand the flaw]
```

## Why It's Vulnerable
[Explain in plain language WHY this code is dangerous.
 Focus on: what is missing — validation, escaping, parameterization?
 A beginner should understand after reading this.]

## Data Flow (source → sink)
- **Source**: [where user-controlled input enters — e.g., `$request->input('name')`]
- **Path**: [how the value travels — stored in DB / passed to function / echoed directly]
- **Sink**: [dangerous function — e.g., `echo $name` in Blade without escaping]
- **Sanitization**: [none / partial — describe exactly what is missing]

## Attack Scenario
1. Attacker [does X — e.g., creates a Piggy Bank with name `<script>...</script>`]
2. Application [stores/processes the input]
3. When [victim/admin does Y — e.g., views the account overview page]
4. Result: [what attacker achieves — e.g., admin session cookie exfiltrated]

## Impact
- **Who is affected**: [all users / admin only / unauthenticated attacker / ...]
- **What attacker achieves**: [RCE / session hijack / data exfiltration / auth bypass / ...]
- **Conditions required**: [authenticated as regular user / no auth needed / ...]

## Recommended Fix
```[language]
[fixed version of the vulnerable code — show the minimal change]
```

**Why the fix works**: [one sentence]

## References
- CWE: https://cwe.mitre.org/data/definitions/<ID>.html
- OWASP: [relevant OWASP page if applicable]

---

## Dynamic Test Proof
*(Để trống — điền sau khi /vuln-lab confirm)*

### Environment
- App: v<version> at http://localhost:8080 (Docker)
- Stack: [PHP X / MariaDB X / Nginx]

### Steps Executed
[exact curl commands]

### Result
[paste raw evidence — HTML snippet, server response line, log entry]

### Verdict
*(điền sau /vuln-lab)*
EOF
```

Sau khi tạo xong, liệt kê tất cả findings hiện có:
```bash
echo "Findings:"
ls $TARGET_PATH/findings/VULN-*.md 2>/dev/null | while read f; do
    STATUS=$(grep -m1 "^CANDIDATE\|^CONFIRMED\|^DISCLOSED" "$f" 2>/dev/null || echo "?")
    echo "  $(basename $f) — $STATUS"
done
```

### Step 6.G — Gate Script: Scan Completion Check

Chạy script này sau Step 6. Script sẽ `exit 1` nếu bất kỳ điều kiện nào chưa đạt:
1. Tất cả tool phù hợp với ngôn ngữ detect được đã chạy và có output file
2. Tất cả candidates từ scan output đã có file `VULN-*.md` tương ứng

```bash
python3 << 'GATE_EOF'
import json, sys
from pathlib import Path

TARGET_PATH  = Path("$TARGET_PATH")
findings_dir = TARGET_PATH / "findings"

errors   = []
warnings = []

print("╔══════════════════════════════════════════════════════╗")
print("║      GATE — Scan Completion Check (vuln-scan)        ║")
print("╚══════════════════════════════════════════════════════╝")

# ── 1. Tool Completion Check ─────────────────────────────────
print("\n── 1. Tool Completion Check ──")

has_py   = any(TARGET_PATH.rglob("*.py"))
has_php  = any(TARGET_PATH.rglob("*.php"))
has_js   = any(TARGET_PATH.rglob("*.js")) or any(TARGET_PATH.rglob("*.ts"))
has_java = any(TARGET_PATH.rglob("*.java"))
has_go   = any(TARGET_PATH.rglob("*.go"))
has_rb   = any(TARGET_PATH.rglob("*.rb"))
has_rust = (TARGET_PATH / "Cargo.toml").exists()
has_c    = any(TARGET_PATH.rglob("*.c")) or any(TARGET_PATH.rglob("*.cpp"))

# (tool_name, output_file, condition)
checks = [
    ("semgrep auto",        "semgrep-auto.json",             True),
    ("trivy",               "trivy-fs.json",                 True),
    ("bandit",              "bandit.json",                   has_py),
    ("pip-audit",           "pip-audit.json",                has_py),
    ("psalm taint",         "psalm-taint.txt",               has_php),
    ("progpilot",           "progpilot.json",                has_php),
    ("phpcs-security",      "phpcs-security.json",           has_php),
    ("njsscan",             "njsscan.json",                  has_js),
    ("eslint-security",     "eslint-security.json",          has_js),
    ("retire.js",           "retire.json",                   has_js),
    ("spotbugs",            "spotbugs.xml",                  has_java),
    ("pmd",                 "pmd.json",                      has_java),
    ("owasp dep-check",     "dependency-check-report.json",  has_java),
    ("gosec",               "gosec.json",                    has_go),
    ("govulncheck",         "govulncheck.txt",               has_go),
    ("brakeman",            "brakeman.json",                 has_rb),
    ("bundler-audit",       "bundler-audit.txt",             has_rb),
    ("cargo-audit",         "cargo-audit.json",              has_rust),
    ("cppcheck",            "cppcheck.xml",                  has_c),
    ("flawfinder",          "flawfinder.txt",                has_c),
]

any_tool_checked = False
for tool, fname, cond in checks:
    if not cond:
        continue
    any_tool_checked = True
    p = findings_dir / fname
    if p.exists() and p.stat().st_size > 0:
        print(f"  ✅  {tool:<28} findings/{fname}")
    else:
        print(f"  ❌  {tool:<28} findings/{fname}  ← MISSING or EMPTY")
        errors.append(f"Tool output missing: findings/{fname}  (tool: {tool})")

if not any_tool_checked:
    errors.append("No language detected in TARGET_PATH — check $TARGET_PATH path is correct")

# ── 2. Findings Sync Check ───────────────────────────────────
print("\n── 2. Findings Sync Check ──")

def count_json_list(fname, *keys):
    p = findings_dir / fname
    if not p.exists():
        return 0
    try:
        d = json.loads(p.read_text())
        for k in keys:
            d = d.get(k, []) if isinstance(d, dict) else d
        return len(d) if isinstance(d, list) else 0
    except:
        return 0

raw_counts = {
    "semgrep":  count_json_list("semgrep-auto.json", "results"),
    "bandit":   count_json_list("bandit.json",        "results"),
    "brakeman": count_json_list("brakeman.json",      "warnings"),
    "gosec":    count_json_list("gosec.json",          "Issues"),
}
raw_total = sum(raw_counts.values())
for tool_name, n in raw_counts.items():
    if n:
        print(f"  {tool_name:<20}: {n} raw findings")

md_files = sorted(findings_dir.glob("VULN-*.md"))
print(f"\n  Raw tool findings  : ~{raw_total} (semgrep + bandit + brakeman + gosec)")
print(f"  VULN-*.md files    : {len(md_files)}")

if raw_total > 0 and len(md_files) == 0:
    errors.append(
        f"Scan tools found ~{raw_total} raw findings but 0 VULN-*.md files exist. "
        "Complete Step 6 — trace each candidate and create a finding file."
    )
elif raw_total > 0 and len(md_files) > 0 and (len(md_files) / raw_total) < 0.02:
    warnings.append(
        f"Only {len(md_files)} VULN-*.md for ~{raw_total} raw scan results — "
        "many candidates may be untraced. Re-check semgrep/bandit/gosec output."
    )
elif raw_total == 0 and len(md_files) == 0:
    warnings.append(
        "No raw findings from tracked tools and no VULN-*.md files. "
        "Either the target is clean or tools failed silently — verify scan output manually."
    )

# ── Final Verdict ─────────────────────────────────────────────
print("\n══════════════════════════════════════════════════════════")
if warnings:
    print("⚠️  Warnings (non-blocking):")
    for w in warnings:
        print(f"   • {w}")
    print()

if errors:
    print(f"❌  GATE FAILED — {len(errors)} blocker(s) must be resolved:")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    print()
    print("   Resolve all blockers above, then re-run this gate script.")
    sys.exit(1)
else:
    print("✅  GATE PASSED — scan complete. Proceed to Step 7.")
GATE_EOF
```

### Step 7 — Output Target Brief
```
📁 Language(s)    : [detected]
🏗️  Architecture  : [monolith/microservice/library/web app]
⚠️  Findings      : [N confirmed, M to investigate]
🎯 Top finding    : [highest severity]
```

## Notes
- Always explain WHY the vulnerability exists, not just WHERE
- Prioritize: unsanitized input → dangerous sink > logic flaws > info disclosure
- Do not report findings without tracing source → sink
- Save all findings to `$TARGET_PATH/findings/` before reporting
- **Không tạo public PR** từ kết quả scan — findings chưa được xác nhận động, lộ ra sẽ gây hại
- Sau scan: dùng `/vuln-lab` để confirm dynamically, rồi `/vuln-pr` để disclose qua **Private Advisory**
