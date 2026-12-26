# Skill: vuln-full — End-to-End CVE Research Pipeline

## Purpose
Run the complete vulnerability research pipeline on a target in one session:
1. Static scan → find candidates
2. Spin up Docker lab
3. Dynamically confirm each finding
4. Disclose each confirmed finding via GitHub Private Security Advisory (fallback: public PR)

## Usage

Skill nhận **một trong hai dạng input**:

**Dạng A — GitHub URL** (chưa có source local, skill tự clone):
```
/vuln-full <github-url> <version> <language> [project-name]
```

**Dạng B — Local** (source đã có sẵn trên máy): tên target trong `$VULN_TARGETS`, hoặc đường dẫn
```
/vuln-full <target-name | local-path> <version> <language> [project-name]
```

Thư mục chứa target là `$VULN_TARGETS` (mặc định `~/Desktop/cve-research/targets`), dùng chung cho mọi skill
`vuln-*`. Dạng A clone vào đó, không phụ thuộc thư mục đang đứng khi mở `claude`.

**Examples:**
```
# Dạng A — clone từ GitHub (cả hai dạng URL đều được chấp nhận)
/vuln-full https://github.com/firefly-iii/firefly-iii v6.6.2 php firefly-iii
/vuln-full https://github.com/firefly-iii/firefly-iii.git v6.6.2 php firefly-iii

# Dạng B — source đã có sẵn ở local
/vuln-full firefly-iii v6.6.2 php                    ← tên target trong $VULN_TARGETS
/vuln-full ~/src/firefly-iii v6.6.2 php firefly-iii  ← đường dẫn bất kỳ
/vuln-full . v6.6.2 php firefly-iii                  ← chạy từ trong thư mục target
```

Nếu `project-name` bị bỏ qua:
- Dạng A → lấy từ GitHub URL (phần cuối sau dấu `/`, bỏ suffix `.git` nếu có)
- Dạng B → lấy từ tên thư mục

---

## PHASE 1 — Static Scan (invoke /vuln-scan internally)

### 1.1 — Setup workspace

> **Binary targets (Docker image / JAR / WAR)**: Nếu target không có source code, chạy `/vuln-extract` trước để decompile:
> ```bash
> /vuln-extract --docker-image <image>:<tag> --out $TARGET
> ```
> Sau khi decompile xong, dùng `$TARGET/decompiled` làm `$SOURCE` và tiếp tục từ Phase 1.2.

Đầu tiên xác định input là GitHub URL hay local path:

```bash
INPUT="<input từ người dùng>"
BASE="${VULN_TARGETS:-$HOME/Desktop/cve-research/targets}"   # thư mục chứa các target, chung cho mọi skill vuln-*

# Kiểm tra dạng input
if echo "$INPUT" | grep -qE "^https://github\.com/.+/.+"; then
    # Dạng A — GitHub URL (có hoặc không có đuôi .git)
    # Clone vào thư mục target chung → $BASE/<project-name>/ (không phụ thuộc thư mục đang đứng)
    PROJECT=$(echo $INPUT | sed 's|.*/||; s|\.git$||')   # lấy phần cuối URL, bỏ .git nếu có
    TARGET=$BASE/$PROJECT                    # ví dụ: ~/Desktop/cve-research/targets/firefly-iii

    if [ ! -d "$TARGET/.git" ]; then
        git clone $INPUT $TARGET             # clone repo vào $TARGET
        mkdir -p $TARGET/{findings,report}   # tạo workspace folders trong repo
    else
        echo "Already cloned at: $TARGET"
    fi

    SOURCE=$TARGET                           # source chính là $TARGET (không có subfolder source/)
else
    # Dạng B — tên target (tìm trong $BASE), đường dẫn, hoặc "."
    case "$INPUT" in
        .|./|/*|./*|../*|"~"*) SOURCE=$(realpath -m "${INPUT/#\~/$HOME}") ;;
        *) SOURCE="$BASE/$INPUT" ;;
    esac
    [ -d "$SOURCE" ] || { echo "❌ Không thấy $SOURCE — đưa GitHub URL, đường dẫn, hoặc tên target trong $BASE (đổi bằng VULN_TARGETS)"; exit 1; }
    PROJECT=$(basename $SOURCE)
    TARGET=$SOURCE                           # workspace = chính thư mục source

    mkdir -p $TARGET/{findings,report}
    echo "Using existing source at: $SOURCE"
    ls $SOURCE | head -10                    # confirm source tồn tại
fi

echo "Project  : $PROJECT"
echo "Source   : $SOURCE"
echo "Workspace: $TARGET"
echo "Findings : $TARGET/findings/"
echo "Report   : $TARGET/report/"
```

### 1.2 — Map the codebase
```bash
find $SOURCE -type f | grep -E "\.(php|twig|blade|py|js|ts|rb|go|java)$" | head -50
find $SOURCE -type f | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -15
```

### 1.2.5 — Endpoint & Sink Catalog

Xây catalog **trước khi** chạy SAST tools. Giúp phát hiện endpoints ẩn (servlet mounts, programmatic routes) và tạo work queue có cấu trúc cho manual review ở Phase 1.5.

```bash
CATALOG_DIR=$TARGET/catalog
mkdir -p $CATALOG_DIR

# Endpoint enumeration via noir — 60+ frameworks (Spring, JAX-RS, Flask, Express, Rails, Laravel…)
if command -v noir >/dev/null 2>&1; then
    noir -b $SOURCE -f json -o $CATALOG_DIR/endpoints.json 2>/dev/null
    echo "Endpoints: $(jq 'length' $CATALOG_DIR/endpoints.json 2>/dev/null || echo '?') (noir)"
else
    echo "⚠️  noir not installed — skip endpoint catalog"
    echo "    Install: https://github.com/noir-cr/noir/releases"
fi

# Sink inventory — dangerous function calls, grouped by vulnerability category
{
printf "# SINK CATALOG — %s\n" "$PROJECT"
printf "\n## rce.exec\n"
rg -n 'Runtime\.exec|ProcessBuilder|shell_exec|os\.system|subprocess\.(run|call|Popen)' "$SOURCE" 2>/dev/null
printf "\n## rce.eval\n"
rg -n 'eval\s*\(|new Function\s*\(' "$SOURCE" 2>/dev/null
printf "\n## rce.deser\n"
rg -n 'ObjectInputStream|readObject\b|pickle\.loads|yaml\.load\b|unserialize\s*\(' "$SOURCE" 2>/dev/null
printf "\n## sqli\n"
rg -n 'executeQuery|whereRaw\b|DB::select|DB::statement|prepareStatement' "$SOURCE" 2>/dev/null
printf "\n## ssrf\n"
rg -n 'HttpURLConnection|curl_init\b|requests\.(get|post|put)\s*\(|new URL\s*\(' "$SOURCE" 2>/dev/null
printf "\n## lfr\n"
rg -n 'include\s*\(\s*\$|require\s*\(\s*\$|fopen\s*\(\s*\$|readFile\s*\(|fs\.createReadStream' "$SOURCE" 2>/dev/null
printf "\n## xss\n"
rg -n 'innerHTML\s*=|document\.write\s*\(|render_template_string\s*\(' "$SOURCE" 2>/dev/null
printf "\n## secrets\n"
rg -n 'password\s*=\s*"[^"]{4,}' "$SOURCE" 2>/dev/null
rg -n 'api_key\s*=\s*"[^"]{8,}' "$SOURCE" 2>/dev/null
} > "$CATALOG_DIR/sinks.txt"

# Source inventory — user input entry points
{
printf "# SOURCE CATALOG — %s\n" "$PROJECT"
rg -n '\$_GET|\$_POST|\$_REQUEST|\$_COOKIE' "$SOURCE" 2>/dev/null
rg -n 'request\.getParameter\b|HttpServletRequest\b' "$SOURCE" 2>/dev/null
rg -n 'req\.(params|query|body)\b|ctx\.(query|params)\b' "$SOURCE" 2>/dev/null
rg -n 'request\.(args|form|json|data)\b' "$SOURCE" 2>/dev/null
rg -n 'params\[:|params\.permit\b' "$SOURCE" 2>/dev/null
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

### 1.3 — Automated scan

Detect ngôn ngữ trước, sau đó chạy đúng bộ tool cho từng ngôn ngữ:

```bash
# --- Detect languages ---
HAS_PY=$(find $SOURCE -name "*.py" | head -1)
HAS_PHP=$(find $SOURCE -name "*.php" | head -1)
HAS_JS=$(find $SOURCE -name "*.js" -o -name "*.ts" | head -1)
HAS_JAVA=$(find $SOURCE -name "*.java" | head -1)
HAS_GO=$(find $SOURCE -name "*.go" | head -1)
HAS_C=$(find $SOURCE -name "*.c" -o -name "*.cpp" | head -1)
HAS_RB=$(find $SOURCE -name "*.rb" | head -1)
HAS_RUST=$(find $SOURCE -name "Cargo.toml" | head -1)
HAS_DOCKER=$(find $SOURCE -name "Dockerfile" -o -name "docker-compose*.yml" | head -1)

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

#### Semgrep / Opengrep — Universal (chạy cho mọi target)
```bash
# Auto-detect rules (universal)
semgrep --config=auto $SOURCE --json 2>/dev/null > $TARGET/findings/semgrep-auto.json
semgrep --config=auto $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-auto.txt

# Language-specific packs
[ -n "$HAS_PHP" ]  && semgrep --config=p/php  $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-php.txt
[ -n "$HAS_PY" ]   && semgrep --config=p/python $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-py.txt
[ -n "$HAS_JS" ]   && semgrep --config=p/nodejs $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-js.txt
[ -n "$HAS_JAVA" ] && semgrep --config=p/java  $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-java.txt
[ -n "$HAS_GO" ]   && semgrep --config=p/golang $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-go.txt
[ -n "$HAS_C" ]    && semgrep --config=p/c      $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-c.txt
[ -n "$HAS_RB" ]   && semgrep --config=p/ruby   $SOURCE 2>/dev/null | tee $TARGET/findings/semgrep-ruby.txt

# Custom rules nếu có
[ -d ~/cve-research/tools/semgrep-rules ] && \
  semgrep --config=~/cve-research/tools/semgrep-rules $SOURCE 2>/dev/null \
  | tee $TARGET/findings/semgrep-custom.txt
```

#### Bandit — Python SAST
```bash
if [ -n "$HAS_PY" ]; then
    bandit -r $SOURCE -f json -o $TARGET/findings/bandit.json 2>/dev/null
    bandit -r $SOURCE -ll 2>/dev/null | tee $TARGET/findings/bandit-summary.txt
    echo "Bandit done — medium+ findings in bandit-summary.txt"
fi
```

#### pip-audit + Safety + pylint — Python dependency & code quality
```bash
if [ -n "$HAS_PY" ]; then
    # pip-audit — known CVEs in installed/declared dependencies
    pip-audit --requirement $SOURCE/requirements.txt \
      --format json 2>/dev/null > $TARGET/findings/pip-audit.json \
      || pip-audit -r $SOURCE/requirements.txt 2>/dev/null \
      | tee $TARGET/findings/pip-audit-summary.txt \
      || echo "pip-audit: no requirements.txt found — skipping"

    # Safety — CVE database check for dependencies
    safety scan --file $SOURCE/requirements.txt \
      --output json 2>/dev/null > $TARGET/findings/safety.json \
      || safety check -r $SOURCE/requirements.txt 2>/dev/null \
      | tee $TARGET/findings/safety-summary.txt \
      || echo "Safety: no requirements.txt found — skipping"

    # pylint — code smells + security-relevant warnings
    pylint $SOURCE --output-format=json 2>/dev/null \
      > $TARGET/findings/pylint.json \
      || pylint $(find $SOURCE -name "*.py" | head -50 | tr '\n' ' ') \
      --output-format=json 2>/dev/null > $TARGET/findings/pylint.json
    echo "pylint done — results in pylint.json"
fi
```

#### Psalm (taint) + Progpilot + phpcs-security-audit — PHP deep analysis
```bash
if [ -n "$HAS_PHP" ]; then
    # Psalm — taint analysis, tracks user input → dangerous sinks
    psalm --taint-analysis --report=$TARGET/findings/psalm-taint.xml \
      --root=$SOURCE 2>/dev/null \
      || psalm --taint-analysis $SOURCE 2>/dev/null \
      | tee $TARGET/findings/psalm-taint.txt
    echo "Psalm taint analysis done"

    # Progpilot — PHP taint analysis & dataflow
    progpilot $SOURCE 2>/dev/null > $TARGET/findings/progpilot.json \
      || progpilot --configuration /dev/null $SOURCE 2>/dev/null \
      | tee $TARGET/findings/progpilot.txt
    echo "Progpilot done"

    # phpcs-security-audit — PHPCS ruleset for security issues
    phpcs --standard=Security $SOURCE \
      --report=json 2>/dev/null > $TARGET/findings/phpcs-security.json \
      || phpcs --standard=Security $SOURCE 2>/dev/null \
      | tee $TARGET/findings/phpcs-security.txt \
      || echo "phpcs-security-audit: Security standard not installed — run: composer global require pheromone/phpcs-security-audit"
    echo "phpcs-security-audit done"
fi
```

#### Trivy — Dependency & Container vulnerabilities
```bash
# Filesystem scan (dependencies, secrets, misconfigs)
trivy fs $SOURCE --format json --output $TARGET/findings/trivy-fs.json 2>/dev/null
trivy fs $SOURCE --severity HIGH,CRITICAL 2>/dev/null | tee $TARGET/findings/trivy-summary.txt

# Container scan nếu có Dockerfile
if [ -n "$HAS_DOCKER" ]; then
    trivy config $SOURCE --format json --output $TARGET/findings/trivy-config.json 2>/dev/null
    echo "Trivy container/IaC config scan done"
fi
```

#### Checkov — Container & Cloud misconfigurations
```bash
if [ -n "$HAS_DOCKER" ]; then
    checkov -d $SOURCE --framework dockerfile docker_compose \
      --output json 2>/dev/null > $TARGET/findings/checkov.json
    checkov -d $SOURCE --framework dockerfile docker_compose 2>/dev/null \
      | tee $TARGET/findings/checkov-summary.txt
    echo "Checkov done"
fi
```

#### CodeQL — Deep analysis (khi cần PoC / CVE-grade research)
```bash
# CodeQL cần build database trước — chỉ chạy nếu project có build system
# Python / JS — không cần compile
if [ -n "$HAS_PY" ] || [ -n "$HAS_JS" ]; then
    codeql database create $TARGET/codeql-db \
      --language=$([ -n "$HAS_PY" ] && echo python || echo javascript) \
      --source-root=$SOURCE 2>/dev/null && \
    codeql database analyze $TARGET/codeql-db \
      --format=sarif-latest --output=$TARGET/findings/codeql.sarif 2>/dev/null && \
    echo "CodeQL done — results in codeql.sarif" || \
    echo "CodeQL skipped (build failed or not installed)"
fi

# Java / C/C++ — cần compile
if [ -n "$HAS_JAVA" ] || [ -n "$HAS_C" ]; then
    echo "⚠️  CodeQL với Java/C cần build command — chạy thủ công:"
    echo "  codeql database create $TARGET/codeql-db --language=java --command='mvn compile' --source-root=$SOURCE"
fi
```

#### SonarQube CE — Tổng quan toàn project
```bash
# Chạy nếu SonarQube đang lắng nghe ở localhost:9000
if curl -s http://localhost:9000/api/system/status 2>/dev/null | grep -q '"status":"UP"'; then
    sonar-scanner \
      -Dsonar.projectKey=$PROJECT \
      -Dsonar.sources=$SOURCE \
      -Dsonar.host.url=http://localhost:9000 \
      -Dsonar.login=admin \
      2>/dev/null | tee $TARGET/findings/sonarqube.txt
    echo "SonarQube scan submitted — xem kết quả tại http://localhost:9000/dashboard?id=$PROJECT"
else
    echo "SonarQube không chạy — bỏ qua (start với: docker run -d -p 9000:9000 sonarqube:community)"
fi
```

#### Cppcheck + Flawfinder — C/C++ chuyên sâu
```bash
if [ -n "$HAS_C" ]; then
    cppcheck --enable=all --xml $SOURCE 2> $TARGET/findings/cppcheck.xml
    flawfinder $SOURCE > $TARGET/findings/flawfinder.txt
    echo "Cppcheck + Flawfinder done"
fi
```

#### gosec + govulncheck — Go security & known CVEs
```bash
if [ -n "$HAS_GO" ]; then
    # gosec — static taint analysis for Go (command injection, hardcoded creds, etc.)
    gosec -fmt json -out $TARGET/findings/gosec.json ./... 2>/dev/null \
      || gosec -fmt json -out $TARGET/findings/gosec.json $SOURCE/... 2>/dev/null \
      || (cd $SOURCE && gosec -fmt json -out $TARGET/findings/gosec.json ./...)
    gosec -fmt text $SOURCE/... 2>/dev/null | tee $TARGET/findings/gosec-summary.txt
    echo "gosec done"

    # govulncheck — known CVEs in Go module dependencies (uses Go vuln DB)
    (cd $SOURCE && govulncheck ./... 2>/dev/null | tee $TARGET/findings/govulncheck.txt) \
      || echo "govulncheck: needs go.mod in source root"
    echo "govulncheck done"
fi
```

#### Brakeman + bundler-audit — Ruby / Rails security
```bash
if [ -n "$HAS_RB" ]; then
    # Brakeman — static analysis tailored for Rails apps
    brakeman $SOURCE --format json --output $TARGET/findings/brakeman.json \
      --no-exit-on-warn 2>/dev/null \
      || brakeman $SOURCE -o $TARGET/findings/brakeman.json 2>/dev/null
    brakeman $SOURCE --no-exit-on-warn 2>/dev/null \
      | tee $TARGET/findings/brakeman-summary.txt
    echo "Brakeman done"

    # bundler-audit — known CVEs in Ruby Gemfile.lock dependencies
    (cd $SOURCE && bundler-audit check --update 2>/dev/null \
      | tee $TARGET/findings/bundler-audit.txt) \
      || echo "bundler-audit: needs Gemfile.lock in source root"
    echo "bundler-audit done"
fi
```

#### njsscan + ESLint-security + retire.js — JavaScript / TypeScript / Node.js
```bash
if [ -n "$HAS_JS" ]; then
    # njsscan — Node.js SAST (injection, hardcoded secrets, insecure patterns)
    njsscan $SOURCE --json -o $TARGET/findings/njsscan.json 2>/dev/null \
      || njsscan --json $SOURCE 2>/dev/null > $TARGET/findings/njsscan.json
    echo "njsscan done"

    # ESLint with eslint-plugin-security — security-focused linting rules
    (cd $SOURCE && \
      eslint . --plugin security --rule '{"security/detect-object-injection": "warn", "security/detect-non-literal-regexp": "warn", "security/detect-possible-timing-attacks": "warn"}' \
      --format json 2>/dev/null > $TARGET/findings/eslint-security.json \
      || eslint . --format json 2>/dev/null > $TARGET/findings/eslint-security.json) \
      || echo "ESLint: run 'npm install eslint eslint-plugin-security' in source root first"
    echo "ESLint-security done"

    # retire.js — known vulnerable JavaScript libraries / npm packages
    retire --path $SOURCE --outputformat json \
      --outputpath $TARGET/findings/retire.json 2>/dev/null \
      || (cd $SOURCE && retire --outputformat json \
      --outputpath $TARGET/findings/retire.json 2>/dev/null)
    echo "retire.js done"
fi
```

#### SpotBugs + FindSecBugs + PMD + OWASP Dependency-Check — Java
```bash
if [ -n "$HAS_JAVA" ]; then
    # SpotBugs with FindSecBugs plugin — bytecode analysis for security bugs
    # Requires compiled .class files — look for existing build output
    CLASS_DIR=$(find $SOURCE -type d -name "classes" | head -1)
    JAR_FILE=$(find $SOURCE -name "*.jar" ! -name "*sources*" ! -name "*javadoc*" | head -1)

    if [ -n "$CLASS_DIR" ] || [ -n "$JAR_FILE" ]; then
        TARGET_ARTIFACT=${CLASS_DIR:-$JAR_FILE}
        # FindSecBugs plugin — must be in SpotBugs plugins dir or specified via -pluginList
        FINDSECBUGS_JAR=$(find ~/.m2 /opt -name "findsecbugs-plugin*.jar" 2>/dev/null | head -1)
        if [ -n "$FINDSECBUGS_JAR" ]; then
            spotbugs -textui -effort:max -high \
              -xml:withMessages \
              -output $TARGET/findings/spotbugs.xml \
              -pluginList $FINDSECBUGS_JAR \
              $TARGET_ARTIFACT 2>/dev/null
        else
            spotbugs -textui -effort:max -high \
              -xml:withMessages \
              -output $TARGET/findings/spotbugs.xml \
              $TARGET_ARTIFACT 2>/dev/null
        fi
        echo "SpotBugs done — results in spotbugs.xml"
    else
        echo "SpotBugs: no compiled classes found — build project first (mvn compile / gradle build)"
        echo "  Then rerun: spotbugs -textui -output $TARGET/findings/spotbugs.xml <classes-dir>"
    fi

    # FindSecBugs standalone (nếu có CLI wrapper)
    findsecbugs -html -progress \
      -output $TARGET/findings/findsecbugs.html \
      ${CLASS_DIR:-$JAR_FILE} 2>/dev/null \
      || echo "findsecbugs: no compiled classes — skipping"
    echo "FindSecBugs done"

    # PMD — Java source code analysis (security + code quality rules)
    pmd check \
      --dir $SOURCE \
      --rulesets category/java/security.xml,category/java/errorprone.xml \
      --format json \
      --report-file $TARGET/findings/pmd.json 2>/dev/null \
      || pmd check -d $SOURCE \
      -R category/java/security.xml \
      -f json -r $TARGET/findings/pmd.json 2>/dev/null
    echo "PMD done"

    # OWASP Dependency-Check — CVE database scan for Java dependencies
    dependency-check \
      --project "$PROJECT" \
      --scan $SOURCE \
      --out $TARGET/findings/ \
      --format JSON \
      --format HTML 2>/dev/null | tee $TARGET/findings/dependency-check-log.txt
    echo "OWASP Dependency-Check done — see dependency-check-report.json"
fi
```

#### cargo-audit — Rust known CVEs
```bash
if [ -n "$HAS_RUST" ]; then
    # cargo-audit — checks Cargo.lock against RustSec advisory database
    (cd $SOURCE && cargo audit --json 2>/dev/null > $TARGET/findings/cargo-audit.json) \
      || echo "cargo-audit: needs Cargo.lock — run 'cargo build' in source root first"
    (cd $SOURCE && cargo audit 2>/dev/null | tee $TARGET/findings/cargo-audit-summary.txt) \
      || true
    echo "cargo-audit done"
fi
```

#### Tổng kết scan
```bash
echo ""
echo "=== SCAN SUMMARY ==="
echo "--- Universal ---"
echo "Semgrep auto       : $(grep -c 'check_id' $TARGET/findings/semgrep-auto.json 2>/dev/null || echo 'N/A') findings"
echo "Trivy              : $(jq '[.Results[].Vulnerabilities // [] | .[]] | length' $TARGET/findings/trivy-fs.json 2>/dev/null || echo 'skipped') CVEs"
echo "Checkov            : $(jq '.summary.failed' $TARGET/findings/checkov.json 2>/dev/null || echo 'skipped') failed checks"
echo "CodeQL             : $([ -f $TARGET/findings/codeql.sarif ] && echo 'done' || echo 'skipped')"
echo "SonarQube          : $([ -f $TARGET/findings/sonarqube.txt ] && echo 'submitted' || echo 'skipped')"
echo "--- Python ---"
echo "Bandit             : $(jq '.results | length' $TARGET/findings/bandit.json 2>/dev/null || echo 'skipped')"
echo "pip-audit          : $(jq '.dependencies | map(.vulns | length) | add // 0' $TARGET/findings/pip-audit.json 2>/dev/null || echo 'skipped') CVEs"
echo "Safety             : $(jq '.vulnerabilities | length' $TARGET/findings/safety.json 2>/dev/null || echo 'skipped')"
echo "pylint             : $(jq 'length' $TARGET/findings/pylint.json 2>/dev/null || echo 'skipped') issues"
echo "--- PHP ---"
echo "Psalm (taint)      : $([ -f $TARGET/findings/psalm-taint.txt ] && grep -c 'ERROR\|WARN' $TARGET/findings/psalm-taint.txt 2>/dev/null || echo 'skipped')"
echo "Progpilot          : $(jq '.vulnerabilities | length' $TARGET/findings/progpilot.json 2>/dev/null || echo 'skipped')"
echo "phpcs-security     : $(jq '[.files[].messages] | flatten | length' $TARGET/findings/phpcs-security.json 2>/dev/null || echo 'skipped')"
echo "--- Java ---"
echo "SpotBugs           : $([ -f $TARGET/findings/spotbugs.xml ] && grep -c '<BugInstance' $TARGET/findings/spotbugs.xml 2>/dev/null || echo 'skipped')"
echo "FindSecBugs        : $([ -f $TARGET/findings/findsecbugs.html ] && echo 'done' || echo 'skipped')"
echo "PMD                : $(jq '.files | map(.violations | length) | add // 0' $TARGET/findings/pmd.json 2>/dev/null || echo 'skipped')"
echo "Dependency-Check   : $(jq '.dependencies | map(select(.vulnerabilities)) | length' $TARGET/findings/dependency-check-report.json 2>/dev/null || echo 'skipped') deps with CVEs"
echo "--- Ruby ---"
echo "Brakeman           : $(jq '.warnings | length' $TARGET/findings/brakeman.json 2>/dev/null || echo 'skipped')"
echo "bundler-audit      : $(grep -c 'Vulnerability found' $TARGET/findings/bundler-audit.txt 2>/dev/null || echo 'skipped/0')"
echo "--- JS/TS ---"
echo "njsscan            : $(jq '[.results | to_entries | .[].value | .[]?.files | length] | add // 0' $TARGET/findings/njsscan.json 2>/dev/null || echo 'skipped')"
echo "ESLint-security    : $(jq '[.[].messages | length] | add // 0' $TARGET/findings/eslint-security.json 2>/dev/null || echo 'skipped')"
echo "retire.js          : $(jq '[.data[].results | select(. != null) | .[].vulnerabilities | length] | add // 0' $TARGET/findings/retire.json 2>/dev/null || echo 'skipped')"
echo "--- Go ---"
echo "gosec              : $(jq '.Issues | length' $TARGET/findings/gosec.json 2>/dev/null || echo 'skipped')"
echo "govulncheck        : $(grep -c 'Vulnerability #' $TARGET/findings/govulncheck.txt 2>/dev/null || echo 'skipped/0')"
echo "--- Rust ---"
echo "cargo-audit        : $(jq '.vulnerabilities.count' $TARGET/findings/cargo-audit.json 2>/dev/null || echo 'skipped')"
echo "--- C/C++ ---"
echo "Cppcheck           : $(grep -c '<error ' $TARGET/findings/cppcheck.xml 2>/dev/null || echo 'skipped')"
echo "Flawfinder         : $([ -f $TARGET/findings/flawfinder.txt ] && echo 'done' || echo 'skipped')"
echo "====================" 
```

### 1.4 — Manual pattern search
```bash
# XSS sinks
grep -rn "|raw\b" $SOURCE --include="*.twig" --include="*.blade.php" -l
grep -rn "innerHTML\|document\.write\|echo \$_GET\|echo \$_POST" $SOURCE --include="*.php" --include="*.js"

# SSRF / URL validation gaps
grep -rn "FILTER_VALIDATE_URL\|FILTER_FLAG_NO_RES_RANGE\|curl_init\|file_get_contents" $SOURCE --include="*.php"

# Command injection / RCE
grep -rn "exec\|system\|shell_exec\|passthru\|popen\|eval(" $SOURCE --include="*.php"

# Sensitive data in logs/emails
grep -rn "request()->all()\|json_encode.*request" $SOURCE --include="*.php"

# Insecure deserialization
grep -rn "unserialize\|pickle\.loads\|yaml\.load\b" $SOURCE

# Hardcoded secrets
grep -rn "password\s*=\s*['\"][^'\"]\|api_key\s*=\s*['\"]" $SOURCE

# SQL injection
grep -rn "DB::select\|DB::statement\|whereRaw\|\$_GET\|\$_POST" $SOURCE --include="*.php" | grep -v "prepare\|binding"
```

### 1.5 — Trace source → sink and write findings

Với mỗi candidate từ SAST tools và manual search, trace full data flow rồi ghi thành file riêng.

**Rule bắt buộc**: Mỗi finding — dù chỉ là candidate, chưa confirm — phải có file `.md` riêng.
Không được giữ finding trong bộ nhớ hay ghi chung vào một file tổng. Một file = một finding.

#### Naming convention
```
$TARGET/findings/VULN-001-<ShortName>.md
$TARGET/findings/VULN-002-<ShortName>.md
$TARGET/findings/CHAIN-001-<ShortName>.md   ← dành cho attack chain (Phase 3.5)
```

`<ShortName>` dùng kebab-case, mô tả vắn tắt lỗ hổng:
- `stored-xss-piggy-name`
- `ssrf-webhook-url`
- `sqli-search-endpoint`
- `hardcoded-db-password`

#### Status lifecycle
```
CANDIDATE   → tìm thấy qua static analysis, chưa confirm động
CONFIRMED   → đã reproduce end-to-end trong lab (Phase 3)
DISCLOSED   → đã gửi Private Advisory hoặc PR (Phase 4)
```

#### Template — `VULN-00N-<ShortName>.md`

Khi tìm thấy một candidate, tạo file ngay với template này:

```bash
cat > $TARGET/findings/VULN-001-<short-name>.md << 'EOF'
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
[paste the exact vulnerable snippet — include enough context to understand the flaw]
```

## Why It's Vulnerable
[Explain in plain language WHY this code is dangerous.
 Focus on: what is missing (validation, escaping, parameterization)?
 A beginner should be able to understand after reading this.]

## Data Flow (source → sink)
- **Source**: [where user-controlled input enters — e.g., `$request->input('name')`]
- **Path**: [how the value travels — stored in DB / passed to function / echoed directly]
- **Sink**: [the dangerous function — e.g., `echo $name` in Blade without escaping]
- **Sanitization**: [none / partial — describe exactly what is missing]

## Attack Scenario
[Step-by-step how an attacker exploits this — be concrete]
1. Attacker [does X — e.g., creates a Piggy Bank with name set to `<script>...`]
2. Application [stores/processes the input — describe what happens server-side]
3. When [victim/admin does Y — e.g., views the account overview page]
4. Result: [what the attacker achieves — e.g., admin session cookie exfiltrated]

## Impact
- **Who is affected**: [all users / admin only / unauthenticated attacker / ...]
- **What attacker achieves**: [RCE / session hijack / data exfiltration / auth bypass / ...]
- **Conditions required**: [authenticated as regular user / no auth needed / ...]

## Recommended Fix
```[language]
[fixed version of the vulnerable code — show the minimal change]
```

**Why the fix works**: [one sentence — e.g., "Using `{{{ }}}` instead of `{{ }}` forces HTML encoding"]

## References
- CWE: https://cwe.mitre.org/data/definitions/<ID>.html
- OWASP: [relevant OWASP page if applicable — e.g., https://owasp.org/www-community/attacks/xss/]

---

## Dynamic Test Proof
*(Để trống cho đến khi Phase 3 xác nhận)*

### Environment
- App: v<LATEST_VER> at http://localhost:8080 (Docker)
- Stack: [PHP X / MariaDB X / Nginx]
- Version verified via: `docker inspect <container> --format '{{.Config.Image}}'`

### Steps Executed
[exact curl commands used to reproduce]

### Result
[paste the raw server response line or HTML snippet that proves the bug]

### Verdict
*(điền sau Phase 3)*
EOF
```

#### Hướng dẫn tính CVSS Score

Điền ngay khi tạo finding file. Dùng bảng bên dưới để chọn giá trị từng dimension, sau đó tính điểm tại https://www.first.org/cvss/calculator/3.1

**8 dimensions — câu hỏi để chọn giá trị:**

| Dimension | Ký hiệu | Câu hỏi | Các giá trị |
|---|---|---|---|
| Attack Vector | AV | Attacker tấn công từ đâu? | `N`=Network / `A`=Adjacent / `L`=Local / `P`=Physical |
| Attack Complexity | AC | Cần điều kiện đặc biệt gì không? | `L`=Low (không cần) / `H`=High (cần điều kiện phức tạp) |
| Privileges Required | PR | Attacker cần có quyền gì trước? | `N`=None / `L`=Low (user thường) / `H`=High (admin) |
| User Interaction | UI | Cần nạn nhân làm gì đó không? | `N`=None / `R`=Required (click link, xem trang...) |
| Scope | S | Vuln ảnh hưởng ngoài component bị lỗi không? | `U`=Unchanged / `C`=Changed (thoát sandbox, ảnh hưởng hệ thống khác) |
| Confidentiality | C | Attacker đọc được data nhạy cảm không? | `N`=None / `L`=Low (một phần) / `H`=High (toàn bộ) |
| Integrity | I | Attacker sửa/xóa data được không? | `N`=None / `L`=Low / `H`=High |
| Availability | A | Attacker làm hệ thống ngưng hoạt động được không? | `N`=None / `L`=Low / `H`=High |

**Ví dụ nhanh theo loại lỗ hổng phổ biến:**

| Loại | CVSS Vector tiêu biểu | Score |
|---|---|---|
| Stored XSS (auth user, admin bị ảnh hưởng) | `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` | ~5.4 |
| SSRF (auth, internal network) | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | ~7.7 |
| SQLi (auth, full DB read) | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | ~8.8 |
| RCE (unauthenticated) | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | ~9.8 |
| Hardcoded credential | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | ~9.8 |
| Path Traversal (auth, read files) | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | ~6.5 |
| Stored XSS → session hijack (chain) | `AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N` | ~8.7 |

**Cách điền vào finding file:**
```
- **CVSS (estimate)**: 7.3 — CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N
```

> **Lưu ý**: Đây là *estimate* ở giai đoạn static analysis. Sau khi dynamic confirm (Phase 3),
> xem lại có cần điều chỉnh AV/PR/UI không dựa trên điều kiện thực tế của lab.

---

**Sau khi tạo file**, đếm và liệt kê:
```bash
echo "Findings so far:"
ls $TARGET/findings/VULN-*.md 2>/dev/null | while read f; do
    STATUS=$(grep -m1 "^CANDIDATE\|^CONFIRMED\|^DISCLOSED" "$f" 2>/dev/null || echo "?")
    echo "  $(basename $f) — $STATUS"
done
```

#### findings.json — Index tất cả findings

Song song với mỗi `VULN-*.md`, cập nhật file index tổng hợp `findings.json`.
Mục đích: tra cứu nhanh, sort theo severity, track status across phases — không cần mở từng `.md`.

**Schema (một entry trong mảng `findings`):**

| Field | Type | Mô tả |
|---|---|---|
| `id` | string | `VULN-001`, `CHAIN-001`, ... |
| `title` | string | Mô tả ngắn gọn lỗ hổng |
| `status` | string | `CANDIDATE` / `CONFIRMED` / `DISCLOSED` |
| `status_verify_vuln` | string | **Bắt buộc** — `NOT_VERIFIED` / `VERIFIED` / `NOT_REPRODUCIBLE` |
| `vulnerability_class` | string | `Stored XSS` / `SQLi` / `SSRF` / `Path Traversal` / ... |
| `cwe_id` | string | `CWE-79`, `CWE-89`, ... |
| `severity` | string | `Critical` / `High` / `Medium` / `Low` |
| `cvss_score` | number | Điểm số, ví dụ `7.3` — điền `0.0` nếu chưa tính |
| `cvss_vector` | string | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` |
| `file` | string | Đường dẫn file chứa lỗ hổng |
| `line` | number | Số dòng cụ thể |
| `function_or_route` | string | Tên function hoặc HTTP route (`GET /api/v1/...`) |
| `discovered_by_tool` | string | `semgrep` / `bandit` / `manual` / `psalm` / ... |
| `discovered_at` | string | Ngày tìm thấy (`YYYY-MM-DD`) |
| `finding_file` | string | Đường dẫn tới file `.md` chi tiết |
| `advisory_url` | string\|null | URL GitHub Advisory (điền ở Phase 4) |
| `fix_branch` | string\|null | Tên branch fix (điền ở Phase 4) |
| `affected_versions` | string | Phiên bản bị ảnh hưởng, ví dụ `"<= 6.6.2"` (điền ở Phase 1.5) |
| `vendor_ack_date` | string\|null | Ngày vendor xác nhận nhận report (`YYYY-MM-DD`) |
| `fix_released_date` | string\|null | Ngày vendor phát hành bản vá (`YYYY-MM-DD`) |
| `cve_id` | string\|null | CVE ID sau khi được assign, ví dụ `"CVE-2026-12345"` |
| `disclosure_deadline` | string\|null | Auto-tính = `vendor_ack_date + 90 ngày` — deadline public disclose |

**Ví dụ findings.json hoàn chỉnh:**
```json
{
  "project": "firefly-iii",
  "scan_date": "2026-06-23",
  "findings": [
    {
      "id": "VULN-001",
      "title": "Stored XSS via Piggy Bank Name Field",
      "status": "CANDIDATE",
      "status_verify_vuln": "NOT_VERIFIED",
      "vulnerability_class": "Stored XSS",
      "cwe_id": "CWE-79",
      "severity": "High",
      "cvss_score": 7.3,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
      "file": "app/Http/Controllers/Chart/AccountController.php",
      "line": 142,
      "function_or_route": "GET /api/v1/chart/account/overview",
      "discovered_by_tool": "semgrep",
      "discovered_at": "2026-06-23",
      "finding_file": "findings/VULN-001-stored-xss-piggy-name.md",
      "advisory_url": null,
      "fix_branch": null,
      "affected_versions": "<= 6.6.2",
      "vendor_ack_date": null,
      "fix_released_date": null,
      "cve_id": null,
      "disclosure_deadline": null
    }
  ]
}
```

**Khởi tạo findings.json (lần đầu tiên):**
```bash
FINDINGS_JSON=$TARGET/findings/findings.json

python3 -c "
import json
from pathlib import Path

p = Path('$FINDINGS_JSON')
if not p.exists():
    data = {'project': '$PROJECT', 'scan_date': '$(date +%Y-%m-%d)', 'findings': []}
    p.write_text(json.dumps(data, indent=2))
    print('Created: $FINDINGS_JSON')
else:
    print('Already exists: $FINDINGS_JSON')
"
```

**Thêm entry mới cho mỗi finding tìm được:**
```bash
python3 << 'PYEOF'
import json
from pathlib import Path

findings_file = Path('$TARGET/findings/findings.json')
data = json.loads(findings_file.read_text())

new_entry = {
    "id": "VULN-001",                          # thay bằng ID thực tế
    "title": "<One-line title>",
    "status": "CANDIDATE",
    "status_verify_vuln": "NOT_VERIFIED",       # bắt buộc — chưa verify động
    "vulnerability_class": "<XSS / SQLi / SSRF / ...>",
    "cwe_id": "CWE-<ID>",
    "severity": "<Critical / High / Medium / Low>",
    "cvss_score": 0.0,                          # điền sau khi tính CVSS
    "cvss_vector": "CVSS:3.1/AV:.../...",
    "file": "<path/to/file.ext>",
    "line": 0,
    "function_or_route": "<function name or HTTP route>",
    "discovered_by_tool": "<semgrep / bandit / manual / psalm / ...>",
    "discovered_at": "$(date +%Y-%m-%d)",
    "finding_file": "findings/VULN-001-<short-name>.md",
    "advisory_url": None,
    "fix_branch": None,
    "affected_versions": "<= X.X.X",        # điền version bị ảnh hưởng
    "vendor_ack_date": None,
    "fix_released_date": None,
    "cve_id": None,
    "disclosure_deadline": None              # tự tính khi vendor_ack_date được điền
}

# Kiểm tra duplicate theo ID
if new_entry["id"] not in [e["id"] for e in data["findings"]]:
    data["findings"].append(new_entry)
    findings_file.write_text(json.dumps(data, indent=2))
    print(f"Added {new_entry['id']} to findings.json")
else:
    print(f"{new_entry['id']} already exists in findings.json — skipping")
PYEOF
```

**Quick view — xem tổng quan tất cả findings:**
```bash
python3 -c "
import json
data = json.load(open('$TARGET/findings/findings.json'))
print(f\"Project: {data['project']}  |  Scan: {data['scan_date']}\")
print(f\"{'ID':<12} {'Severity':<10} {'status_verify_vuln':<18} {'Title'}\")
print('-' * 75)
for f in sorted(data['findings'], key=lambda x: ['Critical','High','Medium','Low'].index(x['severity']) if x['severity'] in ['Critical','High','Medium','Low'] else 99):
    print(f\"{f['id']:<12} {f['severity']:<10} {f['status_verify_vuln']:<18} {f['title']}\")
"
```

**Cập nhật vendor_ack_date và tự tính disclosure_deadline (chạy khi vendor xác nhận):**
```bash
python3 << 'PYEOF'
import json
from datetime import date, timedelta
from pathlib import Path

VULN_ID      = "VULN-001"          # thay bằng ID thực tế
ACK_DATE_STR = "2026-06-23"        # ngày vendor xác nhận nhận report

findings_file = Path("$TARGET/findings/findings.json")
data = json.loads(findings_file.read_text())

ack_date     = date.fromisoformat(ACK_DATE_STR)
deadline     = ack_date + timedelta(days=90)

for entry in data["findings"]:
    if entry["id"] == VULN_ID:
        entry["vendor_ack_date"]    = ACK_DATE_STR
        entry["disclosure_deadline"] = deadline.isoformat()
        break

findings_file.write_text(json.dumps(data, indent=2))
print(f"{VULN_ID}: vendor_ack_date={ACK_DATE_STR}  disclosure_deadline={deadline} (90 ngày)")
PYEOF
```

**Cập nhật fix_released_date và cve_id (chạy khi vendor release bản vá):**
```bash
python3 << 'PYEOF'
import json
from pathlib import Path

VULN_ID           = "VULN-001"
FIX_RELEASED_DATE = "2026-07-15"
CVE_ID            = "CVE-2026-XXXXX"   # điền sau khi được assign

findings_file = Path("$TARGET/findings/findings.json")
data = json.loads(findings_file.read_text())

for entry in data["findings"]:
    if entry["id"] == VULN_ID:
        entry["fix_released_date"] = FIX_RELEASED_DATE
        entry["cve_id"]            = CVE_ID
        break

findings_file.write_text(json.dumps(data, indent=2))
print(f"{VULN_ID}: fix_released={FIX_RELEASED_DATE}  cve_id={CVE_ID}")
PYEOF
```

---

**Output target brief before proceeding to Phase 1.5:**
```
📁 Language(s)    : [detected]
🏗️  Architecture  : [web app / API / library]
⚠️  Candidates    : [N findings — list VULN-001 through VULN-00N]
🎯 Highest risk   : [VULN-001 — type — severity estimate]
```

---

## PHASE 1.5 — Coverage Matrix

Tạo ma trận `endpoint × vulnerability category` để đảm bảo không endpoint nào bị bỏ sót.
Điền verdict cho từng ô TRƯỚC KHI chuyển sang Phase 2.

### Tạo skeleton matrix

```bash
MATRIX=$TARGET/findings/coverage_matrix.tsv

# Header — 14 vulnerability categories theo severity tier
echo -e "endpoint\tmethod\t1_rce\t2_auth_bypass\t3_sqli\t4_lfr\t5_secrets\t6_rce_dev\t7_ssrf\t8_pii\t9_idor\t10_lfr_dev\t11_privesc\t12_exposure\t13_ssrf_blind\t14_xss" \
  > $MATRIX

# Seed từ endpoint catalog nếu đã chạy /vuln-scan với Step 2.5
if [ -f $TARGET/catalog/endpoints.json ]; then
    python3 -c "
import json
with open('$TARGET/catalog/endpoints.json') as f:
    eps = json.load(f)
for ep in eps:
    path   = ep.get('path', ep.get('url', '?'))
    method = ep.get('method', 'GET')
    print(path + '\t' + method + '\t' + '\t'.join(['-']*14))
" >> $MATRIX
    echo "Matrix seeded: $(jq 'length' $TARGET/catalog/endpoints.json) endpoints × 14 categories"
    echo "Matrix: $MATRIX"
else
    echo "⚠️  Không có endpoint catalog — thêm endpoints thủ công vào:"
    echo "    $MATRIX"
    echo "    Format mỗi dòng: <path>  <METHOD>  - - - - - - - - - - - - - -"
fi
```

### Verdict codes

| Code | Ý nghĩa |
|---|---|
| `VULN-001` | Tìm thấy vulnerability — xem finding file |
| `SAFE:no-input` | Không có user-controlled data tại sink này |
| `SAFE:sanitized` | Có validation/encoding đủ giữa source và sink |
| `OUT-OF-SCOPE` | Library code hoặc endpoint ngoài phạm vi |
| `-` | Chưa kiểm tra (seed mặc định) |

**Gate**: Không được tiến sang Phase 2 khi cả 3 điều kiện sau chưa được thỏa mãn:
1. Tất cả tool phù hợp với ngôn ngữ detect được đã chạy và có output file
2. Tất cả candidates từ scan output đã có file `VULN-*.md` tương ứng
3. Không còn ô nào `-` trong coverage matrix

### Gate Script — Phase 1 → Phase 2

Chạy script này sau khi hoàn thành Phase 1.5. Script sẽ `exit 1` nếu bất kỳ điều kiện nào chưa đạt.

```bash
python3 << 'GATE_EOF'
import json, sys
from pathlib import Path

TARGET       = Path("$TARGET")
SOURCE       = Path("$SOURCE")
findings_dir = TARGET / "findings"

errors   = []
warnings = []

print("╔══════════════════════════════════════════════════════╗")
print("║      GATE — Phase 1 → Phase 2 Pre-flight Check      ║")
print("╚══════════════════════════════════════════════════════╝")

# ── 1. Tool Completion Check ─────────────────────────────────
print("\n── 1. Tool Completion Check ──")

has_py   = any(SOURCE.rglob("*.py"))
has_php  = any(SOURCE.rglob("*.php"))
has_js   = any(SOURCE.rglob("*.js")) or any(SOURCE.rglob("*.ts"))
has_java = any(SOURCE.rglob("*.java"))
has_go   = any(SOURCE.rglob("*.go"))
has_rb   = any(SOURCE.rglob("*.rb"))
has_rust = (SOURCE / "Cargo.toml").exists()
has_c    = any(SOURCE.rglob("*.c")) or any(SOURCE.rglob("*.cpp"))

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
    errors.append("No language detected in SOURCE — check $SOURCE path is correct")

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
fj_path  = findings_dir / "findings.json"

print(f"\n  Raw tool findings  : ~{raw_total} (semgrep + bandit + brakeman + gosec)")
print(f"  VULN-*.md files    : {len(md_files)}")

if raw_total > 0 and len(md_files) == 0:
    errors.append(
        f"Scan tools found ~{raw_total} raw findings but 0 VULN-*.md files exist. "
        "Complete Phase 1.5 — trace each candidate and create a finding file."
    )
elif raw_total > 0 and len(md_files) > 0 and (len(md_files) / raw_total) < 0.02:
    warnings.append(
        f"Only {len(md_files)} VULN-*.md for ~{raw_total} raw scan results — "
        "many candidates may be untraced. Re-check semgrep/bandit/gosec output."
    )

if not fj_path.exists():
    errors.append("findings.json not found — create it in Phase 1.5")
else:
    try:
        fj  = json.loads(fj_path.read_text())
        fjs = fj.get("findings", [])
        print(f"  findings.json      : {len(fjs)} entries")
        if len(fjs) != len(md_files):
            warnings.append(
                f"findings.json has {len(fjs)} entries but {len(md_files)} VULN-*.md files — sync them"
            )
        not_yet = [f["id"] for f in fjs if f.get("status_verify_vuln") == "NOT_VERIFIED"]
        if not_yet:
            print(f"  NOT_VERIFIED       : {', '.join(not_yet)}  (ok at this stage — verify in Phase 3)")
    except Exception as e:
        errors.append(f"findings.json malformed: {e}")

# ── 3. Coverage Matrix Check ─────────────────────────────────
print("\n── 3. Coverage Matrix Check ──")

matrix = findings_dir / "coverage_matrix.tsv"
if not matrix.exists():
    errors.append("coverage_matrix.tsv not found — create it in Phase 1.5")
else:
    rows = [l for l in matrix.read_text().splitlines()
            if l.strip() and not l.startswith("endpoint")]
    if not rows:
        warnings.append("coverage_matrix.tsv has no endpoint rows — add endpoints then fill verdicts")
    else:
        pending = []
        total   = 0
        for r, line in enumerate(rows, 1):
            cols     = line.split("\t")
            endpoint = cols[0] if cols else "?"
            method   = cols[1] if len(cols) > 1 else "?"
            for c, v in enumerate(cols[2:], 3):
                total += 1
                if v.strip() == "-":
                    pending.append(f"row {r} col {c}  ({method} {endpoint})")
        if pending:
            print(f"  ❌  {len(pending)}/{total} cells still '-':")
            for cell in pending[:8]:
                print(f"      {cell}")
            if len(pending) > 8:
                print(f"      ... and {len(pending) - 8} more")
            errors.append(
                f"{len(pending)} matrix cells still '-'. Fill each with: "
                "VULN-XXX / SAFE:no-input / SAFE:sanitized / OUT-OF-SCOPE"
            )
        else:
            cats = total // max(len(rows), 1)
            print(f"  ✅  All {total} cells filled ({len(rows)} endpoints × {cats} categories)")

# ── Final Verdict ─────────────────────────────────────────────
print("\n══════════════════════════════════════════════════════════")
if warnings:
    print("⚠️  Warnings (non-blocking):")
    for w in warnings:
        print(f"   • {w}")
    print()

if errors:
    print(f"❌  GATE FAILED — {len(errors)} blocker(s) must be resolved before Phase 2:")
    for i, e in enumerate(errors, 1):
        print(f"   {i}. {e}")
    print()
    print("   Resolve all blockers above, then re-run this gate script.")
    sys.exit(1)
else:
    print("✅  GATE PASSED — all Phase 1 checks complete. Proceed to Phase 2.")
GATE_EOF
```

---

## PHASE 2 — Lab Setup

### 2.0 — ⚠️ LUÔN PHẢI LÀM TRƯỚC: Xác định Latest Stable Version

> **Bắt buộc** — Không được bỏ qua bước này. Lỗi version sai làm mất credibility của report
> và vendor có thể từ chối vì "đã fix ở version mới hơn".

```bash
OWNER=<upstream-owner>   # ví dụ: directus
REPO=$PROJECT            # ví dụ: directus

# Bước 1: Lấy latest stable release từ GitHub
# Chỉ đọc: ưu tiên token của tài khoản $VULN_GH_ACCOUNT (keyring, nếu không có thì GITHUB_TOKEN); thiếu token thì dùng Bước 2
LATEST_TAG=$(GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "${VULN_GH_ACCOUNT:-}" 2>/dev/null || echo "${GITHUB_TOKEN:-}")" /usr/bin/gh api repos/$OWNER/$REPO/releases/latest --jq '.tag_name' 2>/dev/null)
LATEST_VER=$(echo $LATEST_TAG | sed 's/^v//')

echo "✅ Latest stable release : $LATEST_TAG"
echo "   Docker image to use   : <docker-image-name>:$LATEST_VER"
echo "   Report version range  : <= $LATEST_VER"

# Bước 2: Nếu gh API fail, dùng Docker Hub tags
if [ -z "$LATEST_VER" ]; then
    curl -s "https://hub.docker.com/v2/repositories/<image-org>/<image-name>/tags?ordering=last_updated&page_size=5" \
      | python3 -c "
import sys, json
d = json.load(sys.stdin)
for t in d.get('results', []):
    if t['name'] != 'latest':
        print(t['name'])
        break
"
fi

# Bước 3: Kiểm chứng version cloned repo khớp latest
REPO_VERSION=$(git -C $SOURCE describe --tags --abbrev=0 2>/dev/null || echo "unknown")
echo ""
echo "Cloned repo version : $REPO_VERSION"
echo "Latest release      : $LATEST_TAG"

if [ "$REPO_VERSION" != "$LATEST_TAG" ]; then
    echo "⚠️  WARNING: Repo version ($REPO_VERSION) ≠ Latest release ($LATEST_TAG)"
    echo "   Nếu cần test exact latest, cần clone lại với --branch $LATEST_TAG"
fi
```

**Rule bắt buộc**: Khi viết docker-compose cho lab, luôn dùng `$LATEST_VER` — không được
hardcode version từ memory/training data vì có thể đã cũ.

```bash
# ✅ ĐÚNG — dùng biến $LATEST_VER đã detect ở trên
image: <org>/<image>:${LATEST_VER}

# ❌ SAI — không được hardcode version từ trí nhớ
image: <org>/<image>:11.5.1   # ← version này có thể lỗi thời
```

---

### 2.1 — Check for Docker Compose
```bash
ls $SOURCE/docker-compose*.yml 2>/dev/null || ls $SOURCE/.docker/ 2>/dev/null
```

### 2.2 — Start the lab
```bash
# Option A — use project's own docker-compose
cd $SOURCE && docker compose up -d
docker compose ps

# Option B — use official Docker image if no compose file
# PHẢI dùng $LATEST_VER từ bước 2.0, không được hardcode version
docker run -d --name lab-app -p 8080:8080 <image>:${LATEST_VER}
```

### 2.3 — Initialize app
```bash
APP=<app-container-name>
DB=<db-container-name>

# Laravel / PHP
docker exec $APP php artisan migrate --force 2>/dev/null
docker exec $APP php artisan passport:keys --force 2>/dev/null
docker exec $APP chown -R www-data:www-data /var/www/html/storage

# Vite assets (if needed)
ls $SOURCE/resources/assets/*/package.json && \
  cd $SOURCE/resources/assets/* && npm install && npm run build

# Verify app is up
curl -sI http://localhost:8080/ | head -5
```

### 2.4 — Create test account
```bash
TOKEN=""

# Try API login first
TOKEN=$(curl -s -X POST http://localhost:8080/api/v1/token \
  -d "email=test@test.com&password=Password1!" | python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))")

# If empty — insert user directly into DB
if [ -z "$TOKEN" ]; then
  HASH=$(php -r "echo password_hash('Password1!', PASSWORD_BCRYPT);")
  docker exec $DB mysql -u<user> -p<pass> <db> -e \
    "INSERT INTO users (email,password,created_at,updated_at) VALUES ('test@test.com','$HASH',NOW(),NOW());"
  # Then get token via OAuth
fi

echo "Token: $TOKEN"
```

---

## PHASE 3 — Dynamic Confirmation (per finding)

For each finding in `$TARGET/findings/VULN-*.md`, reproduce end-to-end:

### XSS
```bash
# 1. Store payload
curl -s -X POST http://localhost:8080/api/v1/<endpoint> \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "<img src=x onerror=alert(document.cookie)>", ...}'

# 2. Trigger the condition (fire rule / create transaction / etc.)
# If trigger cannot be automated → inject sink directly into DB:
docker exec $DB mysql -u<user> -p<pass> <db> -e \
  "INSERT INTO <sink_table> (...) VALUES (...);"

# 3. Fetch vulnerable page
curl -s -b cookies.txt http://localhost:8080/<path> -o /tmp/output.html

# 4. Check result
grep -n "onerror\|<script\|<img\|&lt;" /tmp/output.html | head -10
# Unescaped → CONFIRMED; &lt; → NOT vulnerable
```

### SSRF
```bash
nc -lvnp 9999 &
curl -s -X POST http://localhost:8080/api/v1/<endpoint> \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url": "http://127.0.0.1:9999/probe"}'
# Check if netcat received a request
```

### Sensitive data leak
```bash
# Trigger an exception on a POST endpoint
curl -s -X POST http://localhost:8080/<endpoint> \
  -d "password=SuperSecret123&email=bad@"
# Check app logs / email queue for plaintext password
docker exec $APP cat storage/logs/laravel.log | grep -i "password\|secret"
```

### 3.1 — Update each finding file

> **Bắt buộc**: Trước khi ghi "Environment", verify lại `docker inspect` để lấy đúng
> version image đang chạy — không được điền từ memory.

```bash
# Verify chính xác version đang chạy trong lab
docker inspect <container-name> --format '{{.Config.Image}}'
# → phải thấy: <image>:<LATEST_VER>
```

```markdown
## Dynamic Test Proof (v<LATEST_VER> — <date>)

### Environment
- App: v<LATEST_VER> at http://localhost:8080 (Docker: <image>:<LATEST_VER>)
- Stack: PHP X / MariaDB X / Nginx
- Version verified via: `docker inspect <container> --format '{{.Config.Image}}'`

### Steps Executed
[exact commands]

### Result
[paste raw evidence — HTML snippet, server response line, log entry]

### Verdict
**CONFIRMED** — [one sentence describing what was proven]
```

Change status at top of file to **CONFIRMED**.

Đồng thời cập nhật `findings.json`:
```bash
python3 << 'PYEOF'
import json
from pathlib import Path

VULN_ID = "VULN-001"    # thay bằng ID đang confirm
findings_file = Path("$TARGET/findings/findings.json")

if findings_file.exists():
    data = json.loads(findings_file.read_text())
    for entry in data["findings"]:
        if entry["id"] == VULN_ID:
            entry["status"] = "CONFIRMED"
            entry["status_verify_vuln"] = "VERIFIED"
            break
    else:
        print(f"WARNING: {VULN_ID} not found in findings.json")
    findings_file.write_text(json.dumps(data, indent=2))
    print(f"{VULN_ID}: status_verify_vuln = VERIFIED")
PYEOF
```

Nếu không reproduce được (dynamic test thất bại), dùng `NOT_REPRODUCIBLE` thay vì `VERIFIED`:
```bash
# Thay "VERIFIED" bằng "NOT_REPRODUCIBLE" và giữ status = "CANDIDATE"
# Ghi lý do vào finding .md file để không bị bỏ sót
```

Only findings with **CONFIRMED** status proceed to Phase 4.

---

## PHASE 3.5 — Attack Chain Analysis

Sau khi confirm các finding riêng lẻ, kiểm tra xem chúng có thể **kết hợp** thành chain.
Chain attack thường đẩy severity lên Critical, đặc biệt khi unauthenticated attacker đạt được admin access.

### Kiểm tra 5 chain pattern phổ biến

Với mỗi cặp CONFIRMED findings, so với checklist:

| Chain | Điều kiện | Kết quả |
|---|---|---|
| SSRF → cloud credentials | SSRF có thể gọi `169.254.169.254` | AWS/GCP keys → lateral movement |
| Stored XSS → admin session | XSS kích hoạt khi admin xem trang | Admin cookie → full admin access |
| IDOR → mass data export | IDOR endpoint + không có rate limit | Toàn bộ PII của user base |
| SQLi → file read → webshell | SQLi + `LOAD_FILE()` + writable webroot | RCE |
| Auth bypass → admin exec | Bypass auth + admin panel có exec | RCE |

```bash
# Ví dụ kiểm tra SSRF chain
# VULN-001: SSRF tại /api/webhook
curl -s -X POST http://localhost:8080/api/webhook \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"url": "http://169.254.169.254/latest/meta-data/"}'
# Nếu nhận response từ metadata → SSRF → cloud creds → severity escalate lên Critical
```

### Unauth → Admin walk

Với mỗi CONFIRMED finding, trả lời 2 câu hỏi:

1. **Unauthenticated trigger?** — Attacker không có tài khoản nào trigger được không?
2. **Admin impact?** — Finding này có dẫn đến admin-level access hay RCE không?

Nếu cả 2 đều YES → **trophy-tier finding** → tăng severity lên Critical trong CVE report.

### Ghi nhận chain findings

Nếu tìm được chain khả thi, tạo file riêng:

```bash
cat > $TARGET/findings/CHAIN-001-<short-description>.md << 'EOF'
# CHAIN-001 — <Title>

## Chain
[VULN-001] <type> → [VULN-002] <type> → <final result>

## Steps
1. <Dùng VULN-001 để lấy X>
2. <Dùng X để exploit VULN-002>
3. <Kết quả: attacker đạt được gì>

## Severity Escalation
- Individual: VULN-001 = Medium / VULN-002 = High
- Combined chain: **Critical** — unauthenticated → full compromise
EOF
```

CHAIN findings đi kèm vào Phase 4 với **severity đã tăng** so với finding gốc.

---

## GATE — Verify Checklist (bắt buộc trước Phase 4)

**Không được tiến sang Phase 4 khi còn finding nào có `status_verify_vuln = NOT_VERIFIED`.**

Chạy lệnh kiểm tra này trước khi bắt đầu bất kỳ advisory nào:

```bash
python3 << 'PYEOF'
import json, sys
from pathlib import Path

findings_file = Path("$TARGET/findings/findings.json")
if not findings_file.exists():
    print("❌  findings.json không tồn tại — tạo file ở Phase 1.5 trước")
    sys.exit(1)

data = json.loads(findings_file.read_text())
findings = data.get("findings", [])

if not findings:
    print("⚠️  findings.json rỗng — không có finding nào")
    sys.exit(1)

# Chỉ VERIFIED hoặc NOT_REPRODUCIBLE là "đã có kết quả verify động". Mọi giá trị khác — NOT_VERIFIED,
# null, thiếu trường, gõ sai — đều CHẶN: không bao giờ để một finding chưa rõ trạng thái lọt sang Phase 4.
verified     = [f for f in findings if f.get("status_verify_vuln") == "VERIFIED"]
not_repro    = [f for f in findings if f.get("status_verify_vuln") == "NOT_REPRODUCIBLE"]
not_verified = [f for f in findings if f.get("status_verify_vuln") not in ("VERIFIED", "NOT_REPRODUCIBLE")]
invalid      = [f for f in not_verified if f.get("status_verify_vuln") != "NOT_VERIFIED"]

print(f"{'':2}{'ID':<12} {'status_verify_vuln':<22} {'severity':<10} title")
print("  " + "-" * 72)
for f in sorted(findings, key=lambda x: str(x.get("id"))):
    v = f.get("status_verify_vuln")
    shown = v if v in ("VERIFIED", "NOT_REPRODUCIBLE", "NOT_VERIFIED") else f"{v!r} (không hợp lệ)"
    icon = "✅" if v == "VERIFIED" else ("⬜" if v == "NOT_REPRODUCIBLE" else "❌")
    print(f"  {icon} {str(f.get('id')):<10} {shown:<22} {str(f.get('severity') or '?'):<10} {f.get('title') or ''}")

print()
print(f"  VERIFIED         : {len(verified)}")
print(f"  NOT_REPRODUCIBLE : {len(not_repro)}")
print(f"  NOT_VERIFIED     : {len(not_verified)}")

if invalid:
    print(f"  Không hợp lệ     : {len(invalid)}  ← tính là chưa verify")

if not_verified:
    print()
    print("❌  GATE FAILED — các finding sau chưa được verify động:")
    for f in not_verified:
        v = f.get("status_verify_vuln")
        note = "" if v == "NOT_VERIFIED" else f"  (status_verify_vuln = {v!r}: chỉ chấp nhận VERIFIED / NOT_REPRODUCIBLE / NOT_VERIFIED)"
        print(f"     {f.get('id')} — {f.get('title') or ''}{note}")
    print()
    print("  Hành động cần làm:")
    print("  1. Chạy /vuln-lab <project> <VULN-ID> để reproduce từng finding")
    print("  2. Nếu reproduce được  → đặt status_verify_vuln = VERIFIED")
    print("  3. Nếu không reproduce → đặt status_verify_vuln = NOT_REPRODUCIBLE")
    print("     và ghi lý do vào phần 'Verdict' trong file .md tương ứng")
    sys.exit(1)

print()
print("✅  GATE PASSED — tất cả findings đã có kết quả verify động")
print(f"  → {len(verified)} finding VERIFIED sẽ được disclose trong Phase 4")
if not_repro:
    print(f"  → {len(not_repro)} finding NOT_REPRODUCIBLE — không disclose, ghi lý do trong .md")
PYEOF
```

Chỉ tiếp tục Phase 4 khi lệnh trên in `✅ GATE PASSED`.

---

## PHASE 4 — Private Security Advisory (per confirmed finding)

**Default flow**: GitHub Private Security Advisory → private fix collaboration (không lộ vuln ra public).
**Fallback** (repo không hỗ trợ): public PR với cảnh báo rõ ràng.

Repeat for each CONFIRMED finding, **theo severity giảm dần (Critical → Low)** — GitHub giới hạn số báo cáo
mỗi ngày (xem "Rate limit của GitHub PVR" ở cuối), finding quan trọng phải dùng suất trước.
Một finding bị rate limit thì được xếp hàng (report/pvr-queue/), các finding còn lại vẫn đi tiếp các bước của
nó; module gửi tự xếp hàng luôn các finding sau tới cùng repo mà không gọi GitHub.

### 4.1 — Verify gh CLI
```bash
/usr/bin/gh --version >/dev/null 2>&1 || echo "gh chưa cài — cài bằng: sudo apt install gh"
/usr/bin/gh auth status 2>/dev/null || /usr/bin/gh auth login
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

### 4.2 — Apply minimal fix locally
```bash
cd $TARGET
git checkout main   # or develop — check project's contribution guide
git checkout -b fix/<short-description>
# e.g. fix/stored-xss-piggy-name, fix/ssrf-webhook-private-ip

# Apply fix — chỉ thay đổi đúng chỗ cần fix, không refactor code xung quanh
# Then commit:
git add <changed-file>
git commit -m "$(cat <<'EOF'
Fix <vulnerability class> in <component> (<CWE-ID>)

<What was wrong and why. Which file and line. Why the fix is correct.>
EOF
)" ${VULN_COAUTHOR:+--trailer "Co-Authored-By: $VULN_COAUTHOR"}
```

### 4.3 — ⚠️ Kiểm tra version trong advisory TRƯỚC KHI SUBMIT

> **Bắt buộc** — Phải verify version `vulnerable_version_range` khớp với latest stable
> release, không phải version tùy tiện từ memory. Sai version làm mất credibility.

```bash
OWNER=<upstream-owner>   # owner của upstream repo (không phải fork của bạn)
REPO=$PROJECT            # lấy từ biến đã set ở Phase 1

# Lấy lại latest release (hoặc dùng $LATEST_VER đã detect từ Phase 2.0)
# Chỉ đọc: ưu tiên token của tài khoản $VULN_GH_ACCOUNT (keyring, nếu không có thì GITHUB_TOKEN)
LATEST_TAG=$(GH_TOKEN="$(env -u GITHUB_TOKEN -u GH_TOKEN /usr/bin/gh auth token --user "${VULN_GH_ACCOUNT:-}" 2>/dev/null || echo "${GITHUB_TOKEN:-}")" /usr/bin/gh api repos/$OWNER/$REPO/releases/latest --jq '.tag_name' 2>/dev/null)
LATEST_VER=$(echo $LATEST_TAG | sed 's/^v//')

echo "Latest stable release : $LATEST_TAG"
echo "vulnerable_version_range sẽ điền: <= $LATEST_VER"

# Checklist trước khi submit advisory:
# □ vulnerable_version_range = "<= $LATEST_VER"  (không phải version cũ)
# □ Lab Docker image dùng đúng $LATEST_VER
# □ "Verification" note ghi đúng version đã test (v$LATEST_VER)
```

### 4.4 — Check private vulnerability reporting
```bash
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
    echo "⚠️  Private vulnerability reporting DISABLED — sẽ fallback sang public PR"
fi
```

### 4.5 — Path A: Private Security Advisory (khi PRIVATE_ENABLED = true)

> Dùng endpoint `/reports` — dành cho **external reporter**, chỉ cần `repo` scope.
> (Endpoint `/security-advisories` yêu cầu quyền admin/maintainer → 403 với external reporter.)

```bash
# Build JSON payload — dùng python3 để đảm bảo vulnerabilities là array thực sự
# (gh api --field treat '[...]' như string → 422 error)
python3 -c "
import json, sys
desc = sys.stdin.read()
payload = {
    'summary': '<one-line description: Stored XSS in X via Y field>',
    'severity': '<critical|high|medium|low>',
    'description': desc,
    # QUAN TRỌNG: dùng LATEST_VER đã detect từ bước 4.3, không hardcode version
    'vulnerabilities': [{'package':{'name':'<package-or-component>','ecosystem':'pip'},'vulnerable_version_range':f'<= {latest_ver}'}]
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
<Giải thích tại sao code này vulnerable>

### Attack Scenario
1. <bước 1>
2. <bước 2>
3. <kết quả attacker đạt được>

### Impact
<Attacker có thể làm gì — RCE / data leak / bypass auth>

### Vulnerable Code
```
<code snippet>
```

### Recommended Fix
```
<fixed code snippet>
```

### Verification
Dynamically confirmed on v<version> in Docker lab — <one sentence proof>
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
SUMMARY='<one-line description: Stored XSS in X via Y field>'   # phải khớp với summary ở trên
EXISTING=$(/usr/bin/gh api repos/$OWNER/$REPO/security-advisories \
  --jq ".[] | select(.summary == \"$SUMMARY\") | .ghsa_id" 2>/dev/null | head -1)

PVR_QUEUE="${VULN_PVR_QUEUE:-$HOME/Desktop/Tools/vuln-tracker/vuln_tracker/pvr_queue.py}"
[ -f "$PVR_QUEUE" ] || { echo "❌ Không thấy $PVR_QUEUE — dừng"; exit 1; }
ADVISORY_URL=""; GHSA_ID=""
VULN_ID="VULN-001"   # thay bằng ID của finding đang gửi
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
    python3 -I "$PVR_QUEUE" submit --target "$TARGET" --id "$VULN_ID" --repo "$OWNER/$REPO" \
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

Advisory lúc này ở trạng thái **draft, private** — chỉ bạn và maintainer được mời mới thấy.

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
# GitHub sẽ tạo private fork tự động từ advisory
# Khi maintainer grant access, clone private fork về:
PRIVATE_FORK_URL=$(/usr/bin/gh api repos/$OWNER/$REPO/security-advisories \
  --jq ".[] | select(.ghsa_id==\"$GHSA_ID\") | .private_fork.html_url" 2>/dev/null)

echo "Private fork: $PRIVATE_FORK_URL"

# Push fix branch lên private fork
git remote add private-fix "${PRIVATE_FORK_URL}.git" 2>/dev/null
git push private-fix fix/<branch-name>
# → Maintainer review diff trong môi trường private, merge, rồi mới public
```

### 4.5 — Path B: Fallback — Public PR (khi PRIVATE_ENABLED = false)

**Trước khi tạo public PR, in cảnh báo:**
```
⚠️  SECURITY RISK: Repo này không hỗ trợ private vulnerability reporting.
    Public PR sẽ lộ toàn bộ chi tiết vuln cho mọi người trên GitHub.

    Hãy cân nhắc các kênh thay thế trước:
      1. Check SECURITY.md hoặc .github/SECURITY.md để tìm security contact
      2. Kiểm tra security.txt tại /.well-known/security.txt hoặc /security.txt
      3. Tìm HackerOne / bug bounty program của dự án
      4. Liên hệ maintainer qua email trực tiếp

    Chỉ tạo public PR nếu KHÔNG có kênh nào khác và đã đủ 90 ngày deadline.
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
# Kiểm tra SECURITY.md trước
/usr/bin/gh api repos/$OWNER/$REPO/contents/SECURITY.md --jq '.download_url' 2>/dev/null \
  | xargs curl -s 2>/dev/null | head -20

# Fallback: public PR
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
  --title "Fix <vuln type> in <component> (<CWE-ID>)" \
  --body "$(cat <<'EOF'
## Security Fix — <Vulnerability Class> (<CWE-ID>)

### Summary
<2-3 sentences — vulnerability location and trigger>

### Root Cause
<Why the code is vulnerable>

**Vulnerable code:**
\`\`\`
<snippet>
\`\`\`

### Fix
<Why the fix works>

\`\`\`
<fixed snippet>
\`\`\`

### Impact
- **Type**: <CWE-ID — name>
- **Auth required**: Yes/No
- **Consequence**: <what attacker gains>

### Verification
Dynamically confirmed on v<version> — <one sentence proof>
EOF
)"
```

### 4.6 — Record advisory/PR URL

Ghi URL vào `CVE-draft.md` và cập nhật `findings.json`:

```bash
# Chỉ ghi khi đã có GHSA thật. Đang trong hàng đợi (rate limit) hoặc gửi lỗi → chỉ ghi dòng timeline, không
# đụng tới findings.json (không có DISCLOSED / advisory_url giả kiểu "null").
case "$ADVISORY_URL" in
  https://github.com/*/security/advisories/GHSA-*|https://github.com/*/pull/*) export ADVISORY_URL ;;
  *) echo "| $(date +%Y-%m-%d) | $VULN_ID chưa gửi được (rate limit/lỗi) — xem report/pvr-queue/ |" >> $TARGET/report/CVE-draft.md
     echo "⏭  $VULN_ID chưa có advisory — không cập nhật findings.json"; exit 0 ;;
esac

# Ghi vào CVE-draft.md
echo "| $(date +%Y-%m-%d) | Advisory submitted: $ADVISORY_URL |" \
  >> $TARGET/report/CVE-draft.md

# Cập nhật findings.json — đánh dấu DISCLOSED + lưu URL
python3 << 'PYEOF'
import json, os
from pathlib import Path

VULN_ID      = "VULN-001"          # thay bằng ID thực tế
ADVISORY_URL = os.environ.get("ADVISORY_URL", "")
FIX_BRANCH   = "fix/<branch-name>" # thay bằng branch thực tế
if not ADVISORY_URL.startswith("https://github.com/"):
    raise SystemExit(f"Không có advisory URL hợp lệ cho {VULN_ID} ({ADVISORY_URL!r}) — không ghi DISCLOSED")

findings_file = Path("$TARGET/findings/findings.json")
if findings_file.exists():
    data = json.loads(findings_file.read_text())
    for entry in data["findings"]:
        if entry["id"] == VULN_ID:
            entry["status"] = "DISCLOSED"
            entry["advisory_url"] = ADVISORY_URL
            entry["fix_branch"] = FIX_BRANCH
            break
    else:
        print(f"WARNING: {VULN_ID} not found in findings.json")
    findings_file.write_text(json.dumps(data, indent=2))
    print(f"{VULN_ID}: status = DISCLOSED, advisory_url = {ADVISORY_URL}")
PYEOF
```

---

## Final Summary Output

After all phases complete, print:

```
═══════════════════════════════════════════
  CVE Research Pipeline — <project> <version>
═══════════════════════════════════════════

PHASE 1 — Static Scan
  Catalog          : N endpoints (noir) / M sinks / K sources
  Candidates found : N findings to confirm

PHASE 1.5 — Coverage Matrix
  Matrix           : $TARGET/findings/coverage_matrix.tsv
  Status           : [N endpoints × 14 categories — all cells filled ✓ / X cells PENDING ⚠️]

PHASE 2 — Lab
  URL              : http://localhost:8080
  Stack            : [PHP X / DB X / Nginx]
  Version          : v<LATEST_VER> (verified via docker inspect)

PHASE 3 — Dynamic Confirmation
  CONFIRMED        : [VULN-001, VULN-002, ...]
  Not reproduced   : [VULN-003, ...]

PHASE 3.5 — Attack Chain Analysis
  Chains found     : [CHAIN-001 — XSS→admin session / none]
  Unauth→admin     : [YES: VULN-001 / NO]

PHASE 4 — Disclosure
  [VULN-001] Advisory (private) → https://github.com/<owner>/<repo>/security/advisories/GHSA-XXXX
  [VULN-002] Advisory (private) → https://github.com/<owner>/<repo>/security/advisories/GHSA-XXXX
  [CHAIN-001] Advisory (private, Critical) → https://github.com/<owner>/<repo>/security/advisories/GHSA-XXXX
  [VULN-003] ⚠️  Public PR (fallback) → https://github.com/<owner>/<repo>/pull/XXXX
  [VULN-004] ⏳ Hàng đợi (rate limit) → gửi lại sau <not_before UTC> — report/pvr-queue/VULN-004.<owner>.<repo>.json

Next steps:
  □ Chờ maintainer acknowledge advisory (thường 1-5 ngày)
  □ Nếu được mời vào private fork → push fix branch
  □ Set 90-day disclosure deadline từ ngày gửi advisory
  □ Request CVE ID từ advisory sau khi vendor acknowledge
    (GitHub → advisory page → "Request CVE ID")
═══════════════════════════════════════════
```

---

## Notes
- Chỉ disclose **dynamically confirmed** findings — không gửi static candidates chưa verify
- Apply minimal fixes — không refactor code xung quanh trong security fix
- Nếu finding không confirm được, document lý do và giữ status "Unconfirmed" trong findings/
- **Luôn ưu tiên Private Advisory** — public PR lộ vuln details cho toàn bộ internet trước khi vendor patch
- Fallback sang public PR chỉ khi: repo không hỗ trợ private reporting VÀ không có kênh nào khác VÀ đã quá 90 ngày deadline
  ("không hỗ trợ" = `check-pvr` in ra `false`. Rate limit, lỗi gửi, hay không hỏi được GitHub KHÔNG BAO GIỜ là lý do fallback)
- Không bao giờ public disclose trước khi vendor xác nhận fix đã merge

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
