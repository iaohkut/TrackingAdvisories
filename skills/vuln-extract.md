# Skill: vuln-extract — Extract & Decompile JVM/Binary Artifacts

## Purpose
Extract source code từ binary artifacts (Docker images, JAR/WAR files, ZIP installers)
trước khi static analysis. Dùng khi target không có source code.

Decompilation chain: Vineflower → CFR → jadx (thử theo thứ tự, lấy kết quả tốt nhất).

## Usage
```
/vuln-extract --docker-image <image>:<tag> [--out <workspace>]     # mặc định --out: $VULN_TARGETS/<tên>
/vuln-extract --installer <path/to/app.zip|tar.gz> --out <workspace>
/vuln-extract --jar <path/to/app.jar> --out <workspace>
```

**Examples:**
```
/vuln-extract --docker-image jetbrains/youtrack:2026.1    # → $VULN_TARGETS/youtrack
/vuln-extract --docker-image jenkins/jenkins:2.504.1      --out $VULN_TARGETS/jenkins
/vuln-extract --installer ~/downloads/confluence.tar.gz   --out $VULN_TARGETS/confluence
/vuln-extract --jar ~/downloads/app-core.jar              --out $VULN_TARGETS/myapp
```

## Steps to Execute

### Step 0 — Set Variables
```bash
# Parse input từ arguments
INPUT_MODE=""    # docker-image | installer | jar
INPUT_VALUE=""   # giá trị sau --docker-image / --installer / --jar
OUT_DIR=""       # giá trị sau --out (không bắt buộc)

# Ví dụ với --docker-image:
INPUT_MODE="docker-image"
INPUT_VALUE="jetbrains/youtrack:2026.1"
OUT_DIR=""

# Không có --out → $VULN_TARGETS/<tên lấy từ input>, ví dụ jetbrains/youtrack:2026.1 → youtrack,
# confluence.tar.gz → confluence, app-core.jar → app-core
BASE="${VULN_TARGETS:-$HOME/Desktop/cve-research/targets}"   # thư mục chứa các target, chung cho mọi skill vuln-*
if [ -z "$OUT_DIR" ]; then
    NAME=$(basename "$INPUT_VALUE"); NAME=${NAME%%:*}
    for ext in .tar.gz .tgz .zip .tar .jar .war .ear; do NAME=${NAME%"$ext"}; done
    OUT_DIR="$BASE/$NAME"
fi

mkdir -p $OUT_DIR/{findings,report,catalog}
PROJECT=$(basename $OUT_DIR)

echo "Mode    : $INPUT_MODE"
echo "Input   : $INPUT_VALUE"
echo "Workspace: $OUT_DIR"
```

### Step 1 — Dùng extract_artifact.py nếu có (từ pentest toolkit)

```bash
EXTRACT_SCRIPT=~/cve-research/pentest/scripts/extract_artifact.py

if [ -f "$EXTRACT_SCRIPT" ]; then
    echo "Using extract_artifact.py from pentest toolkit..."

    case $INPUT_MODE in
    docker-image)
        python3 "$EXTRACT_SCRIPT" --docker-image "$INPUT_VALUE" --out "$OUT_DIR"
        ;;
    installer)
        python3 "$EXTRACT_SCRIPT" --installer "$INPUT_VALUE" --out "$OUT_DIR"
        ;;
    jar)
        python3 "$EXTRACT_SCRIPT" --src-dir "$(dirname $INPUT_VALUE)" --out "$OUT_DIR"
        ;;
    esac

    # Verify completeness marker
    if [ -f "$OUT_DIR/READY" ]; then
        echo "✅ Decompilation complete (READY marker present)"
        DECOMPILED_DIR=$(cat "$OUT_DIR/READY" | grep decompiled | cut -d= -f2 2>/dev/null || echo "$OUT_DIR/decompiled")
    else
        echo "⚠️  READY marker not found — verify manually"
        DECOMPILED_DIR="$OUT_DIR/decompiled"
    fi
else
    echo "extract_artifact.py not found — using manual approach"
    # Continue with Step 2 below
fi
```

---

### Step 2 — Manual: Pull / Prepare Artifact

*Bỏ qua nếu đã dùng extract_artifact.py ở Step 1.*

#### Docker Image
```bash
# Pull image (nếu chưa có local)
docker pull $INPUT_VALUE
echo "Image pulled: $INPUT_VALUE"

# Export toàn bộ filesystem của image
DOCKER_TAR=$OUT_DIR/docker-export.tar
docker save $INPUT_VALUE -o $DOCKER_TAR
echo "Exported: $DOCKER_TAR ($(du -sh $DOCKER_TAR | cut -f1))"

# Extract các layer
RAW_DIR=$OUT_DIR/raw
mkdir -p $RAW_DIR
cd $RAW_DIR && tar -xf $DOCKER_TAR 2>/dev/null
# Extract từng layer tar
find $RAW_DIR -name "layer.tar" | while read layer; do
    LAYER_DIR=$(dirname $layer)/extracted
    mkdir -p $LAYER_DIR
    tar -xf $layer -C $LAYER_DIR 2>/dev/null
done
echo "Layers extracted to: $RAW_DIR"
```

#### Installer / ZIP / TAR
```bash
RAW_DIR=$OUT_DIR/raw
mkdir -p $RAW_DIR
tar -xzf $INPUT_VALUE -C $RAW_DIR 2>/dev/null \
  || tar -xjf $INPUT_VALUE -C $RAW_DIR 2>/dev/null \
  || unzip -q $INPUT_VALUE -d $RAW_DIR 2>/dev/null
echo "Extracted to: $RAW_DIR"
```

---

### Step 3 — Find All JARs / WARs
```bash
find $OUT_DIR/raw -name "*.jar" -o -name "*.war" -o -name "*.ear" \
  2>/dev/null | sort > /tmp/jvm_files.txt
echo "JVM binaries found: $(wc -l < /tmp/jvm_files.txt)"
cat /tmp/jvm_files.txt | head -20

# SHA256 dedup — bỏ JAR trùng nhau (tránh decompile 2 lần)
sort -u /tmp/jvm_files.txt | while read jar; do
    sha256sum "$jar" 2>/dev/null
done | sort -k1 | awk '!seen[$1]++{print $2}' > /tmp/unique_jars.txt
echo "Unique JARs after dedup: $(wc -l < /tmp/unique_jars.txt)"
```

### Step 4 — Detect Available Decompiler
```bash
if java -jar ~/.local/share/vineflower/vineflower.jar --help >/dev/null 2>&1; then
    DECOMPILER="vineflower"
    DECOMP_CMD="java -jar ~/.local/share/vineflower/vineflower.jar"
elif command -v cfr >/dev/null 2>&1; then
    DECOMPILER="cfr"
elif command -v jadx >/dev/null 2>&1; then
    DECOMPILER="jadx"
else
    echo "❌ Không tìm thấy decompiler! Cài ít nhất một trong:"
    echo "   Vineflower: https://github.com/Vineflower/vineflower/releases"
    echo "   CFR       : https://github.com/leibnitz27/cfr/releases"
    echo "   jadx      : sudo apt install jadx"
    exit 1
fi
echo "Decompiler: $DECOMPILER"
```

### Step 5 — Decompile Từng JAR
```bash
DECOMPILED_DIR=$OUT_DIR/decompiled
mkdir -p $DECOMPILED_DIR

while read jar; do
    JAR_NAME=$(basename $jar .jar)
    OUT_SUBDIR=$DECOMPILED_DIR/$JAR_NAME
    mkdir -p $OUT_SUBDIR

    case $DECOMPILER in
    vineflower)
        java -jar ~/.local/share/vineflower/vineflower.jar \
          --folder-output "$OUT_SUBDIR" "$jar" 2>/dev/null \
          && echo "✓ $JAR_NAME" || echo "✗ $JAR_NAME (failed)"
        ;;
    cfr)
        cfr "$jar" --outputdir "$OUT_SUBDIR" 2>/dev/null \
          && echo "✓ $JAR_NAME" || echo "✗ $JAR_NAME (failed)"
        ;;
    jadx)
        jadx -d "$OUT_SUBDIR" "$jar" 2>/dev/null \
          && echo "✓ $JAR_NAME" || echo "✗ $JAR_NAME (failed)"
        ;;
    esac
done < /tmp/unique_jars.txt

JAVA_COUNT=$(find $DECOMPILED_DIR -name "*.java" | wc -l)
echo "Decompilation done: $JAVA_COUNT Java files at $DECOMPILED_DIR"
```

### Step 6 — Verify Coverage
```bash
# Đếm class files trong tất cả JARs
CLASS_COUNT=0
while read jar; do
    COUNT=$(jar -tf "$jar" 2>/dev/null | grep -c '\.class$')
    CLASS_COUNT=$((CLASS_COUNT + COUNT))
done < /tmp/unique_jars.txt

# Tính coverage %
if [ $CLASS_COUNT -gt 0 ]; then
    COVERAGE=$(echo "scale=1; $JAVA_COUNT * 100 / $CLASS_COUNT" | bc 2>/dev/null || echo "?")
    echo "Coverage: $JAVA_COUNT Java files / $CLASS_COUNT classes ($COVERAGE%)"

    if [ "$(echo "$COVERAGE < 80" | bc 2>/dev/null)" = "1" ]; then
        echo "⚠️  Coverage thấp (<80%) — thử decompiler khác"
        echo "   Vineflower thường cho kết quả tốt nhất với Spring Boot fat JARs"
    else
        echo "✅ Coverage đủ — sẵn sàng static analysis"
    fi
fi
```

### Step 6.G — Gate: Decompilation Completion Check

Chạy script này sau Step 6. Script sẽ `exit 1` nếu decompile thất bại hoặc kết quả không dùng được.

```bash
echo "╔══════════════════════════════════════════════════════╗"
echo "║   GATE — Decompilation Completion Check (vuln-extract)║"
echo "╚══════════════════════════════════════════════════════╝"

GATE_ERRORS=0
GATE_WARNINGS=0

# ── 1. DECOMPILED_DIR tồn tại và không rỗng ──────────────────
echo ""
echo "── 1. Output Directory ──"
if [ ! -d "$DECOMPILED_DIR" ]; then
    echo "  ❌  $DECOMPILED_DIR  not found"
    echo "      Decompilation may have failed entirely — check Step 5 output"
    GATE_ERRORS=$((GATE_ERRORS + 1))
elif [ -z "$(ls -A "$DECOMPILED_DIR" 2>/dev/null)" ]; then
    echo "  ❌  $DECOMPILED_DIR  exists but is EMPTY"
    echo "      No output produced — decompiler ran but wrote nothing"
    GATE_ERRORS=$((GATE_ERRORS + 1))
else
    SUBDIR_COUNT=$(ls "$DECOMPILED_DIR" | wc -l)
    echo "  ✅  $DECOMPILED_DIR  ($SUBDIR_COUNT subdirs)"
fi

# ── 2. JAVA_COUNT > 0 ────────────────────────────────────────
echo ""
echo "── 2. Java File Count ──"
JAVA_COUNT=$(find "$DECOMPILED_DIR" -name "*.java" 2>/dev/null | wc -l)
if [ "$JAVA_COUNT" -eq 0 ]; then
    echo "  ❌  0 .java files produced — decompilation failed entirely"
    echo "      Try: Vineflower first, then CFR, then jadx"
    echo "      If all fail: target may not be JVM-based — check Step 3 output"
    GATE_ERRORS=$((GATE_ERRORS + 1))
else
    echo "  ✅  $JAVA_COUNT .java files"
fi

# ── 3. Coverage thresholds ───────────────────────────────────
echo ""
echo "── 3. Coverage Check ──"
if [ -n "$CLASS_COUNT" ] && [ "$CLASS_COUNT" -gt 0 ] && [ "$JAVA_COUNT" -gt 0 ]; then
    COVERAGE_INT=$(echo "$JAVA_COUNT * 100 / $CLASS_COUNT" | bc 2>/dev/null || echo 0)
    echo "  $JAVA_COUNT Java / $CLASS_COUNT classes = ${COVERAGE_INT}%"

    if [ "$COVERAGE_INT" -lt 20 ]; then
        echo "  ❌  Coverage ${COVERAGE_INT}% < 20% — near-total decompilation failure"
        echo "      Try a different decompiler (Vineflower > CFR > jadx)"
        GATE_ERRORS=$((GATE_ERRORS + 1))
    elif [ "$COVERAGE_INT" -lt 80 ]; then
        echo "  ⚠️   Coverage ${COVERAGE_INT}% < 80% — partial decompilation"
        echo "      Analysis may miss classes. Consider trying another decompiler."
        GATE_WARNINGS=$((GATE_WARNINGS + 1))
    else
        echo "  ✅  Coverage ${COVERAGE_INT}% — sufficient for analysis"
    fi
elif [ "$JAVA_COUNT" -gt 0 ]; then
    echo "  ⚠️   CLASS_COUNT unavailable — coverage check skipped"
    echo "      Verify manually: jar -tf <file.jar> | grep -c '.class'"
    GATE_WARNINGS=$((GATE_WARNINGS + 1))
fi

# ── Final Verdict ─────────────────────────────────────────────
echo ""
echo "══════════════════════════════════════════════════════════"
if [ $GATE_WARNINGS -gt 0 ] && [ $GATE_ERRORS -eq 0 ]; then
    echo "⚠️  $GATE_WARNINGS warning(s) — non-blocking, review before scan"
fi

if [ $GATE_ERRORS -gt 0 ]; then
    echo "❌  GATE FAILED — $GATE_ERRORS blocker(s)"
    echo "    Resolve above then re-run decompilation before /vuln-scan"
    exit 1
else
    echo "✅  GATE PASSED — decompiled source ready at:"
    echo "    $DECOMPILED_DIR"
    echo ""
    echo "    Next step:"
    echo "    /vuln-scan $DECOMPILED_DIR java $PROJECT"
fi
```

### Step 7 — Final Summary
```
═══════════════════════════════════════════
  vuln-extract — <project>
═══════════════════════════════════════════

  Source   : <INPUT_VALUE>
  Decompiled: $DECOMPILED_DIR
  Java files: <JAVA_COUNT> / <CLASS_COUNT> classes (<COVERAGE>%)
  Decompiler: <DECOMPILER>

Next:
  /vuln-scan $DECOMPILED_DIR java <project-name>

Hoặc nếu muốn scan ngay từ đây:
  /vuln-full $DECOMPILED_DIR latest java <project-name>
═══════════════════════════════════════════
```

## Notes
- **Vineflower > CFR > jadx** về chất lượng decompile cho Spring Boot fat JARs
- SHA256 dedup quan trọng khi fat JAR chứa 200+ dependency JARs — tránh decompile trùng
- `extract_artifact.py` (pentest toolkit) tự động tune memory theo RAM: <4GB→384MB, 8-16GB→768MB, ≥16GB→1024MB
- Với Docker image lớn (>2GB), `docker save` cần đủ disk space (2× image size)
- Sau khi decompile, chạy `/vuln-scan` trên `decompiled/` với `language=java`
- Annotated source (nếu project có source release) luôn tốt hơn decompiled code
