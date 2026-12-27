# Vuln Tracker

Dashboard, REST API và MCP server cho các target nghiên cứu lỗ hổng được tạo bởi các skill `vuln-*` của Claude Code (`/vuln-full`, `/vuln-scan`, `/vuln-lab`, `/vuln-report`, `/vuln-pr`, `/vuln-email`).

**Các file trong target là nguồn dữ liệu duy nhất.** Dashboard đọc thẳng từ `findings/`, `report/`, `catalog/` mỗi lần tải trang. Khi bạn sửa trạng thái trên web, qua API hay qua MCP, thay đổi được ghi ngược vào chính `findings/findings.json` (và dòng Status trong file `.md`), nên `/vuln-status` và các skill khác thấy ngay. Không cần đồng bộ.

SQLite (trong `~/.local/share/vuln-tracker/`) chỉ giữ những gì không thuộc về target: token, ghi chú, lịch sử thay đổi.

Từ web có thể chạy các skill an toàn (runner) và soạn, duyệt, submit advisory (xem mục **Runner** và **Advisory**).

## Chạy

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m vuln_tracker                      # mặc định: $VULN_TARGETS (thư mục target chung với các skill vuln-*)
.venv/bin/python -m vuln_tracker --root ~/Desktop/cve-research/targets --root ~/other/target
```

Mở http://127.0.0.1:8800.

Tùy chọn:

| Tùy chọn | Mặc định | Ý nghĩa |
|---|---|---|
| `--root DIR` (lặp lại được) | `$VULN_TRACKER_ROOTS` (ngăn cách bằng `:`); nếu không có thì `$VULN_TARGETS`; nếu không có nữa thì các thư mục có thật trong `~/Desktop/cve-research/targets`, `~/cve-research/targets` | Một thư mục chứa nhiều target, hoặc chính một target. Hai đường dẫn cùng trỏ một chỗ (symlink) chỉ hiện target một lần |
| `--host` | `127.0.0.1` | Server từ chối địa chỉ không phải loopback, trừ khi có `--allow-remote` |
| `--port` | `8800` | |
| `--data-dir` | `$VULN_TRACKER_DATA` hoặc `~/.local/share/vuln-tracker` | Token, ghi chú, lịch sử (thư mục `700`, file DB `600`) |

Muốn xem thử mà chưa có target thật:

```bash
.venv/bin/python -m tests.demo_data /tmp/demo-targets
.venv/bin/python -m vuln_tracker --root /tmp/demo-targets
```

## Dữ liệu đọc từ đâu

Một **target** là thư mục có `findings/`. Đây cũng là workspace mà `/vuln-full` tạo trong repo đã clone.

| Nguồn | Dùng để |
|---|---|
| `findings/findings.json` | Danh sách findings và tất cả các trường (severity, CWE, CVSS, advisory_url, cve_id, các mốc ngày…). Hiểu cả tên trường `cvss`, `cwe`, và `file` khi nó chứa tên file `.md` |
| `findings/VULN-*.md`, `CHAIN-*.md` | Trang chi tiết của từng finding. Các trường trống trong JSON (severity, CWE, CVSS, vị trí) được lấy từ `.md`, đọc được cả định dạng `## Status` lẫn `**Status**: …` cũ. Nếu target không có `findings.json`, findings được dựng lại hoàn toàn từ các file `.md` |
| `report/disclosure-log.md` | Kênh disclosure (`/vuln-email` chỉ ghi vào đây, không cập nhật `findings.json`). Dòng `Test` bị bỏ qua |
| `report/*.md` | Danh sách report. Link GHSA trong report đặt tên theo ID (vd. `CVE-draft-VULN-001.md`) được gắn làm `advisory_url` của finding đó |
| `catalog/`, các file khác trong `findings/` | Liệt kê catalog và output của scanner (semgrep, codeql…) |
| `.git/` | URL repo (đã bỏ thông tin đăng nhập), branch, commit. Đọc file trực tiếp, không gọi lệnh `git` |

### Vòng đời thống nhất

Dashboard gộp `status`, `status_verify_vuln`, các mốc ngày và disclosure log thành một trạng thái duy nhất:

`Candidate` → `Verified` / `Not reproducible` → `Reported` → `Acknowledged` (có `vendor_ack_date`) → `Fixed` (có `fix_released_date`) → `CVE assigned` (có `cve_id`)

Một finding được tính là **Reported** khi có `status = DISCLOSED`, hoặc có `advisory_url`, hoặc có dòng `Sent` trong `disclosure-log.md`.

**Hạn public**: lấy `disclosure_deadline`. Nếu trống thì tính bằng `vendor_ack_date + 90 ngày`, khi đó giao diện đánh dấu `*`. Hạn còn ≤ 14 ngày hiện màu cam, quá hạn hiện màu đỏ. Finding đã `Fixed` hoặc đã có CVE thì không còn tính hạn.

**Cảnh báo dữ liệu**: dashboard báo các chỗ lệch nhau, gồm:
- file `.md` không có entry trong `findings.json`, hoặc ngược lại;
- `## Status` trong `.md` khác `status` trong JSON;
- đã gửi email nhưng JSON chưa ghi `DISCLOSED`;
- link GHSA có trong `report/` nhưng chưa gắn vào finding nào.

**Giai đoạn và việc tiếp theo**: dùng cùng quy tắc với `/vuln-status`, áp lên vòng đời thống nhất ở trên.

## Runner: chạy skill từ web

Trang project có nút `/vuln-status`, `/vuln-report`, và ở mỗi dòng finding đã VERIFIED có nút "Submit advisory" (mở trang advisory) và "Tạo nhánh fix"; trang finding có `/vuln-lab <ID>`, "Tạo nhánh fix" và "Soạn bản nháp advisory". Mỗi nút tạo một **job** chạy `claude -p`; diễn biến hiện trực tiếp ở `/jobs/<id>` và có thể dừng giữa chừng. Job chạy lần lượt từng cái một.

| Job | Lệnh | Công cụ được phép | Chạy ở |
|---|---|---|---|
| `/vuln-status` | `/vuln-status <target>` | Bash, Read, Glob, Grep | container, target chỉ đọc |
| `/vuln-report` | `/vuln-report <target>` | Bash, Read, Write, Edit, Glob, Grep | container, target đọc-ghi |
| Soạn bản nháp advisory | prompt cố định, trả JSON theo schema | **chỉ** Read, Glob, Grep | container, target chỉ đọc |
| Tạo nhánh fix | prompt cố định, trả JSON theo schema | Read, Write, Edit, Glob, Grep (**không** Bash) | container, target chỉ đọc, chỉ ghi được bản checkout của nhánh fix |
| `/vuln-lab` | `/vuln-lab <target> <ID>` | Bash, Read, Write, Edit, Glob, Grep | **tắt**, trừ khi có `--lab-on-host` (khi đó chạy trên máy, không cô lập) |

**Không bao giờ chạy** `/vuln-pr`, `/vuln-email`, `/vuln-full` từ web vì chúng tự gửi ra ngoài. Phần `/vuln-pr` làm ở máy (nhánh fix) là job "Tạo nhánh fix"; phần gửi đi là trang advisory, có bước duyệt.

### Nhánh fix

Job "Tạo nhánh fix" làm bước 3 → 5 của `/vuln-pr` (tạo nhánh, sửa, commit) mà không push:

1. Chỉ cho finding có `status_verify_vuln = VERIFIED`, chưa có `fix_branch`, và target là một bản clone git. Tên nhánh cố định: `fix/<id>-<tên file finding>`, ví dụ `fix/vuln-002-sqli-report-search`; nếu nhánh đã có thì từ chối.
2. Tracker tạo nhánh từ `HEAD` của target bằng `git worktree`, đặt ở `<data-dir>/worktrees/<target>/<ID>`. Bản checkout của bạn (nhánh đang đứng, file, `findings/`, `report/`) không bị đụng tới.
3. Claude sửa code trong worktree đó. Job không có Bash nên không chạy được git; trong container, target được mount chỉ đọc và chỉ worktree ghi được.
4. Tracker commit trên máy bằng danh tính git của bạn, message do Claude trả về, thêm `Co-Authored-By: $VULN_COAUTHOR` nếu biến này có. git chạy với hooks, fsmonitor và mọi giao thức mạng bị tắt, và chỉ định rõ `--git-dir`/`--work-tree` (không tin file `.git` trong worktree, vì job ghi được vào đó).
5. Ghi `fix_branch` vào `findings.json`, xóa worktree. Job lỗi hoặc Claude không sửa được thì nhánh bị xóa, không để lại gì.

Xem diff ở `/p/<target>/f/<ID>/fix`. Tracker không bao giờ push nhánh; muốn gửi bản vá cho maintainer (ví dụ vào private fork của advisory) thì tự push sau khi đọc diff. Khi submit advisory, tên nhánh được ghi kèm vào hàng đợi và `findings.json`.

### Cô lập bằng container (mặc định)

Lần đầu, tạo image (Debian slim + python3, git, curl, jq, ripgrep; không có `gh`, `msmtp`, `ssh`, `docker`):

```bash
.venv/bin/python -m vuln_tracker build-image
```

Mỗi job chạy trong một container riêng `vt-job-<id>`, bị xóa khi job xong hoặc bị dừng:

- **Chỉ có**: thư mục target (chỉ đọc, trừ `/vuln-report`), file `claude` native của máy và `~/.claude/commands` (cả hai chỉ đọc), và **một** thông tin xác thực Claude.
- **Không có**: biến môi trường của máy (`GITHUB_TOKEN`…), D-Bus/keyring, `~/.config/gh`, `~/.ssh`, `~/.msmtprc`, Docker socket, hay bất kỳ phần nào khác của filesystem.
- Root filesystem chỉ đọc, bỏ mọi capability, `no-new-privileges`, giới hạn RAM/CPU/số tiến trình (`--job-memory`, `--job-cpus`), chạy bằng UID/GID của bạn nên file ghi ra thuộc về bạn.
- **Xác thực Claude**, theo thứ tự ưu tiên: `--claude-token-file` (token dài hạn từ `claude setup-token`, nên dùng cho job dài); biến `CLAUDE_CODE_OAUTH_TOKEN`/`ANTHROPIC_API_KEY` của tracker; nếu không có thì **chỉ access token hiện tại** trong `~/.claude/.credentials.json`. Refresh token và các secret MCP/plugin trong file đó không bao giờ vào container. Token đi qua biến môi trường của tiến trình `docker`, không nằm trong dòng lệnh. Access token còn dưới 15 phút thì job bị từ chối kèm hướng dẫn; job chạy lâu hơn thời hạn token sẽ lỗi giữa chừng, nên dùng `--claude-token-file`.
- **Còn lại**: container vẫn ra được Internet vì Claude cần gọi API. Một job bị dẫn dắt có chủ ý vẫn có thể gửi dữ liệu nó đọc được (nội dung target) ra ngoài; nhưng nó không có thông tin đăng nhập nào để hành động thay bạn trên GitHub hay qua email.

`/vuln-lab` cần Docker của máy để dựng lab (`docker compose`, `docker exec`). Đưa Docker socket vào container thì container có quyền tương đương root trên máy, nên không cô lập được: mặc định job này tắt. Chạy tracker với `--lab-on-host` để cho phép, khi đó job chạy trên máy với các lớp chặn bên dưới.

### Lớp chặn chung (cả container và trên máy)

- `--strict-mcp-config`: không có MCP server/connector nào (Gmail, Drive…).
- `--permission-mode dontAsk` + danh sách công cụ cố định; luật chặn `gh`, `msmtp`, `sendmail`, `git push`.
- Job được đặt sẵn `VULN_TARGETS` là thư mục chứa target (trong container, target được mount đúng đường dẫn gốc), nên skill tìm thấy target theo tên như khi chạy trên máy. System prompt nhắc lại target nằm ở đâu và cấm mọi thao tác gửi ra ngoài.
- Khi chạy trên máy (`/vuln-lab` với `--lab-on-host`, hoặc `--job-isolation host`): môi trường bị gỡ `GITHUB_TOKEN`/`GH_TOKEN`, `gh` trỏ vào thư mục cấu hình rỗng, không có D-Bus session bus (nên không đọc được keyring), git không có credential helper, `GIT_SSH_COMMAND=false`. Các lớp này chặn việc **vô tình** dùng token, không phải ranh giới bảo mật trước một tiến trình cố ý vượt rào, vì job chạy bằng chính user của bạn.

Tùy chọn khác: `--model`, `--max-budget-usd` (trần chi phí mỗi job), `--job-timeout` (giây), `--job-image`, `--claude-bin`, `--docker-bin`. Log của job nằm trong `<data-dir>/jobs/`.

## Advisory: soạn, duyệt, submit

Trang `/p/<target>/f/<ID>/advisory`:

1. **Soạn**: bấm "Để Claude soạn bản nháp" (job chỉ đọc file), hoặc tự viết. Bản nháp lưu ở `report/<ID>-advisory-draft.json`.
2. **Đọc và sửa**: summary, severity hoặc vector CVSS, CWE, ecosystem/package, phiên bản bị ảnh hưởng, mô tả markdown.
3. **Xem trước**: đúng nội dung và payload JSON sẽ gửi.
4. **Submit**: chọn repo đích, đánh dấu đã đọc, gõ lại tên repo. Tracker gửi **đúng bản đã duyệt** bằng `gh api`; không có model nào tham gia bước này.

Rào chắn khi submit:

- Repo đích phải nằm trong `--submit-repo` (lặp lại được). Không có `--submit-repo` thì submit tắt.
- Repo đích **khác** repo của target ⇒ **submit thử**: summary có `[TEST]`, mô tả có banner TEST, `findings.json` không đổi; kết quả chỉ lưu trong tracker.
- Repo đích **là** repo của target ⇒ submit thật: sau khi thành công, finding được đặt `DISCLOSED` và `advisory_url`, và một dòng được thêm vào mục "Disclosure Timeline" của CVE draft (`report/<ID>-CVE-draft.md`, `report/CVE-draft-<ID>.md` hoặc `report/CVE-draft.md`, file nào có trước; không có file nào thì bỏ qua). Báo cáo bị rate limit khi submit cũng được ghi một dòng "chưa gửi được".
- Mỗi finding chỉ submit một lần cho mỗi repo.
- `draft` tạo draft advisory riêng tư trên repo (cần quyền admin, hợp với repo của chính bạn); `report` gửi private vulnerability report (cần repo bật PVR, đây là đường của người báo cáo bên ngoài).
- Với `report`, ngay trước mỗi lần gửi (kể cả gửi lại từ hàng đợi), tracker hỏi GitHub repo đích có bật PVR không. PVR tắt, hoặc không hỏi được GitHub, thì không gửi gì và báo lỗi. Không bao giờ chuyển sang pull request công khai như phương án dự phòng của `/vuln-pr`, vì PR công khai làm lộ lỗ hổng; khi đó dùng kênh trong `SECURITY.md` của repo (ví dụ `/vuln-email`).
- `--submit-account LOGIN` chọn tài khoản GitHub để submit, mặc định `$VULN_GH_ACCOUNT`; bắt buộc khi có `--submit-repo` (không tự dùng tài khoản đang đăng nhập trong `gh`). Token lấy từ keyring của `gh` (`gh auth token --user LOGIN`), nếu không có thì từ `GITHUB_TOKEN`; trước khi gửi, GitHub phải xác nhận token đúng là của `LOGIN`, nếu không thì dừng (không tự chuyển tài khoản).
- Lưu ý: cách `draft` cần quyền admin trên repo đích. Nếu tài khoản submit không phải admin của repo đích thì muốn submit thử lên repo đó bằng tài khoản này phải dùng cách `report` (repo cần bật PVR), hoặc chạy với `--submit-account iaohkut`.

Ví dụ chạy với repo test:

```bash
.venv/bin/python -m vuln_tracker --submit-repo iaohkut/TrackingAdvisories --submit-account iaohkut --max-budget-usd 3
```

### Hàng đợi khi GitHub rate limit báo cáo PVR

Từ 01/10/2026 GitHub giới hạn báo cáo mới qua Private Vulnerability Reporting: mỗi tài khoản 25 báo cáo/24 giờ trên mọi repo và 5 báo cáo/24 giờ vào cùng một repo; mỗi repo mặc định nhận tối đa 10 báo cáo/24 giờ từ tất cả người báo cáo cộng lại ([tài liệu](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)).

Báo cáo bị chặn **không** được tạo trên GitHub. Tracker và các skill `/vuln-pr`, `/vuln-full` khi đó lưu nguyên payload đã duyệt vào hàng đợi trên đĩa, cạnh dữ liệu của target:

```
<target>/report/pvr-queue/<FINDING_ID>.<owner>.<repo>.json
```

| Kết quả gửi | Ý nghĩa | Tiếp theo |
|---|---|---|
| `sent` | GitHub trả về GHSA | Bỏ khỏi hàng đợi; gửi thật thì findings.json → DISCLOSED |
| `rate_limited` | Bị rate limit, không có gì được tạo | Chờ 24 giờ (rate limit API thường: 1 giờ), rồi gửi lại |
| `deferred` | Không gửi: repo vừa bị rate limit ở finding khác | Chờ như trên, không tốn request |
| `rejected` | Lỗi 4xx khác, không có gì được tạo | Sửa nguyên nhân rồi gửi lại tay |
| `unknown` | Timeout, 5xx, không có ghsa_id: **GitHub có thể đã tạo** | Không bao giờ tự gửi lại; xem trên GitHub trước |

- Tracker tự gửi lại các mục đã tới giờ (kiểm tra mỗi phút), mỗi repo một báo cáo mỗi lượt, severity cao trước. Chỉ gửi tới repo trong `--submit-repo`, chỉ bằng đúng tài khoản đã xếp hàng, đúng chế độ thật/thử như lúc xếp hàng. Tắt bằng `--no-queue-autosend`.
- Trang project và trang chủ hiện hàng đợi; trang advisory của finding có nút "Gửi lại ngay" và "Xóa khỏi hàng đợi". Mục `unknown` phải đánh dấu "đã xem trên GitHub: báo cáo chưa được tạo" mới gửi lại được.
- Không gửi trùng: từ chối khi finding đã có `advisory_url`, đã submit thành công tới repo đó, hoặc đang nằm trong hàng đợi.
- Skill và tracker dùng chung một module, [vuln_tracker/pvr_queue.py](vuln_tracker/pvr_queue.py), chỉ cần thư viện chuẩn. Skill gọi qua dòng lệnh (đường dẫn đổi được bằng `$VULN_PVR_QUEUE`):

```bash
python3 -I vuln_tracker/pvr_queue.py check-pvr owner/repo        # true/false; mã 2 nếu không hỏi được GitHub
python3 -I vuln_tracker/pvr_queue.py submit --target T --id VULN-001 --repo owner/repo --payload p.json
python3 -I vuln_tracker/pvr_queue.py retry  --target T --id VULN-001 --repo owner/repo [--checked-not-created]
python3 -I vuln_tracker/pvr_queue.py list   --target T
python3 -I vuln_tracker/pvr_queue.py withdraw --target T --id VULN-001 --reason "email tới security@…"
python3 -I vuln_tracker/pvr_queue.py restore  --target T --id VULN-001
# mã thoát: 0 đã gửi · 1 từ chối trước khi gửi · 2 không kiểm tra được PVR · 3 đang chờ trong hàng đợi · 4 thất bại
```

- Một finding chỉ báo qua một kênh. Finding đã gửi thật qua email (dòng "Sent" trong `report/disclosure-log.md`, do `/vuln-email` ghi) thì không được gửi thêm qua GitHub: tracker không tự gửi, form submit và `pvr_queue.py` từ chối trừ khi xác nhận vendor yêu cầu (ô xác nhận trên web, `--allow-other-channel` ở dòng lệnh). Ngược lại, `/vuln-email` rút báo cáo của finding khỏi hàng đợi (`pvr_queue.py withdraw`, sang `report/pvr-queue/withdrawn/`) trước khi gửi email thật, và trả lại (`restore`) nếu email không gửi được. Finding có lần gửi PVR "không rõ kết quả" thì `/vuln-email` dừng cho tới khi bạn kiểm tra GitHub.
- Đừng đổi sang tài khoản GitHub khác để gửi tiếp: dùng nhiều tài khoản để né giới hạn vi phạm điều khoản của GitHub. Cách hợp lệ để không bị giới hạn là xin maintainer thêm bạn vào danh sách trusted reporter của repo.

## Dùng từ Claude Code (MCP)

```bash
# 1. Tạo token (chỉ hiện một lần). read: xem; write: xem và sửa
.venv/bin/python -m vuln_tracker token create laptop-cli --scope write
export VULN_TRACKER_TOKEN=vt_...            # nên để trong ~/.zshrc hoặc trình quản lý secret

# 2. Đăng ký với Claude Code
claude mcp add --transport http vuln-tracker http://127.0.0.1:8800/mcp \
  --header "Authorization: Bearer $VULN_TRACKER_TOKEN"
```

Quản lý token: `token list`, `token revoke <tên>`.

| Tool | Quyền | Việc |
|---|---|---|
| `list_projects` | read | Mọi target: giai đoạn, việc tiếp theo, số finding theo severity và trạng thái, hạn gần nhất |
| `get_project` | read | Một target: mọi finding, disclosure log, report, cảnh báo, và `etag` của findings.json |
| `get_finding` | read | Một finding: các trường, nội dung `.md`, ghi chú, lịch sử, report liên quan, `etag` |
| `list_deadlines` | read | Các hạn public trong N ngày tới (kể cả đã quá hạn) |
| `update_finding` | write | Sửa trường của một finding trong findings.json |
| `add_note` | write | Thêm ghi chú (lưu trong tracker, không ghi vào target) |
| `put_report` | write | Ghi file `.md` vào `report/` (không ghi đè nếu không có `overwrite=true`) |
| `init_index` | write | Tạo findings.json cho target cũ chỉ có file `.md` |

Ví dụ câu lệnh trong Claude Code: *"Finding nào sắp tới hạn disclosure?"*, *"Đánh dấu VULN-003 của demo-ledger là DISCLOSED, advisory là https://…"*.

## Sửa trạng thái

Có ba cách: form trên trang finding, `update_finding` qua MCP, hoặc `PATCH` qua REST API. Cả ba dùng chung một đường ghi:

- **Trường được sửa**: `status`, `status_verify_vuln`, `severity`, `advisory_url`, `cve_id`, `vendor_ack_date`, `fix_released_date`, `disclosure_deadline`, `fix_branch`, `affected_versions`. Giá trị được kiểm tra (enum, ngày `YYYY-MM-DD`, URL `https://`, `CVE-YYYY-NNNN`…). Giá trị rỗng hoặc `null` nghĩa là xóa trường đó.
- **Giữ cặp trạng thái mà gate của skill yêu cầu**: đặt `status` thành `CONFIRMED`/`DISCLOSED` khi đang `NOT_VERIFIED` thì `status_verify_vuln` tự thành `VERIFIED`. Điền `vendor_ack_date` khi hạn đang trống thì `disclosure_deadline` = +90 ngày. Đổi `status` cũng sửa dòng Status trong file `.md` (cả hai định dạng).
- **An toàn khi skill cũng đang ghi**: mỗi lần ghi giữ khóa riêng cho target, đọc lại findings.json ngay trong khóa và chỉ đổi đúng các trường được yêu cầu của đúng một finding. Nếu bạn truyền `etag` đã đọc (form trên web luôn truyền) mà file đã bị đổi từ lúc đó, thao tác ghi bị từ chối (409) thay vì ghi đè. File được thay bằng cách ghi ra file tạm rồi đổi tên, giữ nguyên định dạng JSON (thụt 2, escape ASCII nếu file vốn toàn ASCII, dòng trống cuối file).
- **Target cũ không có findings.json** (vd. chỉ có `VULN-*.md`): bấm "Tạo findings.json" ở trang project, hoặc gọi `init_index`. Các file `.md` không bị đổi.

Mọi thay đổi được ghi vào lịch sử (ai, lúc nào, giá trị cũ → mới) và hiện trên trang finding, trang project.

## REST API

Mọi endpoint `/api` cần header `Authorization: Bearer <token>`.

| Method | Đường dẫn | Quyền |
|---|---|---|
| `GET` | `/api/projects` | read |
| `GET` | `/api/projects/{slug}` (có `etag`) | read |
| `GET` | `/api/projects/{slug}/findings/{id}` (có `etag`, `notes`, `history`) | read |
| `GET` | `/api/projects/{slug}/events` | read |
| `PATCH` | `/api/projects/{slug}/findings/{id}` body `{"changes": {...}, "expected_etag"?: "...", "note"?: "..."}` (hoặc header `If-Match`) | write |
| `POST` | `/api/projects/{slug}/findings/{id}/notes` body `{"text": "..."}` | write |
| `PUT` | `/api/projects/{slug}/reports/{file}.md` body `{"content": "...", "overwrite"?: false}` | write |
| `POST` | `/api/projects/{slug}/init-index` | write |

Lỗi trả về `{"error": "..."}`, với mã 400 (giá trị sai), 401/403 (token), 404, 409 (xung đột, kèm `current_etag`).

## Bảo mật

Dashboard chứa chi tiết các lỗ hổng chưa công bố. **Giao diện web chưa có đăng nhập**, nên chỉ nên chạy trên localhost. Các lớp bảo vệ hiện có:

- Mặc định chỉ nghe trên `127.0.0.1`. Kiểm tra header `Host` để chặn DNS rebinding (cả trang web lẫn `/mcp`).
- API và MCP cần bearer token. Token là chuỗi ngẫu nhiên 256 bit, chỉ lưu dạng hash SHA-256, có thể thu hồi, và chia quyền `read`/`write`. Mỗi tool MCP tự kiểm tra lại quyền nó cần.
- Form trên web chống CSRF bằng hai lớp: kiểm tra `Origin` (hoặc `Referer`) phải trùng với chính dashboard, và token double-submit (cookie `SameSite=Strict`, `HttpOnly`).
- Markdown được render với HTML thô bị escape, và link `javascript:` bị chặn. File finding thường chứa sẵn payload XSS, nên điều này là bắt buộc.
- CSP `default-src 'none'`, không có JavaScript.
- Trình xem file chỉ mở được file thường nằm trong `findings/`, `report/`, `catalog/`. Symlink trỏ ra ngoài bị từ chối. Mỗi file chỉ hiển thị tối đa 2 MB.
- Thông tin đăng nhập trong URL remote của git (`https://user:token@…`) không bao giờ được hiển thị.
- `put_report` chỉ nhận tên file `.md` không có thư mục, không ghi qua symlink, không ghi đè `disclosure-log.md`.

## Test

```bash
.venv/bin/python -m pytest -q
```
