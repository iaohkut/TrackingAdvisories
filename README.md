# TrackingAdvisories

[Tiếng Việt](#tiếng-việt) · [English](#english)

---

## Tiếng Việt

Repo gồm ba phần:

| Thư mục | Là gì |
|---|---|
| `/` (gốc repo) | **Bản fork của [script-server](https://github.com/bugy/script-server)**: giao diện web để chạy các script có sẵn (bash, Python, .bat…). Mỗi script được khai báo bằng một file JSON; server tự sinh form nhập tham số, chạy script và hiện output theo thời gian thực. |
| `vuln-tracker/` | **Web UI theo dõi finding và advisory** của các target đang nghiên cứu: dashboard, REST API, MCP server cho Claude Code, chạy skill từ web, hàng đợi báo cáo khi GitHub rate limit. Tài liệu chi tiết: [vuln-tracker/README.md](vuln-tracker/README.md). |
| `skills/` | **Các skill `/vuln-*` cho Claude Code**: scan, dựng lab, xác minh, viết báo cáo, gửi advisory hoặc email cho vendor. |

### Khác biệt so với script-server gốc

Bản fork dựa trên nhánh `master` của dự án gốc tại commit `62bd38a`, cộng thêm:

- **Sửa lỗi tiếng Việt và ký tự không phải ASCII bị hỏng trong lịch sử chạy trên Windows.** Server ghi log bằng UTF-8 nhưng đọc lại bằng bảng mã mặc định của Windows (cp1252), nên khi script chạy xong, `Tú` bị lưu thành `TÃº`. Đã sửa trong `src/execution/logging.py`, kèm test hồi quy.
- Thêm `vuln-tracker/` và `skills/` (xem bảng trên).

Tài liệu đầy đủ về script-server nằm ở [wiki của dự án gốc](https://github.com/bugy/script-server/wiki).

### Cài đặt trên Ubuntu

Các bước dưới đây đã được chạy thử trên Ubuntu 24.04 vừa cài mới (Python 3.12, Node 18). Nên dùng Ubuntu 24.04: vuln-tracker cần Python 3.11 trở lên, còn Python có sẵn của Ubuntu 22.04 là 3.10. Trên 22.04 vẫn chạy được script-server (xem ghi chú ở bước 2); muốn chạy tracker thì phải tự cài thêm Python 3.11 trở lên.

Chỉ cần script-server thì làm bước 1–2. Muốn dùng tracker và các skill thì làm tiếp từ bước 3.

#### 1. Gói hệ thống và mã nguồn

```bash
sudo apt update
sudo apt install -y git curl ca-certificates python3 python3-venv python3-pip \
    nodejs npm jq ripgrep gh docker.io msmtp pipx
sudo usermod -aG docker "$USER"    # đăng xuất rồi đăng nhập lại để có hiệu lực

mkdir -p ~/Tools
git clone https://github.com/iaohkut/TrackingAdvisories.git ~/Tools/TrackingAdvisories
REPO=~/Tools/TrackingAdvisories
```

Mọi lệnh bên dưới dùng biến `$REPO`. Nếu clone vào chỗ khác, hãy đổi giá trị của nó và của `VULN_PVR_QUEUE` ở bước 4.

#### 2. script-server

```bash
cd "$REPO"
python3 -m venv venv
venv/bin/pip install "tornado>=5,<7"

cd web-src
npm ci
NODE_OPTIONS=--openssl-legacy-provider npm run build
cd ..
```

- Dùng `npm ci` thay vì `npm install`: nó cài đúng phiên bản trong `package-lock.json` và không sửa file đó.
- Cần `NODE_OPTIONS=--openssl-legacy-provider` vì giao diện dùng webpack 4, bản này không chạy được trên Node 17 trở lên nếu thiếu tùy chọn đó. Với Node 16 trở xuống (ví dụ bản Node của apt trên Ubuntu 22.04), bỏ `NODE_OPTIONS=…` đi.
- Đừng dùng `tools/init.py --no-npm`: lệnh đó tải giao diện dựng sẵn của dự án gốc, có thể không khớp với backend trong repo này.

Cấu hình server trong `conf/conf.json`:

```bash
mkdir -p conf
cat > conf/conf.json <<'EOF'
{
  "title": "Script Server",
  "address": "127.0.0.1",
  "port": 5000
}
EOF
```

**Đừng bỏ qua file này.** Không có nó, server nghe trên `0.0.0.0`: máy khác trong cùng mạng truy cập được, và khi chưa cấu hình đăng nhập (`auth`) thì ai vào cũng chạy được script. Xem [Server configuration](https://github.com/bugy/script-server/wiki/Server-configuration).

Khai báo script: mỗi script là một file JSON trong `conf/runners/`. Ví dụ dưới đây khai báo `conf/scripts/hello.py`, một script do bạn tự viết (repo không kèm sẵn):

```json
{
  "name": "Hello",
  "script_path": "python3 conf/scripts/hello.py",
  "description": "In lời chào",
  "allowed_users": ["*"],
  "parameters": [
    {"name": "Tên", "param": "--name", "required": true},
    {"name": "Số lần", "param": "--times", "type": "int", "min": 1, "default": 3},
    {"name": "Viết hoa", "param": "--shout", "no_value": true}
  ]
}
```

Xem thêm mẫu trong `samples/configs/` và tài liệu [Script config](https://github.com/bugy/script-server/wiki/Script-config). Server tự nhận file mới, không cần khởi động lại. Cũng có thể thêm script trên trang quản trị `admin.html`.

Chạy:

```bash
cd "$REPO"
venv/bin/python launcher.py
```

Mở http://127.0.0.1:5000; trang quản trị ở http://127.0.0.1:5000/admin.html. Tùy chọn của `launcher.py`: `-d` thư mục cấu hình (mặc định `conf`), `-f` file cấu hình (`conf.json`), `-l` thư mục log (`logs`), `-t` thư mục tạm (`temp`), `-w` thư mục giao diện (`web`).

#### 3. Claude Code, thư mục target và skill

**Claude Code** phải là bản cài native (một file thực thi, không phải bản cài qua npm): job chạy trong container của tracker mount trực tiếp file này.

```bash
curl -fsSL https://claude.ai/install.sh | bash   # cài vào ~/.local/bin/claude
claude --version
claude                                          # đăng nhập lần đầu
```

Nên tạo thêm một token dài hạn cho các job của tracker (job dài có thể chạy quá thời hạn của token đăng nhập thường): chạy `claude setup-token`, rồi lưu token in ra vào một file chỉ mình bạn đọc được:

```bash
mkdir -p ~/.config/vuln-tracker
nano ~/.config/vuln-tracker/claude-token      # dán token, lưu lại
chmod 600 ~/.config/vuln-tracker/claude-token
```

**Thư mục target.** Mọi skill `/vuln-*` và tracker dùng chung một thư mục chứa target: `$VULN_TARGETS`, mặc định `~/Desktop/cve-research/targets`. Skill nhận tên target (tìm trong thư mục này), đường dẫn, hoặc `.`; `/vuln-full` và `/vuln-scan` clone URL GitHub vào đây.

```bash
mkdir -p ~/Desktop/cve-research/targets
```

Muốn để ở chỗ khác (ví dụ máy không có thư mục Desktop) thì đặt `VULN_TARGETS` ở bước 4.

**Skill.** Chép, đừng symlink. Tracker chỉ mount thư mục `~/.claude/commands` vào container, nên symlink trỏ ra ngoài thư mục đó sẽ hỏng khi job chạy:

```bash
mkdir -p ~/.claude/commands
cp "$REPO"/skills/vuln-*.md ~/.claude/commands/
```

Sau mỗi lần `git pull` thì chép lại.

#### 4. Biến môi trường

Skill và tracker không ghi email hay tài khoản vào mã nguồn; chúng đọc từ các biến dưới đây. Thiếu biến nào thì công việc cần biến đó sẽ dừng với thông báo, không bao giờ tự dùng tài khoản đang đăng nhập trong `gh`.

```bash
cat >> ~/.bashrc <<'EOF'

# vuln-* skills & vuln-tracker
# export VULN_TARGETS="$HOME/cve-research/targets"             # tùy chọn: thư mục chứa target (mặc định ~/Desktop/cve-research/targets)
export VULN_GH_ACCOUNT="tai-khoan-github"                       # tài khoản submit advisory / báo cáo PVR
export VULN_SENDER_EMAIL="ban@example.com"                     # /vuln-email: email gửi, trùng tài khoản trong ~/.msmtprc
export VULN_SENDER_NAME="Tên của bạn"                          # /vuln-email: tên ký cuối email
export VULN_COAUTHOR="Tên <12345+login@users.noreply.github.com>"   # tùy chọn: dòng Co-Authored-By trong commit fix
export VULN_PVR_QUEUE="$HOME/Tools/TrackingAdvisories/vuln-tracker/vuln_tracker/pvr_queue.py"
EOF
source ~/.bashrc
```

| Biến | Bắt buộc khi | Ghi chú |
|---|---|---|
| `VULN_TARGETS` | Không | Thư mục chứa target, dùng chung cho mọi skill và tracker. Mặc định `~/Desktop/cve-research/targets` |
| `VULN_GH_ACCOUNT` | Gửi advisory/PVR (skill hoặc tracker) | Phải là login GitHub thật của token dùng để gửi; skill và tracker kiểm tra lại trước khi gửi |
| `VULN_SENDER_EMAIL`, `VULN_SENDER_NAME` | `/vuln-email` | |
| `VULN_COAUTHOR` | Không | Bỏ trống thì commit fix không có dòng co-author. Email noreply của GitHub có dạng `<id>+<login>@users.noreply.github.com` |
| `VULN_PVR_QUEUE` | `/vuln-pr`, `/vuln-full`, `/vuln-email` | Đường dẫn tới `pvr_queue.py` (gửi báo cáo và xếp hàng khi bị rate limit). Mặc định là `~/Desktop/Tools/vuln-tracker/vuln_tracker/pvr_queue.py`, nên với cách clone ở bước 1 bắt buộc phải đặt |

Các phiên Claude Code mở trước khi đặt biến sẽ không thấy chúng; hãy mở phiên mới.

#### 5. GitHub CLI và email

**GitHub CLI.** Đăng nhập bằng tài khoản trong `VULN_GH_ACCOUNT` (token cần quyền `repo`). Có thể đăng nhập nhiều tài khoản; skill lấy đúng token của `VULN_GH_ACCOUNT` bằng `gh auth token --user`:

```bash
gh auth login
gh auth status
```

`gh` của apt trên Ubuntu 24.04 (2.45) đủ dùng. Trên Ubuntu 22.04, bản apt quá cũ, không có `gh auth token --user`; hãy cài từ [repo chính thức của GitHub CLI](https://github.com/cli/cli/blob/trunk/docs/install_linux.md).

**Email** (chỉ `/vuln-email` cần). Tạo `~/.msmtprc`, ví dụ với Gmail (cần [App Password](https://myaccount.google.com/apppasswords), không dùng mật khẩu đăng nhập):

```bash
cat > ~/.msmtprc <<'EOF'
defaults
auth           on
tls            on
tls_trust_file /etc/ssl/certs/ca-certificates.crt
logfile        ~/.msmtp.log

account        gmail
host           smtp.gmail.com
port           587
from           ban@example.com
user           ban@example.com
password       app-password-cua-ban

account default : gmail
EOF
chmod 600 ~/.msmtprc
printf 'Subject: msmtp test\n\nOK\n' | msmtp ban@example.com     # gửi thử cho chính bạn
```

#### 6. Công cụ scan

Gate của `/vuln-scan` và `/vuln-full` yêu cầu **semgrep** và **trivy** cho mọi target, cộng công cụ riêng của từng ngôn ngữ tìm thấy trong target.

```bash
pipx ensurepath && source ~/.bashrc
pipx install semgrep
pipx install bandit
pipx install pip-audit

# trivy, từ repo apt chính thức
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
    | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update && sudo apt install -y trivy

sudo npm install -g retire     # JS/TS
```

| Ngôn ngữ của target | Công cụ gate yêu cầu |
|---|---|
| Mọi target | semgrep, trivy |
| Python | bandit, pip-audit |
| JavaScript / TypeScript | njsscan, eslint (với `eslint-plugin-security`), retire |
| PHP | psalm, progpilot, phpcs (với `phpcs-security-audit`) |
| Java | spotbugs, pmd, OWASP dependency-check |
| Go | gosec, govulncheck |
| Ruby | brakeman, bundler-audit |
| Rust | cargo-audit |
| C / C++ | cppcheck, flawfinder |

Chỉ cần cài công cụ cho ngôn ngữ bạn thật sự scan. Lưu ý: `semgrep --config=auto` bắt buộc gửi metrics về Semgrep; muốn tắt thì dùng các bộ rule công khai (`--config p/default --config p/<ngôn ngữ>`) kèm `--metrics=off`.

#### 7. vuln-tracker

```bash
cd "$REPO/vuln-tracker"
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q                    # kiểm tra cài đặt: tất cả test phải qua
.venv/bin/python -m vuln_tracker build-image     # image cho job chạy trong container (cần docker)
```

Chạy:

```bash
cd "$REPO/vuln-tracker"
.venv/bin/python -m vuln_tracker --claude-token-file ~/.config/vuln-tracker/claude-token
```

Mở http://127.0.0.1:8800.

- Tracker đọc target trong `$VULN_TARGETS`, cùng thư mục với các skill. Muốn xem thư mục khác thì dùng `--root DIR` (lặp lại được).
- Submit advisory từ web mặc định tắt. Bật cho từng repo bằng `--submit-repo owner/repo` (lặp lại được). Tracker submit bằng tài khoản `VULN_GH_ACCOUNT`, hoặc `--submit-account LOGIN`; có `--submit-repo` mà thiếu cả hai thì tracker báo lỗi và không khởi động.
- Các tùy chọn khác như `--max-budget-usd`, `--job-isolation` hay `--no-queue-autosend`: xem [vuln-tracker/README.md](vuln-tracker/README.md).

Muốn xem thử khi chưa có target thật:

```bash
.venv/bin/python -m tests.demo_data /tmp/demo-targets
.venv/bin/python -m vuln_tracker --root /tmp/demo-targets
```

**Kết nối Claude Code với tracker qua MCP** (khi tracker đang chạy):

```bash
cd "$REPO/vuln-tracker"
.venv/bin/python -m vuln_tracker token create laptop-cli --scope write   # token chỉ hiện một lần
echo 'export VULN_TRACKER_TOKEN="vt_..."' >> ~/.bashrc && source ~/.bashrc
claude mcp add --transport http vuln-tracker http://127.0.0.1:8800/mcp \
    --header "Authorization: Bearer $VULN_TRACKER_TOKEN"
```

#### 8. Chuyển dữ liệu từ máy cũ

Không có trong repo; chép tay nếu cần:

| Dữ liệu | Ở đâu |
|---|---|
| Các target (mã nguồn, `findings/`, `report/`, hàng đợi `report/pvr-queue/`) | `$VULN_TARGETS` (mặc định `~/Desktop/cve-research/targets/`) |
| Token API/MCP, ghi chú, lịch sử thay đổi, job, lần submit của tracker | `~/.local/share/vuln-tracker/` (giữ quyền `700`) |

```bash
rsync -a may-cu:Desktop/cve-research/targets/ ~/Desktop/cve-research/targets/
rsync -a may-cu:.local/share/vuln-tracker/ ~/.local/share/vuln-tracker/ && chmod 700 ~/.local/share/vuln-tracker
```

Token cũ vẫn dùng được trên máy mới, vì tracker chỉ lưu bản băm của token.

#### Cập nhật

```bash
cd "$REPO" && git pull
cp "$REPO"/skills/vuln-*.md ~/.claude/commands/
"$REPO"/vuln-tracker/.venv/bin/pip install -r "$REPO"/vuln-tracker/requirements.txt
(cd "$REPO/web-src" && npm ci && NODE_OPTIONS=--openssl-legacy-provider npm run build)   # nếu web-src/ thay đổi
```

Rồi khởi động lại tracker và script-server.

### Log

- script-server: `logs/server.log`; mỗi lần chạy script một file trong `logs/processes/`
- vuln-tracker: in ra terminal đang chạy nó; lịch sử job, thay đổi và lần submit xem trên web UI

### Chạy test

```bash
cd "$REPO"
venv/bin/pip install parameterized
cd src && ../venv/bin/python -m unittest tests.execution_logging_test   # script-server

cd "$REPO/vuln-tracker" && .venv/bin/python -m pytest -q                # vuln-tracker
```

**Trên Windows** (script-server): lệnh tương tự trong Git Bash nhưng dùng `venv/Scripts/python`. Nên đặt `PYTHONUTF8=1` khi chạy server nếu script in ra tiếng Việt. Một số test của dự án gốc lỗi vì giả định xuống dòng `\n`; chạy cả file `execution_logging_test.py` một lần cũng lỗi dây chuyền vì Windows không xóa được file log còn mở, nên hãy chạy riêng từng lớp test.

### Bảo mật

- script-server: tham số người dùng nhập luôn được truyền cho script dưới dạng đối số, không bao giờ được thực thi như lệnh, nhưng cũng không được escape, nên script phải tự tránh đem giá trị đó đi thực thi. Trên Windows, chống chèn lệnh chỉ được đảm bảo đầy đủ với file `.bat` và `.exe`.
- vuln-tracker chỉ nghe trên `127.0.0.1` và từ chối địa chỉ khác nếu không có `--allow-remote`, vì giao diện chứa chi tiết lỗ hổng chưa công bố.
- Không commit token, `~/.msmtprc` hay các biến `VULN_*` vào repo.
- Chỉ chạy các server trong mạng tin cậy.

### Giấy phép

Phát hành theo [Apache License 2.0](LICENSE), giống dự án gốc. Bản quyền script-server thuộc tác giả gốc ([bugy](https://github.com/bugy)). Các thay đổi trong bản fork được liệt kê ở mục "Khác biệt so với script-server gốc" và trong lịch sử commit.

---

## English

The repository has three parts:

| Folder | What it is |
|---|---|
| `/` (repository root) | **A fork of [script-server](https://github.com/bugy/script-server)**: a web UI for running existing scripts (bash, Python, .bat…). Each script is described in a JSON file; the server generates a parameter form, runs the script and streams its output live. |
| `vuln-tracker/` | **A web UI that tracks findings and advisories** for the targets under research: dashboard, REST API, an MCP server for Claude Code, running skills from the web, and a report queue for GitHub rate limits. Details: [vuln-tracker/README.md](vuln-tracker/README.md) (Vietnamese). |
| `skills/` | **The `/vuln-*` Claude Code skills**: scanning, lab setup, verification, reports, and disclosure to vendors by advisory or email. |

### Changes from upstream script-server

This fork is based on upstream `master` at commit `62bd38a`, plus:

- **Fix: Vietnamese and other non-ASCII text corrupted in execution history on Windows.** The server wrote logs as UTF-8 but read them back with the Windows default encoding (cp1252), so once a script finished, `Tú` was stored as `TÃº`. Fixed in `src/execution/logging.py`, with a regression test.
- Adds `vuln-tracker/` and `skills/` (see the table above).

Full script-server documentation is in the [upstream wiki](https://github.com/bugy/script-server/wiki).

### Setup on Ubuntu

These steps were run on a fresh Ubuntu 24.04 install (Python 3.12, Node 18). Ubuntu 24.04 is recommended: vuln-tracker needs Python 3.11 or later, and the stock Python on Ubuntu 22.04 is 3.10. On 22.04 script-server still works (see the note in step 2); for the tracker you have to install Python 3.11 or later yourself.

For script-server alone, steps 1–2 are enough. For the tracker and skills, continue from step 3.

#### 1. System packages and source

```bash
sudo apt update
sudo apt install -y git curl ca-certificates python3 python3-venv python3-pip \
    nodejs npm jq ripgrep gh docker.io msmtp pipx
sudo usermod -aG docker "$USER"    # log out and back in for this to apply

mkdir -p ~/Tools
git clone https://github.com/iaohkut/TrackingAdvisories.git ~/Tools/TrackingAdvisories
REPO=~/Tools/TrackingAdvisories
```

All commands below use `$REPO`. If you clone elsewhere, change it and `VULN_PVR_QUEUE` in step 4.

#### 2. script-server

```bash
cd "$REPO"
python3 -m venv venv
venv/bin/pip install "tornado>=5,<7"

cd web-src
npm ci
NODE_OPTIONS=--openssl-legacy-provider npm run build
cd ..
```

- Use `npm ci` rather than `npm install`: it installs exactly what `package-lock.json` lists and leaves that file unchanged.
- `NODE_OPTIONS=--openssl-legacy-provider` is needed because the UI uses webpack 4, which fails on Node 17 and later without it. On Node 16 or earlier (for example the apt Node on Ubuntu 22.04), drop `NODE_OPTIONS=…`.
- Do not use `tools/init.py --no-npm`: it downloads the upstream prebuilt UI, which may not match this repository's backend.

Configure the server in `conf/conf.json`:

```bash
mkdir -p conf
cat > conf/conf.json <<'EOF'
{
  "title": "Script Server",
  "address": "127.0.0.1",
  "port": 5000
}
EOF
```

**Do not skip this file.** Without it the server listens on `0.0.0.0`: other machines on the network can reach it, and without authentication (`auth`) anyone can run your scripts. See [Server configuration](https://github.com/bugy/script-server/wiki/Server-configuration).

Add scripts: one JSON file per script in `conf/runners/`. The example below describes `conf/scripts/hello.py`, a script of your own (not included in the repository):

```json
{
  "name": "Hello",
  "script_path": "python3 conf/scripts/hello.py",
  "description": "Prints a greeting",
  "allowed_users": ["*"],
  "parameters": [
    {"name": "Name", "param": "--name", "required": true},
    {"name": "Times", "param": "--times", "type": "int", "min": 1, "default": 3},
    {"name": "Shout", "param": "--shout", "no_value": true}
  ]
}
```

More examples are in `samples/configs/`, and the format is documented in [Script config](https://github.com/bugy/script-server/wiki/Script-config). New files are picked up without a restart. Scripts can also be added from the admin page, `admin.html`.

Run:

```bash
cd "$REPO"
venv/bin/python launcher.py
```

Open http://127.0.0.1:5000; the admin page is http://127.0.0.1:5000/admin.html. `launcher.py` options: `-d` config folder (default `conf`), `-f` config file (`conf.json`), `-l` log folder (`logs`), `-t` temp folder (`temp`), `-w` web UI folder (`web`).

#### 3. Claude Code, target folder and skills

**Claude Code** must be the native install (a single executable, not the npm package): the tracker's container jobs mount that file directly.

```bash
curl -fsSL https://claude.ai/install.sh | bash   # installs to ~/.local/bin/claude
claude --version
claude                                          # first-time login
```

Also create a long-lived token for tracker jobs, because a long job can outlive the regular login token: run `claude setup-token` and save the token it prints in a file only you can read:

```bash
mkdir -p ~/.config/vuln-tracker
nano ~/.config/vuln-tracker/claude-token      # paste the token, save
chmod 600 ~/.config/vuln-tracker/claude-token
```

**Target folder.** All `/vuln-*` skills and the tracker share one folder of targets: `$VULN_TARGETS`, by default `~/Desktop/cve-research/targets`. The skills accept a target name (looked up there), a path, or `.`; `/vuln-full` and `/vuln-scan` clone GitHub URLs into it.

```bash
mkdir -p ~/Desktop/cve-research/targets
```

To keep targets elsewhere (for example on a machine without a Desktop folder), set `VULN_TARGETS` in step 4.

**Skills.** Copy them; do not symlink. The tracker mounts only `~/.claude/commands` into its containers, so a symlink pointing outside that folder breaks inside a job:

```bash
mkdir -p ~/.claude/commands
cp "$REPO"/skills/vuln-*.md ~/.claude/commands/
```

Copy them again after each `git pull`.

#### 4. Environment variables

The skills and the tracker keep no email address or account name in the source; they read these variables instead. When one is missing, the task that needs it stops with a message. Nothing ever falls back to the account `gh` happens to be logged in as.

```bash
cat >> ~/.bashrc <<'EOF'

# vuln-* skills & vuln-tracker
# export VULN_TARGETS="$HOME/cve-research/targets"             # optional: folder of targets (default ~/Desktop/cve-research/targets)
export VULN_GH_ACCOUNT="your-github-login"                      # account that submits advisories / PVR reports
export VULN_SENDER_EMAIL="you@example.com"                     # /vuln-email: sender, same account as in ~/.msmtprc
export VULN_SENDER_NAME="Your Name"                            # /vuln-email: signature
export VULN_COAUTHOR="Name <12345+login@users.noreply.github.com>"   # optional: Co-Authored-By line in fix commits
export VULN_PVR_QUEUE="$HOME/Tools/TrackingAdvisories/vuln-tracker/vuln_tracker/pvr_queue.py"
EOF
source ~/.bashrc
```

| Variable | Required for | Notes |
|---|---|---|
| `VULN_TARGETS` | No | Folder of targets shared by every skill and the tracker. Default `~/Desktop/cve-research/targets` |
| `VULN_GH_ACCOUNT` | Submitting advisories/PVR reports (skills or tracker) | Must be the GitHub login that owns the token used to submit; the skills and the tracker check this before sending |
| `VULN_SENDER_EMAIL`, `VULN_SENDER_NAME` | `/vuln-email` | |
| `VULN_COAUTHOR` | No | When empty, fix commits have no co-author line. GitHub noreply addresses look like `<id>+<login>@users.noreply.github.com` |
| `VULN_PVR_QUEUE` | `/vuln-pr`, `/vuln-full`, `/vuln-email` | Path to `pvr_queue.py` (sends reports and queues them when rate-limited). The default is `~/Desktop/Tools/vuln-tracker/vuln_tracker/pvr_queue.py`, so with the clone location from step 1 you must set it |

Claude Code sessions started before you set these do not see them; open a new session.

#### 5. GitHub CLI and email

**GitHub CLI.** Log in with the account in `VULN_GH_ACCOUNT` (the token needs the `repo` scope). Several accounts can be logged in at once; the skills pick the one in `VULN_GH_ACCOUNT` with `gh auth token --user`:

```bash
gh auth login
gh auth status
```

The apt `gh` on Ubuntu 24.04 (2.45) is recent enough. On Ubuntu 22.04 the apt version is too old and lacks `gh auth token --user`; install it from the [official GitHub CLI repository](https://github.com/cli/cli/blob/trunk/docs/install_linux.md) instead.

**Email** (only `/vuln-email` needs it). Create `~/.msmtprc`, for example for Gmail (use an [App Password](https://myaccount.google.com/apppasswords), not your login password):

```bash
cat > ~/.msmtprc <<'EOF'
defaults
auth           on
tls            on
tls_trust_file /etc/ssl/certs/ca-certificates.crt
logfile        ~/.msmtp.log

account        gmail
host           smtp.gmail.com
port           587
from           you@example.com
user           you@example.com
password       your-app-password

account default : gmail
EOF
chmod 600 ~/.msmtprc
printf 'Subject: msmtp test\n\nOK\n' | msmtp you@example.com     # send yourself a test
```

#### 6. Scanners

The `/vuln-scan` and `/vuln-full` gates require **semgrep** and **trivy** for every target, plus the tools for each language found in the target.

```bash
pipx ensurepath && source ~/.bashrc
pipx install semgrep
pipx install bandit
pipx install pip-audit

# trivy, from the official apt repository
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
    | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update && sudo apt install -y trivy

sudo npm install -g retire     # JS/TS
```

| Target language | Tools the gate requires |
|---|---|
| Any target | semgrep, trivy |
| Python | bandit, pip-audit |
| JavaScript / TypeScript | njsscan, eslint (with `eslint-plugin-security`), retire |
| PHP | psalm, progpilot, phpcs (with `phpcs-security-audit`) |
| Java | spotbugs, pmd, OWASP dependency-check |
| Go | gosec, govulncheck |
| Ruby | brakeman, bundler-audit |
| Rust | cargo-audit |
| C / C++ | cppcheck, flawfinder |

Install only what you scan. Note: `semgrep --config=auto` always sends metrics to Semgrep; to avoid that, use public rulesets (`--config p/default --config p/<language>`) with `--metrics=off`.

#### 7. vuln-tracker

```bash
cd "$REPO/vuln-tracker"
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q                    # check the install: all tests must pass
.venv/bin/python -m vuln_tracker build-image     # image for container jobs (needs docker)
```

Run:

```bash
cd "$REPO/vuln-tracker"
.venv/bin/python -m vuln_tracker --claude-token-file ~/.config/vuln-tracker/claude-token
```

Open http://127.0.0.1:8800.

- The tracker reads targets from `$VULN_TARGETS`, the same folder as the skills. Use `--root DIR` (repeatable) to look elsewhere.
- Submitting advisories from the web is off by default. Enable it per repository with `--submit-repo owner/repo` (repeatable). The tracker submits as `VULN_GH_ACCOUNT`, or `--submit-account LOGIN`; given `--submit-repo` with neither, it exits with an error instead of starting.
- For other options such as `--max-budget-usd`, `--job-isolation` and `--no-queue-autosend`, see [vuln-tracker/README.md](vuln-tracker/README.md).

To try it without real targets:

```bash
.venv/bin/python -m tests.demo_data /tmp/demo-targets
.venv/bin/python -m vuln_tracker --root /tmp/demo-targets
```

**Connect Claude Code to the tracker over MCP** (with the tracker running):

```bash
cd "$REPO/vuln-tracker"
.venv/bin/python -m vuln_tracker token create laptop-cli --scope write   # the token is shown only once
echo 'export VULN_TRACKER_TOKEN="vt_..."' >> ~/.bashrc && source ~/.bashrc
claude mcp add --transport http vuln-tracker http://127.0.0.1:8800/mcp \
    --header "Authorization: Bearer $VULN_TRACKER_TOKEN"
```

#### 8. Moving data from the old machine

This data is not in the repository; copy it yourself if you need it:

| Data | Location |
|---|---|
| Targets (source, `findings/`, `report/`, the `report/pvr-queue/` queue) | `$VULN_TARGETS` (default `~/Desktop/cve-research/targets/`) |
| Tracker API/MCP tokens, notes, change history, jobs, submissions | `~/.local/share/vuln-tracker/` (keep it mode `700`) |

```bash
rsync -a old-machine:Desktop/cve-research/targets/ ~/Desktop/cve-research/targets/
rsync -a old-machine:.local/share/vuln-tracker/ ~/.local/share/vuln-tracker/ && chmod 700 ~/.local/share/vuln-tracker
```

Existing tokens keep working on the new machine, because the tracker stores only their hashes.

#### Updating

```bash
cd "$REPO" && git pull
cp "$REPO"/skills/vuln-*.md ~/.claude/commands/
"$REPO"/vuln-tracker/.venv/bin/pip install -r "$REPO"/vuln-tracker/requirements.txt
(cd "$REPO/web-src" && npm ci && NODE_OPTIONS=--openssl-legacy-provider npm run build)   # if web-src/ changed
```

Then restart the tracker and script-server.

### Logs

- script-server: `logs/server.log`, plus one file per script execution in `logs/processes/`
- vuln-tracker: printed to the terminal running it; job, change and submission history is in the web UI

### Running tests

```bash
cd "$REPO"
venv/bin/pip install parameterized
cd src && ../venv/bin/python -m unittest tests.execution_logging_test   # script-server

cd "$REPO/vuln-tracker" && .venv/bin/python -m pytest -q                # vuln-tracker
```

**On Windows** (script-server): use the same commands in Git Bash with `venv/Scripts/python`. Set `PYTHONUTF8=1` when running the server if your scripts print non-ASCII text. Some upstream tests fail because they assume `\n` line endings, and running all of `execution_logging_test.py` at once fails in a cascade because Windows cannot delete a log file that is still open; run one test class at a time.

### Security

- script-server always passes user parameters to scripts as arguments and never executes them as commands. They are not escaped, though, so scripts must not execute them either. On Windows, command injection protection is fully supported only for `.bat` and `.exe` files.
- vuln-tracker listens on `127.0.0.1` only and refuses other addresses without `--allow-remote`, because its pages contain unpublished vulnerability details.
- Never commit tokens, `~/.msmtprc` or your `VULN_*` values to the repository.
- Run the servers on a trusted network only.

### License

Released under the [Apache License 2.0](LICENSE), like upstream. script-server is copyright its original author ([bugy](https://github.com/bugy)). Changes made in this fork are listed under "Changes from upstream script-server" and in the commit history.
