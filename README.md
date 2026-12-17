# TrackingAdvisories

[Tiếng Việt](#tiếng-việt) · [English](#english)

---

## Tiếng Việt

Repo này là **bản fork của [script-server](https://github.com/bugy/script-server)**, một giao diện web để chạy các script có sẵn (bash, Python, .bat…). Quản trị viên khai báo script bằng file JSON. Server tự sinh form nhập tham số, kiểm tra giá trị, chạy script và hiển thị output theo thời gian thực. Người dùng chỉ cần trình duyệt, không cần dòng lệnh.

Tài liệu đầy đủ về tính năng và cấu hình nằm ở [wiki của dự án gốc](https://github.com/bugy/script-server/wiki).

### Khác biệt so với bản gốc

Bản fork dựa trên nhánh `master` của dự án gốc tại commit `62bd38a`, cộng thêm:

- **Sửa lỗi tiếng Việt và ký tự không phải ASCII bị hỏng trong lịch sử chạy trên Windows.** Server ghi log bằng UTF-8 nhưng đọc lại bằng bảng mã mặc định của Windows (cp1252), nên khi script chạy xong, `Tú` bị lưu thành `TÃº`. Đã sửa trong `src/execution/logging.py`, kèm test hồi quy.

### Yêu cầu

- Python 3.7 trở lên, có thư viện Tornado 5 hoặc 6
- Node.js và npm (chỉ cần để build giao diện web)

### Cài đặt và chạy

Các lệnh dưới đây dành cho Windows, chạy trong Git Bash, từ thư mục gốc của repo.

**1. Cài thư viện Python** vào môi trường ảo:

```bash
python -m venv venv
venv/Scripts/python -m pip install "tornado>=5,<7"
```

**2. Build giao diện web** từ `web-src/` ra thư mục `web/`:

```bash
cd web-src
npm install
NODE_OPTIONS=--openssl-legacy-provider npm run build
cd ..
```

Cần `NODE_OPTIONS=--openssl-legacy-provider` vì dự án dùng webpack 4, bản này không chạy được trên Node 17 trở lên nếu thiếu tùy chọn đó. Hãy build từ mã nguồn thay vì dùng `tools/init.py --no-npm`: lệnh đó tải giao diện dựng sẵn của dự án gốc, có thể không khớp với backend trong repo này.

**3. Cấu hình server** trong `conf/conf.json` (không bắt buộc; nếu không có file này, server dùng giá trị mặc định và nghe trên mọi địa chỉ mạng, cổng 5000):

```json
{
  "title": "Script Server",
  "address": "127.0.0.1",
  "port": 5000
}
```

`"address": "127.0.0.1"` giới hạn chỉ máy đang chạy server truy cập được. Trước khi mở cho máy khác, hãy cấu hình đăng nhập (`auth`). Xem [Server configuration](https://github.com/bugy/script-server/wiki/Server-configuration).

**4. Khai báo script**: mỗi script là một file JSON trong `conf/runners/`. Ví dụ dưới đây khai báo một script `conf/scripts/hello.py` do bạn tự viết (repo không kèm sẵn file này):

```json
{
  "name": "Hello",
  "script_path": "python conf/scripts/hello.py",
  "description": "In lời chào",
  "allowed_users": ["*"],
  "parameters": [
    {"name": "Tên", "param": "--name", "required": true},
    {"name": "Số lần", "param": "--times", "type": "int", "min": 1, "default": 3},
    {"name": "Viết hoa", "param": "--shout", "no_value": true}
  ]
}
```

Có thể xem thêm các mẫu trong `samples/configs/` và tài liệu [Script config](https://github.com/bugy/script-server/wiki/Script-config). Server tự nhận file mới, không cần khởi động lại. Cũng có thể thêm script trên trang quản trị `admin.html`.

**5. Chạy server**:

```bash
PYTHONUTF8=1 venv/Scripts/python launcher.py
```

Trong PowerShell: `$env:PYTHONUTF8=1; venv\Scripts\python launcher.py`. Trên Linux hoặc macOS: `./launcher.py`.

Mở http://127.0.0.1:5000. Trang quản trị nằm ở http://127.0.0.1:5000/admin.html.

`PYTHONUTF8=1` không bắt buộc nhưng nên bật nếu script của bạn viết bằng Python và in ra tiếng Việt. Thiếu nó, trên Windows, script Python in ra theo bảng mã cp1252 và sẽ lỗi với các chữ như "ệ", "ờ".

Tùy chọn dòng lệnh của `launcher.py`: `-d` thư mục cấu hình (mặc định `conf`), `-f` file cấu hình (`conf.json`), `-l` thư mục log (`logs`), `-t` thư mục tạm (`temp`), `-w` thư mục giao diện web (`web`).

### Log

- Log của server: `logs/server.log`
- Log của từng lần chạy script: `logs/processes/`

### Chạy test

```bash
venv/Scripts/python -m pip install parameterized
cd src
../venv/Scripts/python -m unittest tests.execution_logging_test.TestLoggingService
```

Trên Windows, một số test của dự án gốc lỗi vì mặc định ký tự xuống dòng là `\n`. Ngoài ra, nếu chạy cả file `execution_logging_test.py` một lần, nhiều test sẽ lỗi dây chuyền vì Windows không xóa được file log còn mở. Hãy chạy riêng từng lớp test.

### Bảo mật

- Tham số người dùng nhập luôn được truyền cho script dưới dạng đối số, không bao giờ được thực thi như lệnh. Tuy vậy, chúng không được escape, nên script phải tự tránh đem giá trị đó đi thực thi.
- **Trên Windows, chống chèn lệnh (command injection) chỉ được đảm bảo đầy đủ với file `.bat` và `.exe`.**
- Chỉ nên chạy server trong mạng tin cậy.

### Giấy phép

Phát hành theo [Apache License 2.0](LICENSE), giống dự án gốc. Bản quyền script-server thuộc tác giả gốc ([bugy](https://github.com/bugy)). Các thay đổi trong bản fork được liệt kê ở mục "Khác biệt so với bản gốc" và trong lịch sử commit.

---

## English

This repository is a **fork of [script-server](https://github.com/bugy/script-server)**, a web UI for running existing scripts (bash, Python, .bat…). An administrator describes each script in a JSON file. The server generates a parameter form, validates input, runs the script and streams its output live. Users only need a browser, not a command line.

Full documentation of features and configuration is in the [upstream wiki](https://github.com/bugy/script-server/wiki).

### Changes from upstream

This fork is based on upstream `master` at commit `62bd38a`, plus:

- **Fix: Vietnamese and other non-ASCII text corrupted in execution history on Windows.** The server wrote logs as UTF-8 but read them back with the Windows default encoding (cp1252), so once a script finished, `Tú` was stored as `TÃº`. Fixed in `src/execution/logging.py`, with a regression test.

### Requirements

- Python 3.7 or later, with Tornado 5 or 6
- Node.js and npm (only to build the web UI)

### Setup and run

The commands below are for Windows in Git Bash, run from the repository root.

**1. Install Python dependencies** into a virtual environment:

```bash
python -m venv venv
venv/Scripts/python -m pip install "tornado>=5,<7"
```

**2. Build the web UI** from `web-src/` into `web/`:

```bash
cd web-src
npm install
NODE_OPTIONS=--openssl-legacy-provider npm run build
cd ..
```

`NODE_OPTIONS=--openssl-legacy-provider` is needed because the project uses webpack 4, which fails on Node 17 and later without it. Build from source rather than with `tools/init.py --no-npm`: that command downloads the upstream prebuilt UI, which may not match this repository's backend.

**3. Configure the server** in `conf/conf.json`. The file is optional; without it the server uses defaults and listens on all network interfaces, port 5000.

```json
{
  "title": "Script Server",
  "address": "127.0.0.1",
  "port": 5000
}
```

`"address": "127.0.0.1"` allows access only from the machine running the server. Configure authentication (`auth`) before exposing it to other machines. See [Server configuration](https://github.com/bugy/script-server/wiki/Server-configuration).

**4. Add scripts**: one JSON file per script in `conf/runners/`. The example below describes a script of your own at `conf/scripts/hello.py` (not included in the repository):

```json
{
  "name": "Hello",
  "script_path": "python conf/scripts/hello.py",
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

**5. Run the server**:

```bash
PYTHONUTF8=1 venv/Scripts/python launcher.py
```

In PowerShell: `$env:PYTHONUTF8=1; venv\Scripts\python launcher.py`. On Linux or macOS: `./launcher.py`.

Open http://127.0.0.1:5000. The admin page is at http://127.0.0.1:5000/admin.html.

`PYTHONUTF8=1` is optional but recommended when your scripts are written in Python and print non-ASCII text. Without it, on Windows, Python scripts write their output in cp1252 and fail on characters such as "ệ" or "ờ".

`launcher.py` options: `-d` config folder (default `conf`), `-f` config file (`conf.json`), `-l` log folder (`logs`), `-t` temp folder (`temp`), `-w` web UI folder (`web`).

### Logs

- Server log: `logs/server.log`
- One log per script execution: `logs/processes/`

### Running tests

```bash
venv/Scripts/python -m pip install parameterized
cd src
../venv/Scripts/python -m unittest tests.execution_logging_test.TestLoggingService
```

On Windows, some upstream tests fail because they assume `\n` line endings. Running all of `execution_logging_test.py` at once also makes many tests fail in a cascade, because Windows cannot delete a log file that one test leaves open. Run one test class at a time.

### Security

- User parameters are always passed to scripts as arguments and are never executed as commands. They are not escaped, though, so scripts must not execute them either.
- **On Windows, command injection protection is fully supported only for `.bat` and `.exe` files.**
- Run the server on a trusted network only.

### License

Released under the [Apache License 2.0](LICENSE), like upstream. script-server is copyright its original author ([bugy](https://github.com/bugy)). Changes made in this fork are listed under "Changes from upstream" and in the commit history.
