"""
python -m vuln_tracker [--root DIR ...] [--host 127.0.0.1] [--port 8800] [--data-dir DIR]
python -m vuln_tracker token create NAME [--scope read|write]
python -m vuln_tracker token list
python -m vuln_tracker token revoke NAME
python -m vuln_tracker build-image [--image NAME]
"""
import argparse
import ipaddress
import os
import sys
from pathlib import Path

DEFAULT_ROOTS = ["~/Desktop/cve-research/targets", "~/cve-research/targets"]


def resolve_roots(cli_roots: list[str] | None, environ=os.environ) -> list[Path]:
    """--root, else $VULN_TRACKER_ROOTS, else $VULN_TARGETS (the folder the vuln-* skills use),
    else whichever DEFAULT_ROOTS exist."""
    for source in (cli_roots, [r for r in environ.get("VULN_TRACKER_ROOTS", "").split(os.pathsep) if r],
                   [environ["VULN_TARGETS"]] if environ.get("VULN_TARGETS") else []):
        if source:
            return [Path(r).expanduser() for r in source]
    found = [Path(r).expanduser() for r in DEFAULT_ROOTS if Path(r).expanduser().is_dir()]
    return found or [Path(DEFAULT_ROOTS[0]).expanduser()]


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _data_dir(arg: str | None) -> Path:
    from .store import default_data_dir
    return Path(arg).expanduser() if arg else Path(os.environ.get("VULN_TRACKER_DATA") or default_data_dir()).expanduser()


def token_main(argv: list[str]) -> None:
    from .store import SCOPES, Store

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default=argparse.SUPPRESS,
                        help="default: $VULN_TRACKER_DATA or ~/.local/share/vuln-tracker")
    parser = argparse.ArgumentParser(prog="vuln_tracker token", description="Manage API/MCP tokens",
                                     parents=[common])
    sub = parser.add_subparsers(dest="cmd", required=True)
    create = sub.add_parser("create", help="create a token (printed once)", parents=[common])
    create.add_argument("name")
    create.add_argument("--scope", choices=SCOPES, default="read",
                        help="read: xem; write: xem và sửa (mặc định: read)")
    sub.add_parser("list", parents=[common])
    revoke = sub.add_parser("revoke", parents=[common])
    revoke.add_argument("name")
    args = parser.parse_args(argv)
    store = Store(_data_dir(getattr(args, "data_dir", None)))

    if args.cmd == "create":
        try:
            token = store.create_token(args.name, [args.scope])
        except ValueError as e:
            sys.exit(str(e))
        print(token)
        print(f"\nToken '{args.name}' ({args.scope}) chỉ hiện một lần. Lưu vào biến môi trường, ví dụ:\n"
              f"  export VULN_TRACKER_TOKEN={token}\n"
              f"  claude mcp add --transport http vuln-tracker http://127.0.0.1:8800/mcp "
              f"--header \"Authorization: Bearer $VULN_TRACKER_TOKEN\"", file=sys.stderr)
    elif args.cmd == "list":
        for t in store.list_tokens():
            state = f"revoked {t.revoked_at}" if t.revoked_at else f"last used {t.last_used_at or 'never'}"
            print(f"{t.name:20} {','.join(t.scopes):12} created {t.created_at}  {state}")
    elif args.cmd == "revoke":
        if not store.revoke_token(args.name):
            sys.exit(f"Không có token đang hoạt động tên '{args.name}'")
        print(f"Đã thu hồi '{args.name}'")


def serve_main(argv: list[str]) -> None:
    import uvicorn

    from .app import create_app
    from .store import Store

    parser = argparse.ArgumentParser(prog="vuln_tracker", description="Dashboard, API and MCP for vuln-* research targets")
    parser.add_argument("--root", action="append", dest="roots",
                        help=f"folder of targets, or one target (repeatable). "
                             f"Default: $VULN_TRACKER_ROOTS, else $VULN_TARGETS, else whichever of {DEFAULT_ROOTS} exist")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8800)
    parser.add_argument("--data-dir", help="tokens, notes, history. Default: $VULN_TRACKER_DATA or ~/.local/share/vuln-tracker")
    parser.add_argument("--allow-remote", action="store_true",
                        help="allow a non-loopback --host (the browser UI has NO login)")
    runner_opts = parser.add_argument_group("runner (chạy skill từ web)")
    runner_opts.add_argument("--claude-bin", default="claude")
    runner_opts.add_argument("--model", help="model cho các job (mặc định: model mặc định của Claude Code)")
    runner_opts.add_argument("--max-budget-usd", type=float, help="trần chi phí cho mỗi job")
    runner_opts.add_argument("--job-timeout", type=int, default=7200, help="giây (mặc định 7200)")
    runner_opts.add_argument("--job-isolation", choices=["container", "host"], default="container",
                             help="container (mặc định): mỗi job chạy trong container Docker riêng, chỉ có thư mục "
                                  "target; host: chạy thẳng trên máy với các lớp chặn bằng biến môi trường")
    runner_opts.add_argument("--lab-on-host", action="store_true",
                             help="cho phép /vuln-lab (cần Docker của máy) chạy trên máy, KHÔNG cô lập")
    runner_opts.add_argument("--job-image", default=None, help="image cho job (mặc định vuln-tracker-job:1)")
    runner_opts.add_argument("--claude-token-file", type=Path,
                             help="file chứa token dài hạn từ `claude setup-token`; nếu không có, job dùng access "
                                  "token hiện tại trong ~/.claude/.credentials.json (không kèm refresh token)")
    runner_opts.add_argument("--job-memory", default="4g")
    runner_opts.add_argument("--job-cpus", default="2")
    runner_opts.add_argument("--docker-bin", default="docker")
    submit_opts = parser.add_argument_group("submit advisory")
    submit_opts.add_argument("--submit-repo", action="append", default=[], metavar="OWNER/REPO",
                             help="repo được phép submit tới (lặp lại được). Không có = submit tắt. "
                                  "Cũng đọc $VULN_TRACKER_SUBMIT_REPOS (ngăn cách bằng dấu phẩy)")
    submit_opts.add_argument("--submit-account", default=os.environ.get("VULN_GH_ACCOUNT"),
                             help="tài khoản GitHub dùng để submit; token lấy từ keyring của gh, nếu không có thì từ "
                                  "GITHUB_TOKEN, và phải đúng tài khoản này. Mặc định: $VULN_GH_ACCOUNT. Bắt buộc khi có "
                                  "--submit-repo")
    submit_opts.add_argument("--gh-bin", default="gh")
    submit_opts.add_argument("--no-queue-autosend", action="store_true",
                             help="không tự gửi lại báo cáo trong hàng đợi (report/pvr-queue/) khi hết rate limit; "
                                  "vẫn gửi tay được trên web")
    args = parser.parse_args(argv)

    if not _is_loopback(args.host) and not args.allow_remote:
        sys.exit(f"Từ chối nghe trên {args.host}: giao diện web chưa có đăng nhập và chứa chi tiết lỗ hổng "
                 f"chưa công bố. Dùng --allow-remote nếu bạn chắc chắn (vd. chỉ trong VPN).")

    roots = resolve_roots(args.roots)
    for r in roots:
        print(f"root: {r}{'' if r.is_dir() else '  (không tồn tại)'}")
    store = Store(_data_dir(args.data_dir))
    print(f"data: {store.data_dir}")
    if not store.list_tokens():
        print("Chưa có token nào: API và MCP sẽ từ chối mọi yêu cầu. Tạo bằng: python -m vuln_tracker token create <tên>")

    allowed_hosts = None
    if not _is_loopback(args.host):
        allowed_hosts = ["*"]  # remote use is opt-in; Host checking cannot know the public name
    from .advisory import REPO_NAME, SubmitConfig
    from . import container
    from .runner import RunnerConfig

    submit_repos = args.submit_repo or [r.strip() for r in os.environ.get("VULN_TRACKER_SUBMIT_REPOS", "").split(",") if r.strip()]
    bad = [r for r in submit_repos if not REPO_NAME.fullmatch(r)]
    if bad:
        sys.exit(f"--submit-repo phải có dạng owner/repo: {bad}")
    if submit_repos and not args.submit_account:
        sys.exit("Submit cần biết dùng tài khoản GitHub nào: đặt VULN_GH_ACCOUNT hoặc --submit-account LOGIN "
                 "(không tự dùng tài khoản đang đăng nhập trong gh)")
    print(f"submit: {', '.join(submit_repos) + (f' (tài khoản {args.submit_account})' if args.submit_account else '') if submit_repos else 'tắt'}")
    if submit_repos:
        print("hàng đợi báo cáo: " + ("chỉ gửi tay (--no-queue-autosend)" if args.no_queue_autosend else
                                       "tự gửi lại khi hết rate limit, chỉ tới các repo ở trên"))
    runner_config = RunnerConfig(claude_bin=args.claude_bin, model=args.model, max_budget_usd=args.max_budget_usd,
                                 timeout=args.job_timeout, isolation=args.job_isolation, lab_on_host=args.lab_on_host,
                                 image=args.job_image or container.DEFAULT_IMAGE, docker_bin=args.docker_bin,
                                 claude_token_file=args.claude_token_file, memory=args.job_memory, cpus=args.job_cpus)
    if runner_config.isolation == "container":
        ready = container.image_ready(runner_config.docker_bin, runner_config.image)
        print(f"jobs: container {runner_config.image}" + ("" if ready else
              "  (CHƯA CÓ IMAGE: chạy `python -m vuln_tracker build-image`, job sẽ bị từ chối tới khi có)")
              + ("; /vuln-lab chạy trên máy (--lab-on-host)" if runner_config.lab_on_host else "; /vuln-lab tắt"))
    else:
        print("jobs: chạy trên máy (--job-isolation host), KHÔNG cô lập bằng container")
    app = create_app(roots, store, allowed_hosts=allowed_hosts,
                     runner_config=runner_config,
                     submit_config=SubmitConfig(repos=submit_repos, account=args.submit_account, gh_bin=args.gh_bin,
                                                autosend=not args.no_queue_autosend))
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


def build_image_main(argv: list[str]) -> None:
    from . import container

    parser = argparse.ArgumentParser(prog="vuln_tracker build-image",
                                     description="Build the Docker image that runner jobs use")
    parser.add_argument("--image", default=container.DEFAULT_IMAGE)
    parser.add_argument("--docker-bin", default="docker")
    args = parser.parse_args(argv)
    sys.exit(container.build_image(args.docker_bin, args.image))


def main() -> None:
    argv = sys.argv[1:]
    if argv[:1] == ["build-image"]:
        build_image_main(argv[1:])
        return
    # "token" may follow a leading "--data-dir DIR"
    pos = 2 if argv[:1] == ["--data-dir"] else 0
    if argv[pos:pos + 1] == ["token"]:
        token_main(argv[:pos] + argv[pos + 1:])
    else:
        serve_main(argv)


if __name__ == "__main__":
    main()
