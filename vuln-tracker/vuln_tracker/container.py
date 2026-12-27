"""Run a job inside a throwaway Docker container.

What the container gets:
- the target folder, read-only unless the job has to write into it (/vuln-report);
- for a fix-branch job, the worktree of that branch (outside the target), writable;
- the host's native `claude` binary and ~/.claude/commands (the skills), both read-only;
- ONE credential for Claude: a long-lived token file, or an API key / OAuth token from the
  tracker's environment, or else only the current *access* token from ~/.claude/.credentials.json.
  The refresh token and the MCP/plugin secrets in that file never leave the host.

What it does not get: the host's environment (GITHUB_TOKEN, ...), D-Bus/keyring, ~/.config/gh,
~/.ssh, ~/.msmtprc, the Docker socket, or any other part of the filesystem. The root filesystem is
read-only, all capabilities are dropped, privilege escalation is off, and memory/CPU/processes are capped.

What it still has: outbound network (Claude needs the API), so data the job can read could be sent
somewhere by a job that is deliberately misled. Credentials to act as you on GitHub or by email are
simply not there.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

DEFAULT_IMAGE = "vuln-tracker-job:1"
CONTAINER_HOME = "/home/runner"
CLAUDE_TMP = "/claude-tmp"
DOCKERFILE_DIR = Path(__file__).parent / "container"
MIN_TOKEN_SECONDS = 15 * 60
# docker client settings that may legitimately be needed to reach the daemon
DOCKER_CLIENT_ENV = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY",
                     "DOCKER_CERT_PATH", "LANG", "LC_ALL")


class ContainerError(ValueError):
    pass


def container_name(job_id: int) -> str:
    return f"vt-job-{job_id}"


def resolve_claude_binary(claude_bin: str) -> Path:
    found = shutil.which(claude_bin)
    if not found:
        raise ContainerError(f"Không tìm thấy lệnh '{claude_bin}'")
    real = Path(found).resolve()
    with open(real, "rb") as fh:
        if fh.read(4) != b"\x7fELF":
            raise ContainerError(f"{real} không phải bản cài native của Claude Code (file ELF); "
                                 "container chỉ mount được bản native")
    return real


def auth(token_file: Path | None, credentials_file: Path) -> tuple[str, str, str]:
    """(variable, value, human description) of the single credential handed to a job."""
    if token_file:
        token = Path(token_file).expanduser().read_text().strip()
        if not token:
            raise ContainerError(f"{token_file} trống")
        return "CLAUDE_CODE_OAUTH_TOKEN", token, f"token dài hạn từ {token_file}"
    for var in ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"):
        if os.environ.get(var):
            return var, os.environ[var], f"biến {var} của tracker"
    try:
        oauth = json.loads(Path(credentials_file).read_text())["claudeAiOauth"]
        token = oauth["accessToken"]
    except (OSError, ValueError, KeyError) as e:
        raise ContainerError(f"Không đọc được access token của Claude từ {credentials_file}: {e}. "
                             "Tạo token dài hạn bằng `claude setup-token` rồi chạy tracker với --claude-token-file") from None
    left = (oauth.get("expiresAt") or 0) / 1000 - time.time()
    if oauth.get("expiresAt") and left < MIN_TOKEN_SECONDS:
        raise ContainerError(
            f"Access token của Claude còn {max(0, int(left // 60))} phút. Chạy một lệnh `claude` bất kỳ trên máy "
            "để làm mới, hoặc tạo token dài hạn bằng `claude setup-token` rồi chạy tracker với --claude-token-file")
    return "CLAUDE_CODE_OAUTH_TOKEN", token, "access token hiện tại (không kèm refresh token)"


def image_ready(docker_bin: str, image: str) -> bool:
    try:
        return subprocess.run([docker_bin, "image", "inspect", image], capture_output=True,
                              timeout=20, stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def build_image(docker_bin: str, image: str) -> int:
    return subprocess.call([docker_bin, "build", "--pull", "-t", image, str(DOCKERFILE_DIR)])


def _mount(src: Path, dst: str, readonly: bool) -> list[str]:
    for value in (str(src), dst):
        if "," in value or "\n" in value:
            raise ContainerError(f"Đường dẫn có ký tự không hỗ trợ khi mount: {value!r}")
    return ["--mount", f"type=bind,src={src},dst={dst}" + (",readonly" if readonly else "")]


def run_args(*, docker_bin: str, image: str, job_id: int, target: Path, writable: bool, auth_var: str,
             claude_binary: Path, commands_dir: Path | None, memory: str, cpus: str,
             uid: int | None = None, gid: int | None = None, extra_writable=(),
             workdir: Path | None = None) -> list[str]:
    """`docker run ...` up to and including the image name; the command inside follows.

    extra_writable: folders outside the target the job may write (a fix branch's worktree), each
    mounted at its own path."""
    uid = os.getuid() if uid is None else uid
    gid = os.getgid() if gid is None else gid
    target = target.resolve()
    args = [docker_bin, "run", "--rm", "--init",
            "--name", container_name(job_id), "--label", f"vuln-tracker.job={job_id}",
            "--user", f"{uid}:{gid}",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "512", "--memory", memory, "--cpus", cpus,
            "--tmpfs", "/tmp:rw,exec,size=1g",
            "--tmpfs", f"{CONTAINER_HOME}:rw,exec,size=512m,uid={uid},gid={gid},mode=0700",
            # Claude's own temp dir. Not /tmp/claude-<uid>: if the target lives under /tmp, Docker creates
            # that path root-owned for the bind mount and Claude refuses to use it.
            "--tmpfs", f"{CLAUDE_TMP}:rw,exec,size=512m,uid={uid},gid={gid},mode=0700",
            "-e", f"HOME={CONTAINER_HOME}", "-e", f"CLAUDE_CODE_TMPDIR={CLAUDE_TMP}", "-e", "DISABLE_AUTOUPDATER=1",
            "-e", f"VULN_TARGETS={target.parent}",   # the target is mounted at its own path; skills find it by name
            "-e", auth_var]                       # value comes from the docker client's env, not argv
    args += _mount(claude_binary, "/usr/local/bin/claude", readonly=True)
    if commands_dir and commands_dir.is_dir():
        args += _mount(commands_dir.resolve(), f"{CONTAINER_HOME}/.claude/commands", readonly=True)
    args += _mount(target, str(target), readonly=not writable)
    for folder in extra_writable:
        folder = Path(folder).resolve()
        args += _mount(folder, str(folder), readonly=False)
    args += ["-w", str(Path(workdir).resolve() if workdir else target), image]
    return args


def client_env(auth_var: str, auth_value: str) -> dict:
    """Environment of the `docker` CLI process: just enough to reach the daemon, plus the credential."""
    env = {k: os.environ[k] for k in DOCKER_CLIENT_ENV if k in os.environ}
    env[auth_var] = auth_value
    return env


def remove(docker_bin: str, job_id: int) -> None:
    try:
        subprocess.run([docker_bin, "rm", "-f", container_name(job_id)], capture_output=True,
                       timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        pass
