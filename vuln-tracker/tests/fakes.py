"""Stand-ins for the `claude` and `gh` executables, so tests never call a model or GitHub.

Both record what they were given (argv, environment, stdin) into JSON files for assertions.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

FAKE_CLAUDE = r'''#!PYTHON
import json, os, sys, time
args = sys.argv[1:]
log = os.environ["FAKE_CLAUDE_LOG"]
with open(log, "a") as fh:
    fh.write(json.dumps({"argv": args, "cwd": os.getcwd(),
                         "env": {k: os.environ.get(k) for k in ("GITHUB_TOKEN", "GH_TOKEN", "GH_CONFIG_DIR",
                                 "GIT_SSH_COMMAND", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT", "VULN_TRACKER_TOKEN",
                                 "DBUS_SESSION_BUS_ADDRESS", "HOME", "VULN_TARGETS", "CLAUDE_CODE_OAUTH_TOKEN",
                                 "ANTHROPIC_API_KEY", "SSH_AUTH_SOCK")}}) + "\n")
mode = os.environ.get("FAKE_CLAUDE_MODE", "ok")
def emit(obj):
    print(json.dumps(obj), flush=True)
emit({"type": "system", "subtype": "init", "model": "fake-model", "cwd": os.getcwd()})
if mode == "crash":
    print("boom", file=sys.stderr); sys.exit(2)
if mode == "slow":
    emit({"type": "assistant", "message": {"content": [{"type": "text", "text": "working slowly"}]}})
    time.sleep(60)
emit({"type": "assistant", "message": {"content": [{"type": "text", "text": "<b>Reading</b> the finding"},
      {"type": "tool_use", "name": "Bash", "input": {"command": "cat findings/findings.json"}}]}})
emit({"type": "user", "message": {"content": [{"type": "tool_result", "content": "{...}", "is_error": False}]}})
for rel, content in json.loads(os.environ.get("FAKE_FIX_WRITE") or "{}").items():
    path = os.path.join(os.getcwd(), rel)          # a fix job edits files in its working directory
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(content)
result = {"type": "result", "subtype": "success", "is_error": mode == "fail", "num_turns": 2,
          "duration_ms": 1500, "total_cost_usd": 0.0123,
          "result": "Skill failed: target missing" if mode == "fail" else "All done",
          "permission_denials": [{"tool_name": "Bash", "tool_input": {"command": "gh api user"}}]}
if "--json-schema" in args and mode == "ok":
    result["structured_output"] = json.loads(os.environ["FAKE_DRAFT"])
emit(result)
sys.exit(1 if mode == "fail" else 0)
'''

FAKE_GH = r'''#!PYTHON
import json, os, sys
args = sys.argv[1:]
if args[:2] == ["auth", "token"]:
    user = args[args.index("--user") + 1]
    if user not in os.environ.get("FAKE_GH_KEYRING", "iaohkut,other-account").split(","):
        print(f"no oauth token found for github.com account {user}", file=sys.stderr); sys.exit(1)
    print("tok-for-" + user); sys.exit(0)
if args[:2] == ["api", "user"]:
    tok = os.environ.get("GH_TOKEN", "")
    print(tok[len("tok-for-"):] if tok.startswith("tok-for-") else os.environ.get("FAKE_GH_ENV_LOGIN", "someone-else"))
    sys.exit(0)
if args and args[0] == "api" and args[-1].endswith("/private-vulnerability-reporting"):
    pvr = os.environ.get("FAKE_GH_PVR", "true")
    if pvr == "error":
        print('{"message":"Bad credentials","status":"401"}'); print("gh: Bad credentials (HTTP 401)", file=sys.stderr)
        sys.exit(1)
    print(json.dumps({"enabled": pvr == "true"})); sys.exit(0)
stdin = sys.stdin.read()
with open(os.environ["FAKE_GH_LOG"], "a") as fh:
    fh.write(json.dumps({"argv": args, "stdin": stdin, "GH_TOKEN": os.environ.get("GH_TOKEN"),
                         "GITHUB_TOKEN": os.environ.get("GITHUB_TOKEN")}) + "\n")
mode = os.environ.get("FAKE_GH_MODE") or ("reject" if os.environ.get("FAKE_GH_FAIL") else "ok")
def fail(status, message):
    print(json.dumps({"message": message, "status": str(status)})); print(f"gh: {message} (HTTP {status})", file=sys.stderr)
    sys.exit(1)
if mode == "reject":
    fail(422, "Validation Failed")
if mode == "ratelimit":
    fail(422, "You have reached the limit for new private vulnerability reports. Please try again later.")
if mode == "ratelimit429":
    fail(429, "Too Many Requests")
if mode == "ratelimit_api":
    fail(403, "API rate limit exceeded for user ID 1.")
if mode == "server":
    fail(502, "Bad Gateway")
if mode == "noghsa":
    print("{}"); sys.exit(0)
dest = args[args.index("POST") + 1].split("/")[1:3]
print(json.dumps({"ghsa_id": "GHSA-test-1234-abcd",
                  "html_url": f"https://github.com/{dest[0]}/{dest[1]}/security/advisories/GHSA-test-1234-abcd"}))
'''

FAKE_DOCKER = r"""#!PYTHON
import json, os, signal, sys
args = sys.argv[1:]
state = os.environ["FAKE_DOCKER_STATE"]
images = [i for i in os.environ.get("FAKE_DOCKER_IMAGES", "").split(",") if i]
def record(entry):
    with open(os.path.join(state, "docker.log"), "a") as fh:
        fh.write(json.dumps(entry) + "\n")
if args[:2] == ["image", "inspect"]:
    sys.exit(0 if args[2] in images else 1)
if args[:2] == ["rm", "-f"]:
    record({"rm": args[2]})
    try:
        os.kill(int(open(os.path.join(state, args[2] + ".pid")).read()), signal.SIGTERM)
    except (OSError, ValueError):
        pass
    sys.exit(0)
assert args[0] == "run", args
image_at = next(i for i, a in enumerate(args) if a in images)
opts, cmd = args[1:image_at], args[image_at + 1:]
env, workdir, name = {"PATH": "/usr/bin:/bin"}, "/", None
for i, a in enumerate(opts):
    if a == "-e":
        k, _, v = opts[i + 1].partition("=")
        env[k] = v if _ else os.environ.get(k, "")
    elif a == "-w":
        workdir = opts[i + 1]
    elif a == "--name":
        name = opts[i + 1]
env.update({k: v for k, v in os.environ.items() if k.startswith("FAKE_")})   # test plumbing only
record({"run": args, "client_env": dict(os.environ)})
open(os.path.join(state, name + ".pid"), "w").write(str(os.getpid()))
os.chdir(workdir)
os.execve(os.environ["FAKE_CLAUDE_BIN"], [os.environ["FAKE_CLAUDE_BIN"]] + cmd[1:], env)
"""

DRAFT = {
    "summary": "SQL injection in report search via q parameter",
    "description": "## Vulnerability Details\n\n**File**: `app/Http/Controllers/DemoController.php`\n\n<script>alert(1)</script>",
    "severity": "critical",
    "cvss_vector": "",
    "cwe_ids": ["CWE-89"],
    "ecosystem": "composer",
    "package_name": "example-org/demo-ledger",
    "vulnerable_version_range": "<= 2.4.1",
    "patched_versions": "",
    "vulnerable_functions": ["ReportController::search"],
}


def install(directory: Path) -> dict[str, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, source in (("claude", FAKE_CLAUDE), ("gh", FAKE_GH), ("docker", FAKE_DOCKER)):
        path = directory / name
        path.write_text(source.replace("PYTHON", sys.executable, 1))
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        paths[name] = path
    paths["claude_log"] = directory / "claude.log"
    paths["gh_log"] = directory / "gh.log"
    return paths


def records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def env_for(paths: dict, **extra) -> dict:
    return {"FAKE_CLAUDE_LOG": str(paths["claude_log"]), "FAKE_DRAFT": json.dumps(DRAFT), **extra}


__all__ = ["install", "records", "env_for", "DRAFT", "os"]
