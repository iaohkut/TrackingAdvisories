"""Runner jobs in containers, with a fake `docker` that records what it was asked to run."""
import json
import sqlite3
import sys
import time
from datetime import date
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests import demo_data, fakes
from vuln_tracker import container, runner
from vuln_tracker.app import create_app
from vuln_tracker.runner import RunnerConfig
from vuln_tracker.store import Store

BASE = "http://127.0.0.1"
IMAGE = "vuln-tracker-job:test"


@pytest.fixture
def root(tmp_path):
    return demo_data.build(tmp_path / "targets", date(2026, 12, 19))


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "data")


@pytest.fixture
def env(tmp_path, monkeypatch):
    bins = fakes.install(tmp_path / "bin")
    state = tmp_path / "docker-state"
    state.mkdir()
    creds = tmp_path / "credentials.json"
    creds.write_text(json.dumps({
        "claudeAiOauth": {"accessToken": "at-123", "refreshToken": "rt-SECRET",
                          "expiresAt": int((time.time() + 3600) * 1000)},
        "mcpOAuth": {"gmail": {"token": "mcp-SECRET"}},
    }))
    commands = tmp_path / "commands"
    commands.mkdir()
    (commands / "vuln-status.md").write_text("# skill")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_server_env_token")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/user/1000/ssh-agent")
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    return {"bins": bins, "state": state, "creds": creds, "commands": commands, "tmp": tmp_path, "mp": monkeypatch}


def config(env, mode="ok", images=IMAGE, **kw):
    extra = fakes.env_for(env["bins"], FAKE_CLAUDE_MODE=mode, FAKE_CLAUDE_BIN=str(env["bins"]["claude"]),
                          FAKE_DOCKER_STATE=str(env["state"]), FAKE_DOCKER_IMAGES=images)
    return RunnerConfig(claude_bin=sys.executable,      # any ELF: the host binary is only mounted
                        docker_bin=str(env["bins"]["docker"]), image=IMAGE, timeout=30,
                        credentials_file=env["creds"], commands_dir=env["commands"], extra_env=extra, **kw)


def client(env, root, store, cfg):
    # the fake docker reads its settings from its own environment (the docker client env)
    for k, v in cfg.extra_env.items():
        env["mp"].setenv(k, v)
    return TestClient(create_app([root], store, runner_config=cfg), base_url=BASE, follow_redirects=False)


def post(c, url, **data):
    c.get("/")
    return c.post(url, headers={"Origin": BASE}, data={"csrf": c.cookies.get("vt_csrf"), **data})


def wait(store, job_id, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        job = store.job(job_id)
        if job["status"] in runner.FINISHED:
            return job
        time.sleep(0.05)
    raise AssertionError(store.job(job_id))


def start(c, **data):
    r = post(c, "/p/demo-ledger/jobs", **data)
    assert r.status_code == 303, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


def docker_log(env):
    path = env["state"] / "docker.log"
    return [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []


def opt_values(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


# ── the container ────────────────────────────────────────────────────────

def test_status_job_runs_in_a_locked_down_container(root, store, env):
    with client(env, root, store, config(env)) as c:
        job = wait(store, start(c, kind="status"))
        page = c.get(f"/jobs/{job['id']}").text
    assert job["status"] == "succeeded" and job["isolation"] == "container"
    [run] = [e for e in docker_log(env) if "run" in e]
    argv = run["run"]
    image_at = argv.index(IMAGE)
    opts, cmd = argv[:image_at], argv[image_at + 1:]
    for flag in ("--rm", "--read-only", "--init"):
        assert flag in opts
    assert opt_values(opts, "--cap-drop") == ["ALL"]
    assert opt_values(opts, "--security-opt") == ["no-new-privileges"]
    assert opt_values(opts, "--name") == [f"vt-job-{job['id']}"]
    import os
    assert opt_values(opts, "--user") == [f"{os.getuid()}:{os.getgid()}"]
    mounts = opt_values(opts, "--mount")
    target = (root / "demo-ledger").resolve()
    assert mounts == [
        f"type=bind,src={Path(sys.executable).resolve()},dst=/usr/local/bin/claude,readonly",
        f"type=bind,src={env['commands'].resolve()},dst=/home/runner/.claude/commands,readonly",
        f"type=bind,src={target},dst={target},readonly",            # /vuln-status cannot write
    ]
    assert not any("docker.sock" in a or "/run/user" in a or ".ssh" in a for a in argv)
    # the credential travels in the docker client's environment, never in argv
    # VULN_TARGETS: the folder holding the target, which is mounted at its own path, so the skills
    # find the target by name exactly as on the host
    assert opt_values(opts, "-e") == ["HOME=/home/runner", "CLAUDE_CODE_TMPDIR=/claude-tmp",
                                      "DISABLE_AUTOUPDATER=1", f"VULN_TARGETS={root.resolve()}",
                                      "CLAUDE_CODE_OAUTH_TOKEN"]
    assert f"/claude-tmp:rw,exec,size=512m,uid={os.getuid()},gid={os.getgid()},mode=0700" in opt_values(opts, "--tmpfs")
    assert "at-123" not in json.dumps(argv)
    client_env = run["client_env"]
    assert client_env["CLAUDE_CODE_OAUTH_TOKEN"] == "at-123"
    for leaked in ("GITHUB_TOKEN", "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS"):
        assert leaked not in client_env
    assert "rt-SECRET" not in json.dumps(run) and "mcp-SECRET" not in json.dumps(run)
    # what claude saw inside
    [call] = fakes.records(env["bins"]["claude_log"])
    assert call["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == "at-123" and call["env"]["HOME"] == "/home/runner"
    assert call["env"]["GITHUB_TOKEN"] is None and call["env"]["SSH_AUTH_SOCK"] is None
    assert cmd[:3] == ["claude", "-p", "/vuln-status demo-ledger"]
    assert "container cô lập" in cmd[cmd.index("--append-system-prompt") + 1]
    assert "vt-job-" in page and "container" in page


def test_report_job_gets_a_writable_target(root, store, env):
    with client(env, root, store, config(env)) as c:
        wait(store, start(c, kind="report"))
    [run] = [e for e in docker_log(env) if "run" in e]
    target = (root / "demo-ledger").resolve()
    assert f"type=bind,src={target},dst={target}" in opt_values(run["run"], "--mount")


def test_token_file_is_preferred(root, store, env):
    token_file = env["tmp"] / "claude-token"
    token_file.write_text("sk-ant-oat01-long-lived\n")
    with client(env, root, store, config(env, claude_token_file=token_file)) as c:
        wait(store, start(c, kind="status"))
    [call] = fakes.records(env["bins"]["claude_log"])
    assert call["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == "sk-ant-oat01-long-lived"


def test_cancel_removes_the_container(root, store, env):
    with client(env, root, store, config(env, mode="slow")) as c:
        job_id = start(c, kind="status")
        end = time.time() + 10
        while store.job(job_id)["status"] != "running" and time.time() < end:
            time.sleep(0.05)
        time.sleep(0.3)
        assert post(c, f"/jobs/{job_id}/cancel").status_code == 303
        job = wait(store, job_id)
    assert job["status"] == "cancelled"
    assert {"rm": f"vt-job-{job_id}"} in docker_log(env)


# ── what is refused before a job is created ──────────────────────────────

def test_lab_is_off_in_container_mode(root, store, env):
    with client(env, root, store, config(env)) as c:
        page = c.get("/p/demo-ledger/f/VULN-003").text
        r = post(c, "/p/demo-ledger/jobs", kind="lab", finding_id="VULN-003")
    assert "--lab-on-host" in page and "disabled" in page
    assert r.status_code == 400 and "--lab-on-host" in r.text
    assert store.jobs() == [] and docker_log(env) == []


def test_lab_on_host_runs_without_docker(root, store, env):
    with client(env, root, store, config(env, lab_on_host=True)) as c:
        job = wait(store, start(c, kind="lab", finding_id="VULN-003"))
        assert "KHÔNG cô lập" in c.get("/p/demo-ledger/f/VULN-003").text
    assert job["isolation"] == "host" and [e for e in docker_log(env) if "run" in e] == []


def test_missing_image_is_reported(root, store, env):
    with client(env, root, store, config(env, images="something-else")) as c:
        r = post(c, "/p/demo-ledger/jobs", kind="status")
    assert r.status_code == 400 and "build-image" in r.text and store.jobs() == []


def test_expiring_access_token_is_refused(root, store, env):
    env["creds"].write_text(json.dumps({"claudeAiOauth": {"accessToken": "at-old", "refreshToken": "rt",
                                                          "expiresAt": int((time.time() + 120) * 1000)}}))
    with client(env, root, store, config(env)) as c:
        r = post(c, "/p/demo-ledger/jobs", kind="status")
    assert r.status_code == 400 and "setup-token" in r.text and store.jobs() == []


def test_non_native_claude_is_refused(root, store, env):
    cfg = config(env)
    cfg.claude_bin = str(env["bins"]["claude"])          # a script, not the native binary
    with client(env, root, store, cfg) as c:
        r = post(c, "/p/demo-ledger/jobs", kind="status")
    assert r.status_code == 400 and "native" in r.text


def test_host_isolation_is_still_available(root, store, env):
    cfg = config(env, isolation="host")
    cfg.claude_bin = str(env["bins"]["claude"])
    with client(env, root, store, cfg) as c:
        job = wait(store, start(c, kind="status"))
    assert job["isolation"] == "host" and docker_log(env) == []


# ── pieces ───────────────────────────────────────────────────────────────

def test_paths_with_commas_are_refused(tmp_path):
    with pytest.raises(container.ContainerError):
        container.run_args(docker_bin="docker", image="i", job_id=1, target=tmp_path / "a,b", writable=False,
                           auth_var="X", claude_binary=Path(sys.executable), commands_dir=None,
                           memory="1g", cpus="1")


def test_jobs_table_migration(tmp_path):
    data = tmp_path / "old"
    data.mkdir()
    db = sqlite3.connect(data / "tracker.db")
    db.execute("CREATE TABLE jobs (id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, actor TEXT NOT NULL, "
               "project TEXT NOT NULL, slug TEXT NOT NULL, finding_id TEXT, kind TEXT NOT NULL, prompt TEXT NOT NULL, "
               "status TEXT NOT NULL, started_at TEXT, finished_at TEXT, exit_code INTEGER, cost_usd REAL, error TEXT)")
    db.execute("INSERT INTO jobs (created_at, actor, project, slug, kind, prompt, status) "
               "VALUES ('t', 'web', '/x', 'x', 'status', 'p', 'succeeded')")
    db.commit()
    db.close()
    store = Store(data)
    assert store.job(1)["isolation"] is None
    assert store.job(store.create_job("web", Path("/x"), "x", None, "status", "p", isolation="container"))["isolation"] == "container"
