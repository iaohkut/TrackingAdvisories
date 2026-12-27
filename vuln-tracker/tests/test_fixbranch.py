"""Fix branches (the local half of /vuln-pr), the PVR check before a private report, the
disclosure timeline, and the per-finding actions on the target page."""
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests import demo_data, fakes
from vuln_tracker import advisory, fixbranch, pvr_queue, runner, scanner
from vuln_tracker.advisory import SubmitConfig
from vuln_tracker.app import create_app
from vuln_tracker.runner import RunnerConfig
from vuln_tracker.store import Store

TODAY = date(2026, 12, 19)
BASE = "http://127.0.0.1"
IMAGE = "vuln-tracker-job:test"
BRANCH = "fix/vuln-002-sqli-report-search"
SOURCE = "app/Http/Controllers/ReportController.php"
COMMIT = {"fixed": True, "commit_title": "Fix SQL injection in report search (CWE-89)",
          "commit_body": "Bind q as a parameter instead of concatenating it into the query.",
          "summary": "Dùng tham số cho q trong ReportController::search", "files_changed": [SOURCE]}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def root(tmp_path):
    """The demo target as a real git clone: source tracked, findings/ report/ catalog/ untracked."""
    root = demo_data.build(tmp_path / "targets", TODAY)
    t = root / "demo-ledger"
    shutil.rmtree(t / ".git")
    (t / "app/Http/Controllers").mkdir(parents=True)
    (t / SOURCE).write_text("<?php\n$sql = \"SELECT * FROM r WHERE name = '\" . $q . \"'\";\n")
    git(t, "init", "-q", "-b", "main")
    git(t, "config", "user.name", "Test Researcher")
    git(t, "config", "user.email", "researcher@example.test")
    git(t, "remote", "add", "origin", "https://github.com/example-org/demo-ledger.git")
    git(t, "add", "app")
    git(t, "commit", "-q", "-m", "v2.4.1")
    return root


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "data")


@pytest.fixture
def bins(tmp_path, monkeypatch):
    paths = fakes.install(tmp_path / "bin")
    monkeypatch.setenv("FAKE_GH_LOG", str(paths["gh_log"]))
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_server_env_token")
    monkeypatch.setenv("VULN_COAUTHOR", "Example Person <1+example@users.noreply.github.com>")
    return paths


FIXED = {SOURCE: "<?php\n$sql = 'SELECT * FROM r WHERE name = ?';\n$stmt->execute([$q]);\n"}


def make_client(root, store, bins, write=FIXED, output=COMMIT, repos=("iaohkut/TrackingAdvisories",), **extra):
    env = fakes.env_for(bins, FAKE_DRAFT=json.dumps(output), FAKE_FIX_WRITE=json.dumps(write), **extra)
    app = create_app([root], store,
                     runner_config=RunnerConfig(claude_bin=str(bins["claude"]), timeout=30, isolation="host",
                                                extra_env=env),
                     submit_config=SubmitConfig(repos=list(repos), account="iaohkut", gh_bin=str(bins["gh"])))
    return TestClient(app, base_url=BASE, follow_redirects=False)


def post(c, url, **data):
    c.get("/")
    return c.post(url, headers={"Origin": BASE}, data={"csrf": c.cookies.get("vt_csrf"), **data})


def wait(store, job_id, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        job = store.job(job_id)
        if job["status"] in runner.FINISHED:
            return job
        time.sleep(0.05)
    raise AssertionError(store.job(job_id))


def start_fix(c, fid="VULN-002"):
    r = post(c, "/p/demo-ledger/jobs", kind="fix_branch", finding_id=fid)
    assert r.status_code == 303, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


def load(root):
    return next(p for p in scanner.load_all([root], TODAY) if p.slug == "demo-ledger")


def branches(t):
    return git(t, "branch", "--format=%(refname:short)").split()


# ── fix branch job ───────────────────────────────────────────────────────

def test_fix_job_commits_on_its_own_branch_and_leaves_the_checkout_alone(root, store, bins):
    t = root / "demo-ledger"
    before = (t / SOURCE).read_text()
    with make_client(root, store, bins) as c:
        job = wait(store, start_fix(c))
        assert job["status"] == "succeeded", job
        diff_page = c.get("/p/demo-ledger/f/VULN-002/fix").text
        finding_page = c.get("/p/demo-ledger/f/VULN-002").text
    # the user's checkout: same branch, same files, nothing staged
    assert git(t, "rev-parse", "--abbrev-ref", "HEAD").strip() == "main"
    assert (t / SOURCE).read_text() == before and git(t, "status", "--porcelain", "--untracked-files=no") == ""
    # the branch: one commit on top of main, with Claude's message and the co-author trailer
    assert BRANCH in branches(t)
    assert git(t, "rev-list", "--count", f"main..{BRANCH}").strip() == "1"
    message = git(t, "log", "-1", "--format=%B", BRANCH)
    assert message.startswith("Fix SQL injection in report search (CWE-89)\n\nBind q as a parameter")
    assert "Co-Authored-By: Example Person <1+example@users.noreply.github.com>" in message
    assert git(t, "log", "-1", "--format=%an <%ae>", BRANCH).strip() == "Test Researcher <researcher@example.test>"
    assert git(t, "show", f"{BRANCH}:{SOURCE}") == FIXED[SOURCE]
    assert git(t, "diff", "--name-only", f"main..{BRANCH}").split() == [SOURCE]
    # cleaned up: no worktree left, nothing pushed (there is no remote branch)
    assert git(t, "worktree", "list", "--porcelain").count("worktree ") == 1
    assert not any((store.data_dir / "worktrees").rglob("*.json"))
    assert git(t, "branch", "-r") == ""
    # recorded
    assert load(root).finding("VULN-002").get("fix_branch") == BRANCH
    [ev] = [e for e in store.events(t, "VULN-002") if e["action"] == "fix_branch"]
    assert ev["detail"]["branch"] == BRANCH and ev["detail"]["files"] == [SOURCE]
    # what Claude was given: file tools only, the worktree as its working directory
    [call] = fakes.records(bins["claude_log"])
    argv = call["argv"]
    allowed = argv[argv.index("--allowedTools") + 1: argv.index("--disallowedTools")]
    assert allowed == ["Read", "Write", "Edit", "Glob", "Grep"]
    worktree = str((store.data_dir / "worktrees" / "demo-ledger" / "VULN-002").resolve())
    assert call["cwd"] == worktree and worktree in argv[argv.index("--add-dir"):]
    assert BRANCH in argv[1] and "không push" in argv[1]
    assert json.loads(argv[argv.index("--json-schema") + 1])["required"][0] == "fixed"
    # review on the web
    assert "+$stmt-&gt;execute([$q]);" in diff_page and "Fix SQL injection in report search" in diff_page
    assert BRANCH in finding_page and "xem diff" in finding_page


def test_fix_job_ignores_hooks_and_a_tampered_git_pointer(root, store, bins, tmp_path):
    """The job could write into its worktree (including the .git pointer file); the host-side commit
    must not run repository hooks or follow that pointer somewhere else."""
    t = root / "demo-ledger"
    marker = tmp_path / "hook-ran"
    hook = t / ".git" / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    evil = tmp_path / "evil-gitdir"
    write = {**FIXED, ".git": f"gitdir: {evil}\n"}
    with make_client(root, store, bins, write=write) as c:
        job = wait(store, start_fix(c))
    assert job["status"] == "succeeded", job
    assert not marker.exists() and not evil.exists()
    assert git(t, "show", f"{BRANCH}:{SOURCE}") == FIXED[SOURCE]


def test_no_fix_means_no_branch(root, store, bins):
    t = root / "demo-ledger"
    output = {**COMMIT, "fixed": False, "summary": "Không tìm thấy chỗ sửa an toàn"}
    with make_client(root, store, bins, write={}, output=output) as c:
        job = wait(store, start_fix(c))
    assert job["status"] == "failed" and "Không tìm thấy chỗ sửa an toàn" in job["error"]
    assert branches(t) == ["main"]
    assert not load(root).finding("VULN-002").get("fix_branch")
    assert git(t, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_claimed_fix_without_changes_fails(root, store, bins):
    with make_client(root, store, bins, write={}) as c:
        job = wait(store, start_fix(c))
    assert job["status"] == "failed" and "không có file nào thay đổi" in job["error"]
    assert branches(root / "demo-ledger") == ["main"]


@pytest.mark.parametrize("setup, fid, message", [
    (None, "VULN-003", "chưa VERIFIED"),
    ("branch", "VULN-002", "Đã có nhánh"),
    ("field", "VULN-002", "đã có fix_branch"),
    ("nogit", "VULN-002", "không phải bản clone git"),
])
def test_fix_job_refusals(root, store, bins, setup, fid, message):
    t = root / "demo-ledger"
    if setup == "branch":
        git(t, "branch", BRANCH)
    elif setup == "field":
        data = json.loads((t / "findings/findings.json").read_text())
        next(f for f in data["findings"] if f["id"] == "VULN-002")["fix_branch"] = "fix/by-hand"
        (t / "findings/findings.json").write_text(json.dumps(data))
    elif setup == "nogit":
        shutil.rmtree(t / ".git")
    with make_client(root, store, bins) as c:
        r = post(c, "/p/demo-ledger/jobs", kind="fix_branch", finding_id=fid)
    assert r.status_code == 400 and message in r.text
    assert store.jobs() == []


def test_leftovers_of_an_interrupted_job_are_cleaned_at_start(root, store):
    p = load(root)
    plan = fixbranch.prepare(fixbranch.check(p, p.finding("VULN-002"), store.data_dir / "worktrees"))
    assert Path(plan.worktree).is_dir() and BRANCH in branches(root / "demo-ledger")
    runner.Runner(store, RunnerConfig()).start()
    assert not Path(plan.worktree).exists() and branches(root / "demo-ledger") == ["main"]


def test_fix_job_in_a_container_writes_only_its_worktree(root, store, tmp_path, monkeypatch):
    bins = fakes.install(tmp_path / "bin")
    state = tmp_path / "docker-state"
    state.mkdir()
    creds = tmp_path / "credentials.json"
    creds.write_text(json.dumps({"claudeAiOauth": {"accessToken": "at-123",
                                                   "expiresAt": int((time.time() + 3600) * 1000)}}))
    extra = fakes.env_for(bins, FAKE_CLAUDE_BIN=str(bins["claude"]), FAKE_DOCKER_STATE=str(state),
                          FAKE_DOCKER_IMAGES=IMAGE, FAKE_DRAFT=json.dumps(COMMIT), FAKE_FIX_WRITE=json.dumps(FIXED))
    for k, v in extra.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    cfg = RunnerConfig(claude_bin=sys.executable, docker_bin=str(bins["docker"]), image=IMAGE, timeout=30,
                       credentials_file=creds, commands_dir=tmp_path / "none", extra_env=extra)
    with TestClient(create_app([root], store, runner_config=cfg), base_url=BASE, follow_redirects=False) as c:
        job = wait(store, start_fix(c))
    assert job["status"] == "succeeded" and job["isolation"] == "container", job
    [run] = [json.loads(l) for l in (state / "docker.log").read_text().splitlines() if '"run"' in l]
    argv = run["run"]
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
    target = (root / "demo-ledger").resolve()
    worktree = (store.data_dir / "worktrees" / "demo-ledger" / "VULN-002").resolve()
    assert f"type=bind,src={target},dst={target},readonly" in mounts           # .git and findings/ read-only
    assert f"type=bind,src={worktree},dst={worktree}" in mounts                # only the worktree is writable
    assert argv[argv.index("-w") + 1] == str(worktree)
    assert git(root / "demo-ledger", "show", f"{BRANCH}:{SOURCE}") == FIXED[SOURCE]


# ── PVR check before a private report ─────────────────────────────────────

def save_draft(store, root, fid="VULN-002"):
    advisory.save_draft(store, load(root), fid, fakes.DRAFT, "t")


def submit(c, destination="example-org/demo-ledger", method="report", fid="VULN-002"):
    return post(c, f"/p/demo-ledger/f/{fid}/advisory/submit", destination=destination, confirm=destination,
                reviewed="yes", method=method)


def make_due(t):
    """Pretend the rate-limit window has passed."""
    for path in (t / "report" / "pvr-queue").glob("*.json"):
        entry = json.loads(path.read_text())
        entry["not_before"] = "2000-01-01T00:00:00+00:00"
        path.write_text(json.dumps(entry))


@pytest.mark.parametrize("pvr, message", [("false", "chưa bật private vulnerability reporting"),
                                          ("error", "Không kiểm tra được private vulnerability reporting")])
def test_private_report_is_not_sent_without_pvr(root, store, bins, monkeypatch, pvr, message):
    monkeypatch.setenv("FAKE_GH_PVR", pvr)
    save_draft(store, root)
    with make_client(root, store, bins, repos=("example-org/demo-ledger",)) as c:
        r = submit(c)
    assert r.status_code == 400 and message in r.text
    assert fakes.records(bins["gh_log"]) == []                          # nothing was posted
    assert pvr_queue.load_entries(root / "demo-ledger") == []           # and nothing queued
    assert store.submissions(root / "demo-ledger") == []
    assert load(root).finding("VULN-002").get("status") == "CONFIRMED"


def test_draft_advisory_does_not_need_pvr(root, store, bins, monkeypatch):
    """The repository-advisory endpoint is for the repo's own admins and does not use PVR."""
    monkeypatch.setenv("FAKE_GH_PVR", "false")
    save_draft(store, root)
    with make_client(root, store, bins) as c:
        assert submit(c, destination="iaohkut/TrackingAdvisories", method="draft").status_code == 303


def test_queued_report_is_rechecked_before_it_is_sent(root, store, bins, monkeypatch):
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    save_draft(store, root)
    with make_client(root, store, bins, repos=("example-org/demo-ledger",)) as c:
        assert submit(c).status_code == 303
        monkeypatch.setenv("FAKE_GH_MODE", "ok")
        monkeypatch.setenv("FAKE_GH_PVR", "false")
        make_due(root / "demo-ledger")
        r = post(c, "/p/demo-ledger/f/VULN-002/advisory/queue", action="send", repo="example-org/demo-ledger")
    assert r.status_code == 400 and "chưa bật private vulnerability reporting" in r.text
    [entry] = pvr_queue.load_entries(root / "demo-ledger")
    assert entry["attempts"] == 1
    assert len(fakes.records(bins["gh_log"])) == 1          # only the first, rate-limited attempt


# ── timeline and fix_branch on a real submission ──────────────────────────

def test_real_submission_adds_a_timeline_line_and_carries_the_fix_branch(root, store, bins, monkeypatch):
    t = root / "demo-ledger"
    with make_client(root, store, bins, repos=("example-org/demo-ledger",)) as c:
        assert wait(store, start_fix(c))["status"] == "succeeded"
        save_draft(store, root)
        monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
        assert submit(c).status_code == 303
        [entry] = pvr_queue.load_entries(t)
        assert entry["fix_branch"] == BRANCH
        monkeypatch.setenv("FAKE_GH_MODE", "ok")
        make_due(t)
        r = post(c, "/p/demo-ledger/f/VULN-002/advisory/queue", action="send", repo="example-org/demo-ledger")
        assert r.status_code == 303, r.text
    draft = (t / "report" / "VULN-002-CVE-draft.md").read_text()
    queued_row = draft.index("| VULN-002 chưa gửi được (rate limit) — xem report/pvr-queue/")
    sent_row = draft.index("| VULN-002 advisory submitted (private report, by iaohkut): https://github.com/example-org/")
    assert queued_row < sent_row
    f = load(root).finding("VULN-002")
    assert f.get("status") == "DISCLOSED" and f.get("fix_branch") == BRANCH


def test_real_submission_timeline_row(root, store, bins):
    t = root / "demo-ledger"
    save_draft(store, root)
    with make_client(root, store, bins, repos=("example-org/demo-ledger",)) as c:
        assert submit(c).status_code == 303
    draft = (t / "report" / "VULN-002-CVE-draft.md").read_text()
    assert draft.startswith("# CVE draft VULN-002\n\nNot submitted yet.\n")
    assert (f"| {date.today().isoformat()} | VULN-002 advisory submitted (private report, by iaohkut): "
            "https://github.com/example-org/demo-ledger/security/advisories/GHSA-test-1234-abcd |") in draft
    assert any(e["action"] == "timeline" for e in store.events(t, "VULN-002"))


def test_test_submission_leaves_the_timeline_alone(root, store, bins):
    t = root / "demo-ledger"
    before = (t / "report" / "VULN-002-CVE-draft.md").read_text()
    save_draft(store, root)
    with make_client(root, store, bins) as c:
        assert submit(c, destination="iaohkut/TrackingAdvisories").status_code == 303
    assert (t / "report" / "VULN-002-CVE-draft.md").read_text() == before


def test_timeline_insertion_shapes():
    add = advisory.add_timeline_line
    table = "# D\n\n## Disclosure Timeline\n\n| Date | Event |\n|---|---|\n| 1 | a |\n\n## Next\nz\n"
    assert add(table, "2", "b|c") == "# D\n\n## Disclosure Timeline\n\n| Date | Event |\n|---|---|\n| 1 | a |\n| 2 | b\\|c |\n\n## Next\nz\n"
    assert add("# D\n\n## Disclosure Timeline\n- x\n", "2", "y") == "# D\n\n## Disclosure Timeline\n- x\n- 2: y\n"
    assert add("# D\n", "2", "y") == "# D\n\n## Disclosure Timeline\n\n| Date | Event |\n|---|---|\n| 2 | y |\n"


# ── per-finding actions on the target page ────────────────────────────────

def test_target_page_has_submit_and_fix_actions_per_finding(root, store, bins):
    with make_client(root, store, bins) as c:
        page = c.get("/p/demo-ledger").text
    rows = {fid: page.split(f">{fid}</a>", 1)[1].split("</tr>", 1)[0] for fid in ("VULN-001", "VULN-002", "VULN-003")}
    assert 'href="/p/demo-ledger/f/VULN-002/advisory"' in rows["VULN-002"] and "Submit advisory" in rows["VULN-002"]
    assert 'name="kind" value="fix_branch"' in rows["VULN-002"]
    assert "Submit advisory" not in rows["VULN-001"]              # already disclosed
    assert "Submit advisory" not in rows["VULN-003"] and "fix_branch" not in rows["VULN-003"]   # not verified
