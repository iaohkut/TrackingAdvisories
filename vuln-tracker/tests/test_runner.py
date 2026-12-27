import json
import time
from datetime import date

import pytest
from fastapi.testclient import TestClient

from tests import demo_data, fakes
from vuln_tracker import advisory, runner, scanner
from vuln_tracker.advisory import SubmitConfig
from vuln_tracker.app import create_app
from vuln_tracker.runner import RunnerConfig
from vuln_tracker.store import Store

TODAY = date(2026, 12, 19)
BASE = "http://127.0.0.1"


@pytest.fixture
def root(tmp_path):
    return demo_data.build(tmp_path / "targets", TODAY)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "data")


@pytest.fixture
def bins(tmp_path, monkeypatch):
    paths = fakes.install(tmp_path / "bin")
    monkeypatch.setenv("FAKE_GH_LOG", str(paths["gh_log"]))
    # tokens present in the server's own environment must never reach a job or the default gh account
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_server_env_token")
    monkeypatch.setenv("VULN_TRACKER_TOKEN", "vt_cli_token")
    return paths


def make_client(root, store, bins, mode="ok", submit_repos=("iaohkut/TrackingAdvisories",), account="iaohkut"):
    app = create_app([root], store,
                     runner_config=RunnerConfig(claude_bin=str(bins["claude"]), timeout=30, isolation="host",
                                                extra_env=fakes.env_for(bins, FAKE_CLAUDE_MODE=mode)),
                     submit_config=SubmitConfig(repos=list(submit_repos), account=account, gh_bin=str(bins["gh"])))
    return TestClient(app, base_url=BASE, follow_redirects=False)


def csrf_of(c):
    c.get("/")
    return c.cookies.get("vt_csrf")


def post(c, url, **data):
    return c.post(url, headers={"Origin": BASE}, data={"csrf": csrf_of(c), **data})


def wait(store, job_id, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        job = store.job(job_id)
        if job["status"] in runner.FINISHED:
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish: {store.job(job_id)}")


def start(c, slug="demo-ledger", **data):
    r = post(c, f"/p/{slug}/jobs", **data)
    assert r.status_code == 303, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


def load(root, slug):
    return next(p for p in scanner.load_all([root], TODAY) if p.slug == slug)


# ── runner ───────────────────────────────────────────────────────────────

def test_job_runs_sandboxed(root, store, bins):
    with make_client(root, store, bins) as c:
        job = wait(store, start(c, kind="status"))
        assert job["status"] == "succeeded" and job["cost_usd"] == 0.0123
        [call] = fakes.records(bins["claude_log"])
        argv = call["argv"]
        assert argv[:2] == ["-p", "/vuln-status demo-ledger"]
        for flag in ("--strict-mcp-config", "--no-session-persistence"):
            assert flag in argv
        assert argv[argv.index("--permission-mode") + 1] == "dontAsk"
        allowed = argv[argv.index("--allowedTools") + 1: argv.index("--disallowedTools")]
        assert allowed == ["Bash", "Read", "Glob", "Grep"]
        denied = argv[argv.index("--disallowedTools") + 1: argv.index("--strict-mcp-config")]
        assert {"Bash(gh:*)", "Bash(/usr/bin/gh:*)", "Bash(msmtp:*)", "Bash(git push:*)"} <= set(denied)
        context = argv[argv.index("--append-system-prompt") + 1]
        assert str(root / "demo-ledger") in context and "không submit advisory" in context.lower()
        assert call["cwd"] == str(root / "demo-ledger")
        env = call["env"]
        assert env["GITHUB_TOKEN"] is None and env["GH_TOKEN"] is None and env["VULN_TRACKER_TOKEN"] is None
        assert env["GH_CONFIG_DIR"] == str(store.data_dir / "sandbox" / "gh")
        assert env["VULN_TARGETS"] == str(root.resolve())      # skills find "demo-ledger" by name
        assert env["GIT_SSH_COMMAND"] == "false" and env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["DBUS_SESSION_BUS_ADDRESS"] == f"unix:path={store.data_dir / 'sandbox' / 'no-dbus'}"

        page = c.get(f"/jobs/{job['id']}").text
        assert "Xong" in page and "cat findings/findings.json" in page
        assert "&lt;b&gt;Reading&lt;/b&gt;" in page                 # model text is escaped
        assert "Bị chặn: Bash: gh api user" in page                  # permission denials are shown


def test_only_safe_kinds_exist():
    assert set(runner.JOB_KINDS) == {"status", "report", "lab", "advisory_draft", "fix_branch"}
    assert runner.JOB_KINDS["advisory_draft"].tools == ["Read", "Glob", "Grep"]
    # the fix job edits files but cannot run anything (no git, no gh): the tracker commits
    assert runner.JOB_KINDS["fix_branch"].tools == ["Read", "Write", "Edit", "Glob", "Grep"]
    assert not runner.JOB_KINDS["fix_branch"].writes_target


@pytest.mark.parametrize("data", [{"kind": "pr"}, {"kind": "email"}, {"kind": "full"}, {"kind": "lab"},
                                  {"kind": "lab", "finding_id": "VULN-999"}])
def test_bad_job_requests(root, store, bins, data):
    with make_client(root, store, bins) as c:
        assert post(c, "/p/demo-ledger/jobs", **data).status_code in (400, 404)
    assert store.jobs() == []


def test_job_needs_csrf(root, store, bins):
    with make_client(root, store, bins) as c:
        csrf_of(c)
        r = c.post("/p/demo-ledger/jobs", headers={"Origin": "https://evil.example"},
                   data={"csrf": c.cookies.get("vt_csrf"), "kind": "status"})
        assert r.status_code == 403 and store.jobs() == []


def test_lab_prompt_and_tools(root, store, bins):
    with make_client(root, store, bins) as c:
        wait(store, start(c, kind="lab", finding_id="VULN-003"))
    argv = fakes.records(bins["claude_log"])[0]["argv"]
    assert argv[1] == "/vuln-lab demo-ledger VULN-003"
    assert argv[argv.index("--allowedTools") + 1: argv.index("--disallowedTools")] == runner.EDIT_TOOLS


def test_advisory_draft_job_writes_draft(root, store, bins):
    with make_client(root, store, bins) as c:
        job = wait(store, start(c, kind="advisory_draft", finding_id="VULN-002"))
        assert job["status"] == "succeeded"
        argv = fakes.records(bins["claude_log"])[0]["argv"]
        assert json.loads(argv[argv.index("--json-schema") + 1]) == advisory.DRAFT_SCHEMA
        assert argv[argv.index("--allowedTools") + 1: argv.index("--disallowedTools")] == ["Read", "Glob", "Grep"]
        draft = json.loads((root / "demo-ledger" / "report" / "VULN-002-advisory-draft.json").read_text())
        assert draft["summary"] == fakes.DRAFT["summary"] and draft["cwe_ids"] == ["CWE-89"]
        assert "Đọc và duyệt bản nháp" in c.get(f"/jobs/{job['id']}").text
        page = c.get("/p/demo-ledger/f/VULN-002/advisory").text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "<script>alert(1)" not in page
        assert "[TEST] SQL injection" in page


@pytest.mark.parametrize("mode, error", [("fail", "Skill failed"), ("crash", "mã 2")])
def test_failed_jobs(root, store, bins, mode, error):
    with make_client(root, store, bins, mode=mode) as c:
        job = wait(store, start(c, kind="status"))
    assert job["status"] == "failed" and error in job["error"]


def test_cancel_kills_the_process(root, store, bins):
    with make_client(root, store, bins, mode="slow") as c:
        job_id = start(c, kind="status")
        end = time.time() + 10
        while store.job(job_id)["status"] != "running" and time.time() < end:
            time.sleep(0.05)
        time.sleep(0.3)
        t0 = time.time()
        assert post(c, f"/jobs/{job_id}/cancel").status_code == 303
        job = wait(store, job_id)
        assert job["status"] == "cancelled" and time.time() - t0 < 12


def test_stream(root, store, bins):
    with make_client(root, store, bins) as c:
        job = wait(store, start(c, kind="status"))
        body = c.get(f"/jobs/{job['id']}/stream").text
        assert "event: done" in body and '"kind": "tool"' in body and '"kind": "result"' in body
        # resuming after the last line only sends "done"
        last = len(runner.read_lines(runner.Runner(store, RunnerConfig()).log_path(job["id"]))) - 1
        assert c.get(f"/jobs/{job['id']}/stream?after={last}").text.startswith("event: done")


def test_unfinished_jobs_are_marked_interrupted_on_start(store, root):
    job_id = store.create_job("web", root / "demo-ledger", "demo-ledger", None, "status", "/vuln-status x")
    runner.Runner(store, RunnerConfig()).start()
    assert store.job(job_id)["status"] == "interrupted"


def test_render_events():
    lines = [json.dumps(e) for e in [
        {"type": "system", "subtype": "init", "model": "m", "cwd": "/t"},
        {"type": "system", "subtype": "thinking_tokens"},
        {"type": "assistant", "message": {"content": [{"type": "thinking"}, {"type": "text", "text": "hi"}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "content": [{"type": "text", "text": "out"}],
                                                  "is_error": True}]}},
        {"type": "result", "is_error": False, "result": "done", "num_turns": 1, "duration_ms": 2000},
    ]] + ["not json"]
    items = runner.render_events(lines)
    assert [i["kind"] for i in items] == ["info", "text", "error", "result"]
    assert items[2]["text"] == "out" and items[3]["meta"].startswith("1 lượt · 2 giây")


# ── advisory submission ──────────────────────────────────────────────────

def save_draft(store, root, fid="VULN-002", **override):
    return advisory.save_draft(store, load(root, "demo-ledger"), fid, {**fakes.DRAFT, **override}, "t")


def submit_form(c, destination="iaohkut/TrackingAdvisories", confirm=None, reviewed="yes", method="draft"):
    return post(c, "/p/demo-ledger/f/VULN-002/advisory/submit", destination=destination,
                confirm=destination if confirm is None else confirm, reviewed=reviewed, method=method)


def test_test_submission(root, store, bins):
    save_draft(store, root)
    before = (root / "demo-ledger" / "findings" / "findings.json").read_bytes()
    with make_client(root, store, bins) as c:
        r = submit_form(c)
        assert r.status_code == 303, r.text
        page = c.get(r.headers["location"]).text
    [call] = fakes.records(bins["gh_log"])
    assert call["argv"] == ["api", "--method", "POST", "repos/iaohkut/TrackingAdvisories/security-advisories",
                            "--input", "-"]
    assert call["GH_TOKEN"] == "tok-for-iaohkut" and call["GITHUB_TOKEN"] is None
    payload = json.loads(call["stdin"])
    assert payload["summary"].startswith("[TEST] SQL injection")
    assert payload["description"].startswith("> **TEST submission from Vuln Tracker**")
    assert payload["severity"] == "critical" and "cvss_vector_string" not in payload
    assert payload["vulnerabilities"] == [{"package": {"ecosystem": "composer", "name": "example-org/demo-ledger"},
                                           "vulnerable_version_range": "<= 2.4.1",
                                           "vulnerable_functions": ["ReportController::search"]}]
    # a test submission never marks the real finding as disclosed
    assert (root / "demo-ledger" / "findings" / "findings.json").read_bytes() == before
    [s] = store.submissions(root / "demo-ledger", "VULN-002")
    assert s["ok"] and s["mode"] == "test" and s["ghsa_id"] == "GHSA-test-1234-abcd"
    assert "GHSA-test-1234-abcd" in page and "THỬ" in page


def test_duplicate_submission_is_refused(root, store, bins):
    save_draft(store, root)
    with make_client(root, store, bins) as c:
        assert submit_form(c).status_code == 303
        r = submit_form(c)
    assert r.status_code == 409 and "không submit trùng" in r.text
    assert len(fakes.records(bins["gh_log"])) == 1


@pytest.mark.parametrize("destination", ["some-org/some-app", "example-org/demo-ledger", "evil/../x"])
def test_destination_outside_allow_list_is_refused(root, store, bins, destination):
    save_draft(store, root)
    with make_client(root, store, bins) as c:
        r = submit_form(c, destination=destination)
    assert r.status_code == 400 and fakes.records(bins["gh_log"]) == []
    assert store.submissions(root / "demo-ledger") == []


def test_submit_disabled_without_allow_list(root, store, bins):
    save_draft(store, root)
    with make_client(root, store, bins, submit_repos=()) as c:
        assert "Submit đang tắt" in c.get("/p/demo-ledger/f/VULN-002/advisory").text
        assert submit_form(c).status_code == 400
    assert fakes.records(bins["gh_log"]) == []


@pytest.mark.parametrize("kwargs", [{"confirm": "iaohkut/other"}, {"reviewed": ""}])
def test_submit_needs_explicit_confirmation(root, store, bins, kwargs):
    save_draft(store, root)
    with make_client(root, store, bins) as c:
        r = submit_form(c, **kwargs)
    assert r.status_code == 400 and fakes.records(bins["gh_log"]) == []


def test_submit_needs_a_draft(root, store, bins):
    with make_client(root, store, bins) as c:
        r = submit_form(c)
    assert r.status_code == 400 and fakes.records(bins["gh_log"]) == []


def test_real_submission_updates_findings(root, store, bins):
    """Only when the target's own repository is explicitly allow-listed."""
    save_draft(store, root, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N")
    with make_client(root, store, bins, submit_repos=("example-org/demo-ledger",)) as c:
        assert submit_form(c, destination="example-org/demo-ledger", method="report").status_code == 303
    [call] = fakes.records(bins["gh_log"])
    assert call["argv"][3] == "repos/example-org/demo-ledger/security-advisories/reports"
    payload = json.loads(call["stdin"])
    assert not payload["summary"].startswith("[TEST]") and "severity" not in payload
    assert payload["cvss_vector_string"].startswith("CVSS:3.1/")
    f = load(root, "demo-ledger").finding("VULN-002")
    assert f.get("status") == "DISCLOSED" and f.get("advisory_url").endswith("GHSA-test-1234-abcd")


def test_env_only_account_is_used_when_it_is_the_right_login(root, store, bins, monkeypatch):
    """example-reporter is only available through GITHUB_TOKEN, not gh's keyring."""
    monkeypatch.setenv("FAKE_GH_ENV_LOGIN", "example-reporter")
    save_draft(store, root)
    with make_client(root, store, bins, account="example-reporter") as c:
        assert submit_form(c, method="report").status_code == 303
    [call] = fakes.records(bins["gh_log"])
    assert call["GH_TOKEN"] == "ghp_server_env_token" and call["GITHUB_TOKEN"] is None


def test_token_of_another_account_is_refused(root, store, bins, monkeypatch):
    monkeypatch.setenv("FAKE_GH_ENV_LOGIN", "example-reporter")   # GITHUB_TOKEN's real owner
    save_draft(store, root)
    with make_client(root, store, bins, account="someone-not-logged-in") as c:
        r = submit_form(c)
    assert r.status_code == 400 and "không phải someone-not-logged-in" in r.text
    assert fakes.records(bins["gh_log"]) == []                             # nothing was POSTed


def test_gh_failure_is_recorded(root, store, bins, monkeypatch):
    monkeypatch.setenv("FAKE_GH_FAIL", "1")
    save_draft(store, root)
    with make_client(root, store, bins) as c:
        r = submit_form(c)
    assert r.status_code == 400 and "HTTP 422" in r.text
    [s] = store.submissions(root / "demo-ledger", "VULN-002")
    assert not s["ok"] and "422" in s["error"]


@pytest.mark.parametrize("override, message", [
    ({"severity": "urgent"}, "severity"),
    ({"ecosystem": "cargo"}, "ecosystem"),
    ({"cvss_vector": "9.8"}, "cvss_vector"),
    ({"cwe_ids": ["79"]}, "cwe_ids"),
    ({"summary": " "}, "summary"),
])
def test_draft_validation(root, store, override, message):
    with pytest.raises(advisory.AdvisoryError, match=message):
        save_draft(store, root, **override)


def test_draft_form_round_trip(root, store, bins):
    with make_client(root, store, bins) as c:
        r = post(c, "/p/demo-ledger/f/VULN-002/advisory", **{**fakes.DRAFT, "cwe_ids": "CWE-89, CWE-564",
                                                                "vulnerable_functions": ""})
        assert r.status_code == 303
        r = post(c, "/p/demo-ledger/f/VULN-002/advisory", **{**fakes.DRAFT, "severity": "nope", "cwe_ids": ""})
        assert r.status_code == 400 and "severity" in r.text
    draft = advisory.load_draft(load(root, "demo-ledger"), "VULN-002")
    assert draft["cwe_ids"] == ["CWE-89", "CWE-564"] and draft["vulnerable_functions"] == []
