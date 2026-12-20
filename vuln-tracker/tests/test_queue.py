"""The queue for reports refused by GitHub's PVR rate limits: module, command line and tracker."""
import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from tests import fakes
from tests.test_runner import BASE, TODAY, bins, load, make_client, post, root, save_draft, store  # noqa: F401
from vuln_tracker import advisory, pvr_queue, scanner
from vuln_tracker.pvr_queue import classify

NOW = pvr_queue.parse_time("2026-12-20T08:00:00+00:00")
OWN = "example-org/demo-ledger"
REPORTER = "example-reporter"
MODULE = Path(pvr_queue.__file__)


# ── classifying gh's answer ───────────────────────────────────────────────

def gh_error(status, message):
    return 1, json.dumps({"message": message, "status": str(status)}), f"gh: {message} (HTTP {status})\n"


@pytest.mark.parametrize("answer, result, window", [
    (gh_error(422, "You have reached the limit for new reports. Please try again later."), "rate_limited", 24),
    (gh_error(429, "Too Many Requests"), "rate_limited", 24),
    (gh_error(403, "You have exceeded a secondary rate limit"), "rate_limited", 1),
    (gh_error(403, "API rate limit exceeded for user ID 1."), "rate_limited", 1),
    (gh_error(422, "Validation Failed"), "rejected", None),
    (gh_error(403, "Resource not accessible by personal access token"), "rejected", None),
    (gh_error(404, "Not Found"), "rejected", None),
    (gh_error(502, "Bad Gateway"), "unknown", None),
    ((1, "", "error connecting to api.github.com\n"), "unknown", None),
    ((0, "{}", ""), "unknown", None),
    ((0, json.dumps({"ghsa_id": "GHSA-x", "html_url": "https://github.com/a/b/security/advisories/GHSA-x"}), ""),
     "sent", None),
])
def test_classify(answer, result, window):
    out = classify(*answer, now=NOW)
    assert out.result == result
    if window:
        assert out.retry_at == pvr_queue.iso(NOW + timedelta(hours=window))
    else:
        assert out.retry_at is None


def test_classify_timeout_is_unknown():
    assert classify(None, "", "", NOW, timed_out=True).result == "unknown"


# ── the module on its own ─────────────────────────────────────────────────

def send(target, bins, fid, repo=OWN, now=NOW, **kw):
    return pvr_queue.attempt(target, finding_id=fid, repo=repo, method="report", mode="real", account=REPORTER,
                             payload={"summary": f"report {fid}"}, gh_bin=str(bins["gh"]), queued_by="test",
                             now=now, **kw)


def test_rate_limit_queues_and_holds_back_the_same_repository(root, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    out, entry = send(target, bins, "VULN-002")
    assert out.result == "rate_limited" and entry["status"] == "waiting" and entry["attempts"] == 1
    assert entry["not_before"] == pvr_queue.iso(NOW + timedelta(hours=24))
    assert (target / "report" / "pvr-queue" / "VULN-002.example-org.demo-ledger.json").is_file()

    # a second report to the same repository is not even tried while the window lasts
    out, entry = send(target, bins, "VULN-005", now=NOW + timedelta(hours=1))
    assert out.result == "deferred" and entry["attempts"] == 0
    assert entry["not_before"] == pvr_queue.iso(NOW + timedelta(hours=24))
    assert len(fakes.records(bins["gh_log"])) == 1

    # another repository is not held back
    out, _ = send(target, bins, "VULN-005", repo="iaohkut/TrackingAdvisories", now=NOW + timedelta(hours=1))
    assert out.result == "rate_limited" and len(fakes.records(bins["gh_log"])) == 2

    # once the window has passed, the report goes out and leaves the queue
    monkeypatch.setenv("FAKE_GH_MODE", "ok")
    out, entry = send(target, bins, "VULN-002", now=NOW + timedelta(hours=24, minutes=1))
    assert out.result == "sent" and entry is None and out.ghsa_id == "GHSA-test-1234-abcd"
    assert pvr_queue.read_entry(target, "VULN-002", OWN) is None


def test_attempt_on_an_entry_that_is_gone_sends_nothing(root, bins):
    out, entry = send(root / "demo-ledger", bins, "VULN-002", expect_queued_at="2026-01-01T00:00:00+00:00")
    assert out.result == "gone" and entry is None and fakes.records(bins["gh_log"]) == []


def test_queue_files_are_not_reports(root, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    send(target, bins, "VULN-002")
    (target / "report" / "pvr-queue" / "VULN-009.x.y.json").write_text("not json")
    p = scanner.load_project(target, today=TODAY)
    assert not any("pvr-queue" in a.rel for a in p.reports)
    assert [e["finding_id"] for e in p.pvr_queue] == ["VULN-002"]
    assert any("VULN-009.x.y.json" in w for w in p.warnings)
    assert not any(a == "/vuln-pr demo-ledger VULN-002" for a in p.next_actions)
    assert any("Chờ gửi 1 báo cáo" in a and "VULN-002" in a for a in p.next_actions)


# ── command line, as the skills use it ────────────────────────────────────

def cli(bins, *args, token=REPORTER, **env):
    full_env = {"PATH": "/usr/bin:/bin", "FAKE_GH_LOG": str(bins["gh_log"]), "GH_TOKEN": f"tok-for-{token}",
                "VULN_GH_ACCOUNT": REPORTER, **env}
    full_env = {k: v for k, v in full_env.items() if v is not None}
    return subprocess.run([sys.executable, "-I", str(MODULE), "--gh", str(bins["gh"]), *args], env=full_env,
                          capture_output=True, text=True, timeout=30)


def payload_file(tmp_path):
    path = tmp_path / "payload.json"
    path.write_text(json.dumps({"summary": "SQL injection", "severity": "critical", "description": "x"}))
    return path


@pytest.mark.parametrize("pvr, code, out", [("true", 0, "true"), ("false", 0, "false"), ("error", 2, "")])
def test_cli_check_pvr_never_guesses(bins, pvr, code, out):
    r = cli(bins, "check-pvr", OWN, FAKE_GH_PVR=pvr)
    assert r.returncode == code and r.stdout.strip() == out
    if pvr == "error":
        assert "Không kiểm tra được PVR" in r.stderr


def test_cli_submit_sent(root, bins, tmp_path):
    target = root / "demo-ledger"
    r = cli(bins, "submit", "--target", str(target), "--id", "VULN-002", "--repo", OWN,
            "--payload", str(payload_file(tmp_path)), "--fix-branch", "fix/sqli")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["result"] == "sent" and out["url"].endswith("GHSA-test-1234-abcd")
    assert pvr_queue.load_entries(target) == []


def test_cli_submit_rate_limited_then_retry(root, bins, tmp_path):
    target = root / "demo-ledger"
    r = cli(bins, "submit", "--target", str(target), "--id", "VULN-002", "--repo", OWN,
            "--payload", str(payload_file(tmp_path)), "--fix-branch", "fix/sqli", FAKE_GH_MODE="ratelimit")
    assert r.returncode == 3, r.stderr
    out = json.loads(r.stdout)
    assert out["result"] == "rate_limited" and out["status"] == "waiting" and out["queue_file"].endswith(".json")
    entry = pvr_queue.read_entry(target, "VULN-002", OWN)
    assert entry["fix_branch"] == "fix/sqli" and entry["severity"] == "critical" and entry["account"] == REPORTER

    # submitting again is refused: use retry
    r = cli(bins, "submit", "--target", str(target), "--id", "VULN-002", "--repo", OWN,
            "--payload", str(payload_file(tmp_path)))
    assert r.returncode == 1 and "retry" in r.stderr
    # retry before the window has passed does not call GitHub
    calls = len(fakes.records(bins["gh_log"]))
    r = cli(bins, "retry", "--target", str(target), "--id", "VULN-002", "--repo", OWN)
    assert r.returncode == 3 and "Chưa tới lúc" in r.stderr and len(fakes.records(bins["gh_log"])) == calls

    # after the window: sent with the stored payload
    entry["not_before"] = "2000-01-01T00:00:00+00:00"
    (target / "report" / "pvr-queue" / "VULN-002.example-org.demo-ledger.json").write_text(json.dumps(entry))
    r = cli(bins, "retry", "--target", str(target), "--id", "VULN-002", "--repo", OWN)
    assert r.returncode == 0, r.stderr
    assert json.loads(fakes.records(bins["gh_log"])[-1]["stdin"])["summary"] == "SQL injection"
    assert pvr_queue.load_entries(target) == []


def test_cli_unknown_outcome_needs_a_human_check(root, bins, tmp_path):
    target = root / "demo-ledger"
    r = cli(bins, "submit", "--target", str(target), "--id", "VULN-002", "--repo", OWN,
            "--payload", str(payload_file(tmp_path)), FAKE_GH_MODE="server")
    assert r.returncode == 4 and json.loads(r.stdout)["result"] == "unknown"
    r = cli(bins, "retry", "--target", str(target), "--id", "VULN-002", "--repo", OWN)
    assert r.returncode == 4 and "--checked-not-created" in r.stderr
    r = cli(bins, "retry", "--target", str(target), "--id", "VULN-002", "--repo", OWN, "--checked-not-created")
    assert r.returncode == 0, r.stderr


def test_cli_refuses_a_finding_that_already_has_an_advisory(root, bins, tmp_path):
    r = cli(bins, "submit", "--target", str(root / "demo-ledger"), "--id", "VULN-001", "--repo", OWN,
            "--payload", str(payload_file(tmp_path)))
    assert r.returncode == 1 and "đã có advisory_url" in r.stderr
    assert fakes.records(bins["gh_log"]) == []


def test_cli_needs_an_account(root, bins, tmp_path):
    """No VULN_GH_ACCOUNT and no --account: refuse instead of using whatever gh is logged in as."""
    r = cli(bins, "submit", "--target", str(root / "demo-ledger"), "--id", "VULN-002", "--repo", OWN,
            "--payload", str(payload_file(tmp_path)), VULN_GH_ACCOUNT=None)
    assert r.returncode == 1 and "VULN_GH_ACCOUNT" in r.stderr
    assert fakes.records(bins["gh_log"]) == []


def test_tracker_refuses_to_submit_without_an_account(root, store, bins):
    save_draft(store, root)
    with make_client(root, store, bins, submit_repos=(OWN,), account=None) as c:
        r = submit_report(c)
    assert r.status_code == 400 and "Chưa cấu hình tài khoản" in r.text
    assert fakes.records(bins["gh_log"]) == []


def test_cli_refuses_the_wrong_account(root, bins, tmp_path):
    r = cli(bins, "submit", "--target", str(root / "demo-ledger"), "--id", "VULN-002", "--repo", OWN,
            "--payload", str(payload_file(tmp_path)), token="iaohkut")
    assert r.returncode == 1 and f"không phải {REPORTER}" in r.stderr
    assert fakes.records(bins["gh_log"]) == []


# ── the tracker ───────────────────────────────────────────────────────────

def submit_report(c, fid="VULN-002", destination=OWN):
    return post(c, f"/p/demo-ledger/f/{fid}/advisory/submit", destination=destination, confirm=destination,
                reviewed="yes", method="report")


def queue_form(c, action, fid="VULN-002", repo=OWN, **extra):
    return post(c, f"/p/demo-ledger/f/{fid}/advisory/queue", action=action, repo=repo, **extra)


def client(root, store, bins, repos=(OWN,)):
    return make_client(root, store, bins, submit_repos=repos, account="iaohkut")


def test_web_submit_rate_limited_is_queued_not_failed(root, store, bins, monkeypatch):
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    save_draft(store, root)
    with client(root, store, bins) as c:
        r = submit_report(c)
        assert r.status_code == 303 and r.headers["location"].endswith("?queued=1")
        page = c.get(r.headers["location"]).text
        assert "rate limit" in page and "Chờ hết rate limit" in page and "Hàng đợi" in page
        # a second click does not send a second report
        r = submit_report(c)
        assert r.status_code == 409 and "đang trong hàng đợi" in r.text
        # the project page shows the queue and the badge
        page = c.get("/p/demo-ledger").text
        assert "Hàng đợi gửi báo cáo" in page and "1 báo cáo trong hàng đợi" in c.get("/").text
    assert len(fakes.records(bins["gh_log"])) == 1
    f = load(root, "demo-ledger").finding("VULN-002")
    assert f.get("status") == "CONFIRMED" and not f.get("advisory_url")      # nothing recorded as disclosed
    [s] = store.submissions(root / "demo-ledger", "VULN-002")
    assert not s["ok"] and "hàng đợi" in s["error"]


def test_worker_sends_when_due_most_severe_first(root, store, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    save_draft(store, root, "VULN-003", severity="medium")
    save_draft(store, root, "VULN-002")
    with client(root, store, bins) as c:
        submit_report(c, "VULN-003")
        submit_report(c, "VULN-002")                 # deferred behind VULN-003, never reaches GitHub
    assert len(fakes.records(bins["gh_log"])) == 1
    config = advisory.SubmitConfig(repos=[OWN], account="iaohkut", gh_bin=str(bins["gh"]), autosend=True)
    worker = advisory.QueueWorker(store, config, lambda: [load(root, "demo-ledger")])
    assert worker.run_once() == []                   # nothing is due yet

    for e in pvr_queue.load_entries(target):         # the window passes
        e["not_before"] = "2000-01-01T00:00:00+00:00"
        (target / "report" / "pvr-queue" / f"{e['finding_id']}.example-org.demo-ledger.json").write_text(json.dumps(e))
    monkeypatch.setenv("FAKE_GH_MODE", "ok")
    assert worker.run_once() == [("VULN-002", OWN, "sent")]      # Critical before Medium, one per round
    assert worker.run_once() == [("VULN-003", OWN, "sent")]
    assert worker.run_once() == []
    for fid in ("VULN-002", "VULN-003"):
        f = load(root, "demo-ledger").finding(fid)
        assert f.get("status") == "DISCLOSED" and f.get("advisory_url").endswith("GHSA-test-1234-abcd")


def test_worker_respects_allow_list_account_and_unknown(root, store, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    send(target, bins, "VULN-002", now=NOW - timedelta(days=2))          # queued for the reporter, now due
    monkeypatch.setenv("FAKE_GH_MODE", "server")
    send(target, bins, "VULN-005", repo="iaohkut/TrackingAdvisories")     # unknown outcome
    monkeypatch.setenv("FAKE_GH_MODE", "ok")
    calls = len(fakes.records(bins["gh_log"]))
    p = load(root, "demo-ledger")
    for repos, account in (([], REPORTER), ([OWN, "iaohkut/TrackingAdvisories"], "iaohkut")):
        config = advisory.SubmitConfig(repos=repos, account=account, gh_bin=str(bins["gh"]), autosend=True)
        assert advisory.QueueWorker(store, config, lambda: [p]).run_once() == []
    assert len(fakes.records(bins["gh_log"])) == calls
    blockers = advisory.queue_blockers(advisory.SubmitConfig(repos=[], account="iaohkut"), p, p.queued("VULN-002")[0])
    assert any("--submit-repo" in b for b in blockers) and any(REPORTER in b for b in blockers)


def test_manual_resend_of_unknown_needs_the_check(root, store, bins, monkeypatch):
    monkeypatch.setenv("FAKE_GH_MODE", "server")
    save_draft(store, root)
    with client(root, store, bins) as c:
        r = submit_report(c)
        assert r.status_code == 400 and "không rõ GitHub đã nhận chưa" in r.text
        assert "Không rõ đã tới GitHub chưa" in c.get("/p/demo-ledger/f/VULN-002/advisory").text
        assert "không rõ kết quả" in c.get("/p/demo-ledger").text           # data warning
        r = submit_report(c)                                                  # no blind second send
        assert r.status_code == 409 and "không rõ kết quả" in r.text
        monkeypatch.setenv("FAKE_GH_MODE", "ok")
        r = queue_form(c, "send")
        assert r.status_code == 400 and "đã kiểm tra" in r.text
        assert len(fakes.records(bins["gh_log"])) == 1
        r = queue_form(c, "send", checked="yes")
        assert r.status_code == 303 and r.headers["location"].endswith("?submitted=1")
    assert load(root, "demo-ledger").finding("VULN-002").get("status") == "DISCLOSED"
    assert pvr_queue.load_entries(root / "demo-ledger") == []


def test_manual_send_waits_for_the_window_and_remove_works(root, store, bins, monkeypatch):
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    save_draft(store, root)
    with client(root, store, bins) as c:
        submit_report(c)
        r = queue_form(c, "send")
        assert r.status_code == 409 and "Chưa tới lúc" in r.text
        r = queue_form(c, "remove")
        assert r.status_code == 303 and r.headers["location"].endswith("?removed=1")
        assert queue_form(c, "remove").status_code == 404
    assert pvr_queue.load_entries(root / "demo-ledger") == []
    assert any(e["action"] == "advisory_queue" for e in store.events(root / "demo-ledger", "VULN-002"))


def test_queued_entry_dropped_if_the_skill_already_disclosed_it(root, store, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    send(target, bins, "VULN-001", now=NOW - timedelta(days=2))   # VULN-001 already has an advisory_url
    monkeypatch.setenv("FAKE_GH_MODE", "ok")
    config = advisory.SubmitConfig(repos=[OWN], account=REPORTER, gh_bin=str(bins["gh"]), autosend=True)
    monkeypatch.setenv("FAKE_GH_KEYRING", REPORTER)
    [(fid, repo, result)] = advisory.QueueWorker(store, config, lambda: [load(root, "demo-ledger")]).run_once()
    assert fid == "VULN-001" and result.startswith("error:") and "đã được gửi" in result
    assert pvr_queue.load_entries(target) == [] and len(fakes.records(bins["gh_log"])) == 1


def test_api_and_mcp_summary_list_the_queue_without_payload(root, store, bins, monkeypatch):
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    send(root / "demo-ledger", bins, "VULN-002")
    token = store.create_token("t", ["read"])
    with client(root, store, bins) as c:
        body = c.get("/api/projects/demo-ledger", headers={"Authorization": f"Bearer {token}"}).json()
    [e] = body["pvr_queue"] if "pvr_queue" in body else body["project"]["pvr_queue"]
    assert e["finding_id"] == "VULN-002" and e["reason"] == "rate_limited" and "payload" not in e


# ── other channels: /vuln-email ───────────────────────────────────────────
# demo-ledger VULN-005 has a "Sent ✅" email row in report/disclosure-log.md (and a "Test ✅" one).

def test_module_reads_real_sends_from_the_disclosure_log(root):
    target = root / "demo-ledger"
    assert pvr_queue.sent_by_other_channel(target, "VULN-005") == ["Email (msmtp)"]
    assert pvr_queue.sent_by_other_channel(target, "VULN-002") == []


def test_cli_refuses_a_finding_already_emailed(root, bins, tmp_path):
    args = ["submit", "--target", str(root / "demo-ledger"), "--id", "VULN-005", "--repo", OWN,
            "--payload", str(payload_file(tmp_path))]
    r = cli(bins, *args)
    assert r.returncode == 1 and "Email (msmtp)" in r.stderr and "--allow-other-channel" in r.stderr
    assert fakes.records(bins["gh_log"]) == []
    assert cli(bins, *args, "--allow-other-channel").returncode == 0
    # a test submission (not the target's own repo) is not a second disclosure
    r = cli(bins, "submit", "--target", str(root / "demo-ledger"), "--id", "VULN-005", "--repo",
            "iaohkut/TrackingAdvisories", "--mode", "test", "--payload", str(payload_file(tmp_path)))
    assert r.returncode == 0, r.stderr


def test_web_submit_of_an_emailed_finding_needs_confirmation(root, store, bins):
    save_draft(store, root, "VULN-005", severity="high")
    with client(root, store, bins) as c:
        page = c.get("/p/demo-ledger/f/VULN-005/advisory").text
        assert "Vendor yêu cầu gửi thêm qua GitHub" in page
        r = submit_report(c, "VULN-005")
        assert r.status_code == 409 and "đã được gửi thật qua Email (msmtp)" in r.text
        assert fakes.records(bins["gh_log"]) == []
        r = post(c, "/p/demo-ledger/f/VULN-005/advisory/submit", destination=OWN, confirm=OWN, reviewed="yes",
                 method="report", other_channel="yes")
        assert r.status_code == 303 and r.headers["location"].endswith("?submitted=1")


def test_worker_does_not_send_an_emailed_finding(root, store, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    send(target, bins, "VULN-005", now=NOW - timedelta(days=2))
    monkeypatch.setenv("FAKE_GH_MODE", "ok")
    calls = len(fakes.records(bins["gh_log"]))
    p = load(root, "demo-ledger")
    config = advisory.SubmitConfig(repos=[OWN], account=REPORTER, gh_bin=str(bins["gh"]), autosend=True)
    assert advisory.QueueWorker(store, config, lambda: [p]).run_once() == []
    assert len(fakes.records(bins["gh_log"])) == calls
    assert any("đã gửi thật qua" in b for b in advisory.queue_blockers(config, p, p.queued("VULN-005")[0]))
    assert any("VULN-005" in w and "sẽ không tự gửi" in w for w in p.warnings)


def test_withdraw_before_email_and_restore_if_it_fails(root, store, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "ratelimit")
    send(target, bins, "VULN-002", now=NOW - timedelta(days=2))
    r = cli(bins, "withdraw", "--target", str(target), "--id", "VULN-002", "--reason", "email to security@x")
    assert r.returncode == 0, r.stderr
    [out] = json.loads(r.stdout)
    assert out["repo"] == OWN and out["withdraw_reason"] == "email to security@x" and "payload" not in out
    assert pvr_queue.load_entries(target) == []
    assert (target / "report" / "pvr-queue" / "withdrawn" / "VULN-002.example-org.demo-ledger.json").is_file()
    # withdrawn entries are invisible to the tracker and never sent
    p = load(root, "demo-ledger")
    assert p.pvr_queue == [] and not any("withdrawn" in a.rel for a in p.reports)
    config = advisory.SubmitConfig(repos=[OWN], account=REPORTER, gh_bin=str(bins["gh"]), autosend=True)
    assert advisory.QueueWorker(store, config, lambda: [p]).run_once() == []
    # nothing left to withdraw is fine; the email failed → put it back
    assert cli(bins, "withdraw", "--target", str(target), "--id", "VULN-002", "--reason", "x").stdout.strip() == "[]"
    r = cli(bins, "restore", "--target", str(target), "--id", "VULN-002")
    assert r.returncode == 0 and len(json.loads(r.stdout)) == 1
    [e] = pvr_queue.load_entries(target)
    assert e["finding_id"] == "VULN-002" and "withdrawn_at" not in e and e["reason"] == "rate_limited"


def test_withdraw_refuses_an_unknown_send(root, bins, monkeypatch):
    target = root / "demo-ledger"
    monkeypatch.setenv("FAKE_GH_MODE", "server")
    send(target, bins, "VULN-002")
    r = cli(bins, "withdraw", "--target", str(target), "--id", "VULN-002", "--reason", "email")
    assert r.returncode == 1 and "không rõ" in r.stderr
    assert len(pvr_queue.load_entries(target)) == 1
    r = cli(bins, "withdraw", "--target", str(target), "--id", "VULN-002", "--reason", "email", "--checked-not-created")
    assert r.returncode == 0 and pvr_queue.load_entries(target) == []
