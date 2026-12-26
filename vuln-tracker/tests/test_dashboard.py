from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests import demo_data
from vuln_tracker import scanner
from vuln_tracker.app import create_app
from vuln_tracker.store import Store

TODAY = date(2026, 12, 19)


@pytest.fixture
def root(tmp_path):
    return demo_data.build(tmp_path / "targets", TODAY)


@pytest.fixture
def projects(root):
    return {p.slug: p for p in scanner.load_all([root], TODAY)}


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "data")


@pytest.fixture
def client(root, store):
    token = store.create_token("tests", ["read"])
    with TestClient(create_app([root], store), base_url="http://127.0.0.1",
                    headers={"Authorization": f"Bearer {token}"}) as c:
        yield c


# ── discovery & git ──────────────────────────────────────────────────────

def test_discovers_targets_and_ignores_other_folders(projects):
    assert sorted(projects) == ["alias-db", "broken-index", "demo-ledger", "fresh-clone", "legacy-cms"]


def test_a_root_can_be_a_single_target(root):
    [p] = scanner.load_all([root / "demo-ledger"], TODAY)
    assert p.slug == "demo-ledger" and len(p.findings) == 6


def test_git_info_strips_credentials_and_reads_refs(projects):
    p = projects["demo-ledger"]
    assert p.repo_url == "https://github.com/example-org/demo-ledger"
    assert (p.branch, p.commit) == ("main", "4f2a9c1e7b3d")
    fresh = projects["fresh-clone"]
    assert fresh.repo_url == "https://github.com/example-org/fresh-clone"
    assert (fresh.branch, fresh.commit) == ("develop", "0123456789ab")


@pytest.mark.parametrize("remote, expected", [
    ("git@github.com:o/r.git", "https://github.com/o/r"),
    ("ssh://git@gitlab.example.com/group/sub/r.git", "https://gitlab.example.com/group/sub/r"),
    ("https://x-access-token:abc@github.com/o/r.git", "https://github.com/o/r"),
    ("https://github.com/o/r", "https://github.com/o/r"),
    ("/srv/git/r.git", None),
])
def test_to_browser_url(remote, expected):
    assert scanner.to_browser_url(remote) == expected


# ── lifecycle, deadlines, warnings ───────────────────────────────────────

def test_lifecycle_merges_findings_json_and_disclosure_log(projects):
    p = projects["demo-ledger"]
    states = {f.id: f.lifecycle for f in p.findings}
    assert states == {
        "VULN-001": "acknowledged",      # DISCLOSED + vendor_ack_date
        "VULN-002": "verified",
        "VULN-003": "candidate",
        "VULN-004": "not_reproducible",
        "VULN-005": "acknowledged",      # only the email log says it was sent
        "CHAIN-001": "cve",
    }
    assert p.finding("VULN-005").reported_via == ["Email (msmtp)"]   # the "Test" row is ignored


def test_findings_sorted_by_severity(projects):
    assert [f.severity for f in projects["demo-ledger"].findings] == \
        ["Critical", "Critical", "High", "High", "Medium", "Low"]


def test_deadlines(projects):
    p = projects["demo-ledger"]
    v1 = p.finding("VULN-001")
    assert v1.deadline == TODAY + timedelta(days=10) and v1.deadline_computed and v1.deadline_level == "soon"
    v5 = p.finding("VULN-005")
    assert v5.days_left == -5 and v5.deadline_level == "overdue"
    chain = p.finding("CHAIN-001")
    assert not chain.deadline_computed and chain.days_left == -30
    assert chain.deadline_level == "closed"
    assert p.next_deadline.id == "VULN-005"   # CVE-assigned findings are not counted


def test_consistency_warnings(projects):
    w = "\n".join(projects["demo-ledger"].warnings)
    assert "VULN-006-open-redirect.md không có entry" in w
    assert "VULN-003: file .md ghi CONFIRMED nhưng findings.json ghi CANDIDATE" in w
    assert "VULN-005: đã gửi qua Email (msmtp)" in w
    assert "GHSA-demo-0002-bbbb" in w and "GHSA-demo-0001-aaaa" not in w
    assert "GHSA-XXXX" not in w


def test_phase_and_next_actions(projects):
    p = projects["demo-ledger"]
    assert p.phase.startswith("Phase 3")
    assert p.next_actions == ["/vuln-lab demo-ledger VULN-003", "/vuln-pr demo-ledger VULN-002"]
    fresh = projects["fresh-clone"]
    assert fresh.phase == "Chưa scan"
    assert fresh.next_actions == ["/vuln-full https://github.com/example-org/fresh-clone"]


def test_broken_index_is_reported_not_raised(projects):
    p = projects["broken-index"]
    assert p.error and "findings.json" in p.error and p.findings == []


def test_legacy_target_is_rebuilt_from_md(projects):
    p = projects["legacy-cms"]
    assert not p.has_index and not p.phase.startswith("Chưa scan")
    v1, v2 = p.finding("VULN-001"), p.finding("VULN-002")
    assert (v1.severity, v1.get("cwe_id"), v1.get("cvss_score")) == ("High", "CWE-79", 7.5)
    assert v1.get("file") == "public/main/course_description/controller.php"
    assert v1.get("advisory_url").endswith("GHSA-demo-0101-cccc") and v1.lifecycle == "reported"
    assert v1.derived["advisory_url"] == "report/CVE-draft-VULN-001.md"
    assert (v2.get("status"), v2.lifecycle, v2.get("cwe_id"), v2.get("cvss_vector")) == \
        ("CANDIDATE", "candidate", "CWE-502", "AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H")
    assert v1.source == "md" and v1.raw == {}
    assert len(p.warnings) == 1 and "dựng lại từ file .md" in p.warnings[0]
    assert p.next_actions == ["/vuln-lab legacy-cms VULN-002"]


def test_field_aliases_and_md_enrichment(projects):
    p = projects["alias-db"]
    v1, v2 = p.finding("VULN-001"), p.finding("VULN-002")
    assert p.name == "Alias Database Server"
    assert v1.get("cwe_id") == "CWE-863" and v1.get("cvss_score") == "6.0"
    assert v1.severity == "Medium" and v1.derived["severity"] == "CVSS"      # 6.0 → Medium
    assert v1.md_rel == "findings/VULN-001-definer-overwrite.md"
    assert v1.get("file") is None                                            # was the .md name
    assert v2.severity == "Medium" and v2.derived["severity"] == "VULN-002-quota-bypass.md"
    assert v2.get("file") == "rdbms/admin/initdbj.sql:1013"
    assert v2.raw["file"] == "VULN-002-quota-bypass.md"                      # raw stays untouched
    assert p.warnings == []


@pytest.mark.parametrize("score, expected", [(9.8, "Critical"), ("7.0", "High"), (4, "Medium"),
                                             (0.1, "Low"), (0, None), ("n/a", None)])
def test_severity_from_cvss(score, expected):
    assert scanner.severity_from_cvss(score) == expected


def test_reports_for_matches_whole_id(projects):
    p = projects["demo-ledger"]
    assert [a.name for a in p.reports_for("VULN-005")] == ["disclosure-email-VULN-005.md"]
    assert [a.name for a in p.reports_for("VULN-00")] == []


@pytest.mark.parametrize("entry, expected", [
    ({"status": "CANDIDATE", "status_verify_vuln": "NOT_VERIFIED"}, "candidate"),
    ({"status": "CONFIRMED", "status_verify_vuln": "VERIFIED"}, "verified"),
    ({"status": "DISCLOSED"}, "reported"),
    ({"status": "CONFIRMED", "advisory_url": "https://x"}, "reported"),
    ({"status": "DISCLOSED", "vendor_ack_date": "2026-01-01", "fix_released_date": "2026-02-01"}, "fixed"),
    ({"status": "CANDIDATE", "cve_id": "CVE-1"}, "cve"),
    ({}, "candidate"),
])
def test_derive_lifecycle(entry, expected):
    assert scanner.derive_lifecycle(entry) == expected


# ── web ──────────────────────────────────────────────────────────────────

def test_pages_render(client):
    for url in ["/", "/p/demo-ledger", "/p/demo-ledger?state=verified", "/p/demo-ledger?severity=High",
                "/p/demo-ledger/f/VULN-001", "/p/fresh-clone", "/p/broken-index",
                "/p/demo-ledger/file?path=report/disclosure-log.md",
                "/p/demo-ledger/file?path=findings/semgrep-auto.json"]:
        r = client.get(url)
        assert r.status_code == 200, url
        assert "default-src 'none'" in r.headers["content-security-policy"]


def test_project_filter(client):
    html = client.get("/p/demo-ledger?state=verified").text
    assert "/f/VULN-002" in html and "/f/VULN-003" not in html


def test_finding_markdown_is_escaped(client):
    html = client.get("/p/demo-ledger/f/VULN-001").text
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert "<img" not in html
    assert 'href="javascript:' not in html
    assert "<table>" in html   # tables still render


def test_credentials_never_rendered(client):
    for url in ["/", "/p/demo-ledger", "/api/projects", "/api/projects/demo-ledger"]:
        assert "ghp_FAKE" not in client.get(url).text


@pytest.mark.parametrize("path", [
    "../../../../etc/passwd", "/etc/passwd", ".git/config", "findings/../.git/config",
    "findings/nope.md", "findings",
])
def test_file_view_is_confined(client, path):
    assert client.get("/p/demo-ledger/file", params={"path": path}).status_code == 404


def test_symlink_out_of_target_is_refused(root, client, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret")
    (root / "demo-ledger" / "report" / "link.md").symlink_to(secret)
    r = client.get("/p/demo-ledger/file", params={"path": "report/link.md"})
    assert r.status_code == 404


def test_unknown_project_and_finding(client):
    assert client.get("/p/nope").status_code == 404
    assert client.get("/p/demo-ledger/f/VULN-999").status_code == 404


def test_foreign_host_header_is_rejected(root, store):
    evil = TestClient(create_app([root], store), base_url="http://attacker.example")
    assert evil.get("/api/projects").status_code == 400


def test_api(client):
    projects = client.get("/api/projects").json()
    assert {p["slug"] for p in projects} == {"alias-db", "broken-index", "demo-ledger", "fresh-clone", "legacy-cms"}
    detail = client.get("/api/projects/demo-ledger").json()
    v5 = next(f for f in detail["findings"] if f["id"] == "VULN-005")
    assert v5["lifecycle"] == "acknowledged" and v5["reported_via"] == ["Email (msmtp)"]
    assert detail["lifecycle_counts"]["cve"] == 1


def test_empty_root_shows_hint(tmp_path, store):
    c = TestClient(create_app([tmp_path / "missing"], store), base_url="http://127.0.0.1")
    html = c.get("/").text
    assert "Chưa tìm thấy target nào" in html and "không tồn tại" in html


# ── one target folder for tracker and skills ──────────────────────────────

def test_symlinked_roots_do_not_list_a_target_twice(tmp_path):
    real = demo_data.build(tmp_path / "cve-research" / "targets", TODAY)
    (tmp_path / "Desktop").mkdir()
    (tmp_path / "Desktop" / "cve-research").symlink_to(tmp_path / "cve-research")
    once = [p.slug for p in scanner.load_all([real])]
    both = [p.slug for p in scanner.load_all([tmp_path / "Desktop" / "cve-research" / "targets", real])]
    assert both == once and not any(s.endswith("-2") for s in both)


def test_roots_come_from_cli_then_tracker_roots_then_vuln_targets(tmp_path, monkeypatch):
    from vuln_tracker.__main__ import DEFAULT_ROOTS, resolve_roots
    monkeypatch.setenv("HOME", str(tmp_path))
    env = {"VULN_TRACKER_ROOTS": "/a:/b", "VULN_TARGETS": "/t"}
    assert resolve_roots(["/cli"], env) == [Path("/cli")]
    assert resolve_roots(None, env) == [Path("/a"), Path("/b")]
    assert resolve_roots(None, {"VULN_TARGETS": "/t"}) == [Path("/t")]
    # nothing set: the default folders that exist, the skills' default first
    assert resolve_roots(None, {}) == [Path(DEFAULT_ROOTS[0]).expanduser()]
    (tmp_path / "cve-research" / "targets").mkdir(parents=True)
    assert resolve_roots(None, {}) == [tmp_path / "cve-research" / "targets"]
