import json
from datetime import date

import pytest
from fastapi.testclient import TestClient

from tests import demo_data
from vuln_tracker import scanner, writer
from vuln_tracker.app import create_app
from vuln_tracker.store import Store

TODAY = date(2026, 12, 19)
BASE = "http://127.0.0.1"


@pytest.fixture
def root(tmp_path):
    return demo_data.build(tmp_path / "targets", TODAY)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "data")


def load(root, slug):
    return next(p for p in scanner.load_all([root], TODAY) if p.slug == slug)


def index_of(root, slug):
    return root / slug / "findings" / "findings.json"


def entry(root, slug, fid):
    return next(e for e in json.loads(index_of(root, slug).read_text())["findings"] if e["id"] == fid)


# ── writer ───────────────────────────────────────────────────────────────

def test_update_changes_only_requested_fields(root, store):
    before = json.loads(index_of(root, "demo-ledger").read_text())
    result = writer.update_finding(store, load(root, "demo-ledger"), "VULN-002",
                                   {"status": "DISCLOSED", "advisory_url": "https://github.com/o/r/security/advisories/GHSA-x"},
                                   "tester")
    after = json.loads(index_of(root, "demo-ledger").read_text())
    assert result["changed"] == {"status": ["CONFIRMED", "DISCLOSED"],
                                 "advisory_url": [None, "https://github.com/o/r/security/advisories/GHSA-x"]}
    # every other entry and field is untouched
    assert [e for e in after["findings"] if e["id"] != "VULN-002"] == \
           [e for e in before["findings"] if e["id"] != "VULN-002"]
    assert {k: v for k, v in entry(root, "demo-ledger", "VULN-002").items() if k not in ("status", "advisory_url")} == \
           {k: v for k, v in next(e for e in before["findings"] if e["id"] == "VULN-002").items()
            if k not in ("status", "advisory_url")}
    assert load(root, "demo-ledger").finding("VULN-002").lifecycle == "reported"
    [event] = store.events(root / "demo-ledger", "VULN-002")
    assert event["actor"] == "tester" and event["detail"]["changed"]["status"] == ["CONFIRMED", "DISCLOSED"]


def test_status_change_updates_md_in_both_shapes(root, store):
    writer.update_finding(store, load(root, "demo-ledger"), "VULN-002", {"status": "DISCLOSED"}, "t")
    md = (root / "demo-ledger" / "findings" / "VULN-002-sqli-report-search.md").read_text()
    assert "## Status\nDISCLOSED\n" in md
    # older "**Status**: X (...)" shape, after init_index
    writer.init_index(store, load(root, "legacy-cms"), "t")
    writer.update_finding(store, load(root, "legacy-cms"), "VULN-002", {"status": "CONFIRMED"}, "t")
    md = (root / "legacy-cms" / "findings" / "VULN-002-Deserialization-Workspace.md").read_text()
    assert "**Status**: CONFIRMED (static analysis only)" in md


def test_couplings(root, store):
    p = load(root, "demo-ledger")
    r = writer.update_finding(store, p, "VULN-003", {"status": "CONFIRMED"}, "t")
    assert r["changed"]["status_verify_vuln"] == ["NOT_VERIFIED", "VERIFIED"]
    r = writer.update_finding(store, load(root, "demo-ledger"), "VULN-002", {"vendor_ack_date": "2026-12-01"}, "t")
    assert r["changed"]["disclosure_deadline"] == [None, "2027-03-01"]


def test_noop_update_does_not_touch_file(root, store):
    index = index_of(root, "demo-ledger")
    mtime = index.stat().st_mtime_ns
    r = writer.update_finding(store, load(root, "demo-ledger"), "VULN-002", {"status": "CONFIRMED"}, "t")
    assert r["changed"] == {} and index.stat().st_mtime_ns == mtime and store.events(root / "demo-ledger") == []


def test_etag_conflict_when_a_skill_wrote_meanwhile(root, store):
    p = load(root, "demo-ledger")
    etag = writer.current_etag(p)
    # a skill rewrites findings.json in between
    data = json.loads(index_of(root, "demo-ledger").read_text())
    data["findings"][0]["title"] += " (edited by skill)"
    index_of(root, "demo-ledger").write_text(json.dumps(data, indent=2))
    with pytest.raises(writer.Conflict) as e:
        writer.update_finding(store, p, "VULN-002", {"status": "DISCLOSED"}, "t", expected_etag=etag)
    assert e.value.current_etag == writer.current_etag(p)
    # without an etag the change merges and keeps the skill's edit
    writer.update_finding(store, p, "VULN-002", {"status": "DISCLOSED"}, "t")
    assert json.loads(index_of(root, "demo-ledger").read_text())["findings"][0]["title"].endswith("(edited by skill)")


@pytest.mark.parametrize("changes, message", [
    ({"status": "FIXED"}, "status"),
    ({"title": "x"}, "không được sửa"),
    ({"cve_id": "CVE-26-1"}, "cve_id"),
    ({"vendor_ack_date": "19/12/2026"}, "YYYY-MM-DD"),
    ({"advisory_url": "javascript:alert(1)"}, "https"),
    ({"fix_branch": "x; rm -rf /"}, "branch"),
    ({}, "không có thay đổi"),
])
def test_validation(root, store, changes, message):
    with pytest.raises(writer.WriteError, match=message):
        writer.update_finding(store, load(root, "demo-ledger"), "VULN-002", changes, "t")


def test_clearing_a_field(root, store):
    writer.update_finding(store, load(root, "demo-ledger"), "VULN-001", {"advisory_url": ""}, "t")
    assert entry(root, "demo-ledger", "VULN-001")["advisory_url"] is None


def test_unknown_finding(root, store):
    with pytest.raises(writer.NotFound):
        writer.update_finding(store, load(root, "demo-ledger"), "VULN-999", {"status": "DISCLOSED"}, "t")


def test_json_style_is_preserved(root, store):
    index = index_of(root, "alias-db")
    data = json.loads(index.read_text())
    data["findings"][0]["title"] = "Tú — définer"
    index.write_text(json.dumps(data, indent=2, ensure_ascii=False))       # non-ASCII kept raw, no newline
    writer.update_finding(store, load(root, "alias-db"), "VULN-001", {"status": "CONFIRMED"}, "t")
    text = index.read_text()
    assert "Tú — définer" in text and not text.endswith("\n") and '\n  "findings": [' in text
    assert json.loads(text)["findings"][0]["cvss"] == "6.0"                 # alias fields left as they were

    ascii_index = index_of(root, "demo-ledger")
    writer.update_finding(store, load(root, "demo-ledger"), "VULN-002", {"cve_id": "CVE-2026-11111"}, "t")
    assert ascii_index.read_bytes().isascii() and not ascii_index.read_text().endswith("\n")


def test_legacy_target_needs_init_index(root, store):
    with pytest.raises(writer.Conflict, match="init_index"):
        writer.update_finding(store, load(root, "legacy-cms"), "VULN-001", {"status": "DISCLOSED"}, "t")
    before = {f.id: (f.lifecycle, f.severity, f.get("advisory_url")) for f in load(root, "legacy-cms").findings}
    r = writer.init_index(store, load(root, "legacy-cms"), "t")
    assert r["findings"] == 2
    p = load(root, "legacy-cms")
    assert p.has_index and p.warnings == []
    assert {f.id: (f.lifecycle, f.severity, f.get("advisory_url")) for f in p.findings} == before
    assert entry(root, "legacy-cms", "VULN-001")["finding_file"] == "findings/VULN-001-StoredXSS-CourseDescription.md"
    with pytest.raises(writer.Conflict, match="đã tồn tại"):
        writer.init_index(store, p, "t")


def test_put_report(root, store):
    p = load(root, "demo-ledger")
    r = writer.put_report(store, p, "VULN-003-CVE-draft.md", "# Draft\n", "t")
    assert r == {"path": "report/VULN-003-CVE-draft.md", "bytes": 8, "overwrote": False}
    with pytest.raises(writer.Conflict):
        writer.put_report(store, p, "VULN-003-CVE-draft.md", "# v2\n", "t")
    writer.put_report(store, p, "VULN-003-CVE-draft.md", "# v2\n", "t", overwrite=True)
    assert (root / "demo-ledger" / "report" / "VULN-003-CVE-draft.md").read_text() == "# v2\n"


@pytest.mark.parametrize("name", ["../escape.md", "sub/x.md", "x.txt", ".hidden.md", "disclosure-log.md", ""])
def test_put_report_rejects_names(root, store, name):
    with pytest.raises(writer.WriteError):
        writer.put_report(store, load(root, "demo-ledger"), name, "x", "t")


def test_put_report_refuses_symlink(root, store, tmp_path):
    outside = tmp_path / "outside.md"
    outside.write_text("keep")
    (root / "demo-ledger" / "report" / "link.md").symlink_to(outside)
    with pytest.raises(writer.WriteError, match="symlink"):
        writer.put_report(store, load(root, "demo-ledger"), "link.md", "x", "t", overwrite=True)
    assert outside.read_text() == "keep"


# ── tokens ───────────────────────────────────────────────────────────────

def test_tokens(store):
    tok = store.create_token("cli", ["write"])
    info = store.verify_token(tok)
    assert info.scopes == ("read", "write") and info.last_used_at is None
    assert store.verify_token(tok).last_used_at
    assert store.verify_token(tok + "x") is None and store.verify_token(None) is None
    with pytest.raises(ValueError):
        store.create_token("cli", ["read"])
    with pytest.raises(ValueError):
        store.create_token("bad", ["admin"])
    assert store.revoke_token("cli") and store.verify_token(tok) is None
    assert oct(store.db_path.stat().st_mode & 0o777) == "0o600"
    assert tok not in store.db_path.read_bytes().decode("latin-1")


# ── REST API ─────────────────────────────────────────────────────────────

@pytest.fixture
def app(root, store):
    return create_app([root], store)


def api(app, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return TestClient(app, base_url=BASE, headers=headers)


def test_api_requires_token_and_scope(app, store):
    read = store.create_token("r", ["read"])
    assert api(app).get("/api/projects").status_code == 401
    assert api(app, "vt_wrong").get("/api/projects").status_code == 401
    assert api(app, read).get("/api/projects").status_code == 200
    r = api(app, read).patch("/api/projects/demo-ledger/findings/VULN-002", json={"changes": {"status": "DISCLOSED"}})
    assert r.status_code == 403


def test_api_update_flow(app, store, root):
    c = api(app, store.create_token("w", ["write"]))
    f = c.get("/api/projects/demo-ledger/findings/VULN-002").json()
    r = c.patch("/api/projects/demo-ledger/findings/VULN-002",
                json={"changes": {"status": "DISCLOSED"}, "expected_etag": f["etag"], "note": "sent via GHSA"})
    assert r.status_code == 200 and r.json()["changed"]["status"] == ["CONFIRMED", "DISCLOSED"]
    # stale etag → 409 with the current one
    r = c.patch("/api/projects/demo-ledger/findings/VULN-002", headers={"If-Match": f'"{f["etag"]}"'},
                json={"changes": {"cve_id": "CVE-2026-1234"}})
    assert r.status_code == 409 and r.json()["current_etag"]
    f2 = c.get("/api/projects/demo-ledger/findings/VULN-002").json()
    assert f2["lifecycle"] == "reported" and f2["notes"][0]["text"] == "sent via GHSA"
    assert f2["history"][0]["actor"] == "token:w"
    assert c.patch("/api/projects/demo-ledger/findings/VULN-002", json={"changes": {"status": "NOPE"}}).status_code == 400
    assert c.put("/api/projects/demo-ledger/reports/new.md", json={"content": "# hi"}).status_code == 200
    assert c.put("/api/projects/demo-ledger/reports/new.md", json={"content": "# hi"}).status_code == 409
    assert c.post("/api/projects/legacy-cms/init-index").status_code == 201
    assert c.post("/api/projects/demo-ledger/findings/VULN-001/notes", json={"text": "vendor replied"}).status_code == 201
    assert [e["action"] for e in c.get("/api/projects/demo-ledger/events").json()] == ["put_report", "update"]


def test_revoked_token_is_refused(app, store):
    tok = store.create_token("old", ["read"])
    store.revoke_token("old")
    assert api(app, tok).get("/api/projects").status_code == 401


# ── browser forms (CSRF) ─────────────────────────────────────────────────

def browser(app):
    c = TestClient(app, base_url=BASE, follow_redirects=False)
    c.get("/p/demo-ledger/f/VULN-002")
    return c, c.cookies.get("vt_csrf")


def test_referrer_policy_keeps_origin_for_own_forms(app):
    # Regression: "no-referrer" makes browsers send "Origin: null", which the CSRF check rejects.
    c, _ = browser(app)
    assert c.get("/p/demo-ledger/f/VULN-002").headers["referrer-policy"] == "same-origin"


def test_form_edit(app, root):
    c, csrf = browser(app)
    etag = writer.current_etag(load(root, "demo-ledger"))
    r = c.post("/p/demo-ledger/f/VULN-002/edit", headers={"Origin": BASE},
               data={"csrf": csrf, "etag": etag, "status": "DISCLOSED", "status_verify_vuln": "VERIFIED",
                     "severity": "Critical", "cve_id": "", "advisory_url": "", "note": "submitted"})
    assert r.status_code == 303 and r.headers["location"].endswith("?saved=1")
    assert entry(root, "demo-ledger", "VULN-002")["status"] == "DISCLOSED"
    page = c.get(r.headers["location"]).text
    assert "Đã lưu" in page and "submitted" in page and "web" in page


def test_form_shows_error_and_conflict(app, root):
    c, csrf = browser(app)
    r = c.post("/p/demo-ledger/f/VULN-002/edit", headers={"Origin": BASE},
               data={"csrf": csrf, "vendor_ack_date": "not-a-date"})
    assert r.status_code == 400 and "YYYY-MM-DD" in r.text
    r = c.post("/p/demo-ledger/f/VULN-002/edit", headers={"Origin": BASE},
               data={"csrf": csrf, "etag": "stale", "status": "DISCLOSED"})
    assert r.status_code == 409 and "đã thay đổi" in r.text
    assert entry(root, "demo-ledger", "VULN-002")["status"] == "CONFIRMED"


@pytest.mark.parametrize("headers, use_csrf", [
    ({"Origin": "https://evil.example"}, True),     # cross-site form post
    ({}, True),                                     # no Origin and no Referer
    ({"Origin": BASE}, False),                      # missing CSRF token
    ({"Referer": "https://evil.example/" }, True),
])
def test_form_csrf_protection(app, root, headers, use_csrf):
    c, csrf = browser(app)
    data = {"status": "DISCLOSED", **({"csrf": csrf} if use_csrf else {})}
    assert c.post("/p/demo-ledger/f/VULN-002/edit", headers=headers, data=data).status_code == 403
    assert entry(root, "demo-ledger", "VULN-002")["status"] == "CONFIRMED"


def test_form_referer_fallback_and_notes_and_init(app, root):
    c, csrf = browser(app)
    r = c.post("/p/demo-ledger/f/VULN-002/notes", headers={"Referer": BASE + "/p/demo-ledger/f/VULN-002"},
               data={"csrf": csrf, "text": "<script>x</script> vendor ack"})
    assert r.status_code == 303
    page = c.get("/p/demo-ledger/f/VULN-002").text
    assert "&lt;script&gt;x&lt;/script&gt; vendor ack" in page
    r = c.post("/p/legacy-cms/init-index", headers={"Origin": BASE}, data={"csrf": csrf})
    assert r.status_code == 303 and index_of(root, "legacy-cms").is_file()


def test_legacy_finding_page_has_no_edit_form(app):
    c, _ = browser(app)
    page = c.get("/p/legacy-cms/f/VULN-001").text
    assert 'action="/p/legacy-cms/f/VULN-001/edit"' not in page and "/init-index" not in page
    assert "Tạo findings.json" in c.get("/p/legacy-cms").text


# ── MCP ──────────────────────────────────────────────────────────────────

MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def mcp_call(client, token, tool, **arguments):
    r = client.post("/mcp", headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": arguments}})
    assert r.status_code == 200, r.text
    result = r.json()["result"]
    if not result.get("isError"):
        result["data"] = result.get("structuredContent", {}).get("result") \
            if "structuredContent" in result else json.loads(result["content"][0]["text"])
    return result


def test_mcp(app, store, root):
    read, write = store.create_token("r", ["read"]), store.create_token("w", ["write"])
    with TestClient(app, base_url=BASE) as c:
        assert c.post("/mcp", headers=MCP_HEADERS, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401

        r = c.post("/mcp", headers={**MCP_HEADERS, "Authorization": f"Bearer {read}"},
                   json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in r.json()["result"]["tools"]}
        assert names == {"list_projects", "get_project", "get_finding", "list_deadlines",
                         "update_finding", "add_note", "put_report", "init_index"}

        deadlines = mcp_call(c, read, "list_deadlines", within_days=30)["data"]
        assert [d["finding_id"] for d in deadlines] == ["VULN-005", "VULN-001"]

        f = mcp_call(c, read, "get_finding", project_name="demo-ledger", finding_id="VULN-002")["data"]
        assert f["lifecycle"] == "verified" and "## Status" in f["markdown"]

        denied = mcp_call(c, read, "update_finding", project_name="demo-ledger", finding_id="VULN-002",
                          changes={"status": "DISCLOSED"})
        assert denied["isError"] and "write" in denied["content"][0]["text"]

        ok = mcp_call(c, write, "update_finding", project_name="demo-ledger", finding_id="VULN-002",
                      changes={"status": "DISCLOSED"}, expected_etag=f["etag"], note="via MCP")
        assert not ok["isError"] and ok["data"]["changed"]["status"] == ["CONFIRMED", "DISCLOSED"]

        stale = mcp_call(c, write, "update_finding", project_name="demo-ledger", finding_id="VULN-002",
                         changes={"cve_id": "CVE-2026-5555"}, expected_etag=f["etag"])
        assert stale["isError"] and "etag hiện tại" in stale["content"][0]["text"]

        missing = mcp_call(c, read, "get_project", project_name="nope")
        assert missing["isError"] and "demo-ledger" in missing["content"][0]["text"]

        rep = mcp_call(c, write, "put_report", project_name="demo-ledger", filename="VULN-002-notes.md", content="# n")
        assert rep["data"]["path"] == "report/VULN-002-notes.md"

    assert entry(root, "demo-ledger", "VULN-002")["status"] == "DISCLOSED"
    assert store.notes(root / "demo-ledger", "VULN-002")[0]["actor"] == "token:w"
