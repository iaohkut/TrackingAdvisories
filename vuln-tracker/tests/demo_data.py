"""Build a fictional research tree shaped like the vuln-* skills' output.

Used by the tests, and to try the dashboard without real targets:
    .venv/bin/python -m tests.demo_data /tmp/demo-targets
"""
from __future__ import annotations

import json
import sys
from datetime import date, timedelta
from pathlib import Path


def _w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _finding_md(fid: str, title: str, status: str, extra: str = "") -> str:
    return f"""# {fid} — {title}

## Status
{status}

## Classification
- **Severity**: High

## Why It's Vulnerable
Demo content.
{extra}
"""


def _entry(fid, title, severity, status, verify, slug, **kw):
    e = {
        "id": fid, "title": title, "status": status, "status_verify_vuln": verify,
        "vulnerability_class": kw.pop("cls", "Stored XSS"), "cwe_id": kw.pop("cwe", "CWE-79"),
        "severity": severity, "cvss_score": kw.pop("cvss", 6.1),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        "file": kw.pop("file", "app/Http/Controllers/DemoController.php"), "line": kw.pop("line", 42),
        "function_or_route": kw.pop("route", "POST /api/v1/demo"),
        "discovered_by_tool": "semgrep", "discovered_at": "2026-10-01",
        "finding_file": f"findings/{fid}-{slug}.md",
        "advisory_url": None, "fix_branch": None, "affected_versions": "<= 2.4.1",
        "vendor_ack_date": None, "fix_released_date": None, "cve_id": None, "disclosure_deadline": None,
    }
    e.update(kw)
    return e


def build(root: Path, today: date | None = None) -> Path:
    today = today or date.today()
    d = lambda days: (today + timedelta(days=days)).isoformat()  # noqa: E731

    # ── demo-ledger: every lifecycle state, a disclosure log, reports ──────────
    t = root / "demo-ledger"
    _w(t / ".git" / "HEAD", "ref: refs/heads/main\n")
    _w(t / ".git" / "refs" / "heads" / "main", "4f2a9c1e7b3d5a6f8e9d0c1b2a3f4e5d6c7b8a9f\n")
    _w(t / ".git" / "config",
       '[core]\n\tbare = false\n[remote "origin"]\n'
       "\turl = https://someone:ghp_FAKEFAKEFAKE@github.com/example-org/demo-ledger.git\n"
       "\tfetch = +refs/heads/*:refs/remotes/origin/*\n")

    findings = [
        _entry("VULN-001", "Stored XSS via account name", "High", "DISCLOSED", "VERIFIED", "stored-xss-account-name",
               advisory_url="https://github.com/example-org/demo-ledger/security/advisories/GHSA-demo-0001-aaaa",
               vendor_ack_date=d(-80), fix_branch="fix/xss-account-name"),
        _entry("VULN-002", "SQL injection in report search", "Critical", "CONFIRMED", "VERIFIED", "sqli-report-search",
               cls="SQL Injection", cwe="CWE-89", cvss=9.1, route="GET /reports/search"),
        _entry("VULN-003", "SSRF through webhook URL", "Medium", "CANDIDATE", "NOT_VERIFIED", "ssrf-webhook-url",
               cls="SSRF", cwe="CWE-918"),
        _entry("VULN-004", "Path traversal in attachment download", "Low", "CANDIDATE", "NOT_REPRODUCIBLE",
               "path-traversal-attachment", cls="Path Traversal", cwe="CWE-22"),
        _entry("VULN-005", "IDOR on budget export", "High", "CONFIRMED", "VERIFIED", "idor-budget-export",
               cls="IDOR", cwe="CWE-639", vendor_ack_date=d(-95)),
        _entry("CHAIN-001", "XSS to admin session takeover", "Critical", "DISCLOSED", "VERIFIED", "xss-admin-takeover",
               cve_id="CVE-2026-99999", vendor_ack_date=d(-120), fix_released_date=d(-30),
               disclosure_deadline=d(-30)),
    ]
    _w(t / "findings" / "findings.json",
       json.dumps({"project": "demo-ledger", "scan_date": d(-79), "findings": findings}, indent=2))
    for f in findings:
        status = f["status"]
        extra = ""
        if f["id"] == "VULN-001":
            extra = ("\n## Vulnerable Code\n```php\necho $account->name;\n```\n\n"
                     "Payload: <script>alert(document.cookie)</script>\n\n"
                     "[click me](javascript:alert(1)) <img src=x onerror=alert(2)>\n\n"
                     "| Step | Result |\n|---|---|\n| save | stored |\n")
        if f["id"] == "VULN-005":
            status = "CONFIRMED"
        _w(t / f["finding_file"], _finding_md(f["id"], f["title"], status, extra))
    # md file nobody indexed, and a status mismatch between .md and findings.json
    _w(t / "findings" / "VULN-006-open-redirect.md", _finding_md("VULN-006", "Open redirect", "CANDIDATE"))
    _w(t / "findings" / "VULN-003-ssrf-webhook-url.md", _finding_md("VULN-003", "SSRF", "CONFIRMED"))

    _w(t / "findings" / "semgrep-auto.json", json.dumps({"results": [{"check_id": "demo"}] * 3}))
    _w(t / "findings" / "coverage_matrix.tsv", "endpoint\tcategory\tstatus\n/demo\txss\tdone\n")
    _w(t / "catalog" / "endpoints.json", json.dumps([{"method": "GET", "url": "/demo"}]))
    _w(t / "report" / "VULN-001-CVE-draft.md",
       "# CVE draft VULN-001\n\n## Disclosure Timeline\n"
       "- Advisory: https://github.com/example-org/demo-ledger/security/advisories/GHSA-demo-0001-aaaa\n"
       "- Template: https://github.com/<owner>/<repo>/security/advisories/GHSA-XXXX\n")
    _w(t / "report" / "VULN-002-CVE-draft.md", "# CVE draft VULN-002\n\nNot submitted yet.\n")
    # one report covering several findings: its link cannot be attributed to one of them
    _w(t / "report" / "CVE-draft.md",
       "# Combined draft\n\nhttps://github.com/example-org/demo-ledger/security/advisories/GHSA-demo-0002-bbbb\n")
    _w(t / "report" / "disclosure-email-VULN-005.md", "Subject: [Security] IDOR on budget export\n")
    _w(t / "report" / "disclosure-log.md",
       "# Disclosure Log\n\n| Date | VULN-ID | Channel | Recipient | Status |\n|---|---|---|---|---|\n"
       f"| {d(-96)} | VULN-005 | Email (msmtp) | me@example.test | Test ✅ |\n"
       f"| {d(-95)} | VULN-005 | Email (msmtp) | security@example.test | Sent ✅ |\n")

    # ── fresh-clone: cloned, workspace created, not scanned yet ────────────────
    t = root / "fresh-clone"
    (t / "findings").mkdir(parents=True, exist_ok=True)
    _w(t / ".git" / "HEAD", "ref: refs/heads/develop\n")
    _w(t / ".git" / "packed-refs", "# pack-refs\n0123456789abcdef0123456789abcdef01234567 refs/heads/develop\n")
    _w(t / ".git" / "config", '[remote "origin"]\n\turl = git@github.com:example-org/fresh-clone.git\n')

    # ── legacy-cms: older skill output, .md files only, no findings.json ───────
    t = root / "legacy-cms"
    _w(t / "findings" / "VULN-001-StoredXSS-CourseDescription.md",
       "# VULN-001 — Stored XSS via course description\n\n"
       "**Status**: CONFIRMED (Dynamic Test — 2026-05-24)\n"
       "**CWE**: CWE-79 — Improper Neutralization of Input\n**Severity**: High\n"
       "**CVSS estimate**: 7.5 — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N\n\n"
       "**File**: `public/main/course_description/controller.php`\n")
    _w(t / "findings" / "VULN-002-Deserialization-Workspace.md",
       "# VULN-002 — Insecure deserialization of workspace file (CWE-502)\n\n"
       "**Status**: Unconfirmed (static analysis only)\n**Severity**: Medium\n"
       "**CVSS Estimate**: 5.3 (AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H)\n")
    _w(t / "findings" / "semgrep-php.json", "{}")
    _w(t / "report" / "CVE-draft-VULN-001.md",
       "# Draft\n\nGHSA: https://github.com/example-org/legacy-cms/security/advisories/GHSA-demo-0101-cccc\n")

    # ── alias-db: findings.json with the field names seen in real targets ──────
    t = root / "alias-db"
    _w(t / "findings" / "findings.json", json.dumps({
        "project": "Alias Database Server", "version": "19.3",
        "findings": [
            {"id": "VULN-001", "title": "Definer-rights package overwrites views", "cwe": "CWE-863",
             "cvss": "6.0", "status": "CANDIDATE", "status_verify_vuln": "NOT_VERIFIED",
             "file": "VULN-001-definer-overwrite.md"},
            {"id": "VULN-002", "title": "Quota bypass in SYSTEM tablespace", "cwe": "CWE-770",
             "cvss": "6.5", "status": "CONFIRMED", "status_verify_vuln": "VERIFIED",
             "file": "VULN-002-quota-bypass.md", "verified_on": "lab 2026-11-18"},
        ]}, indent=2))
    _w(t / "findings" / "VULN-001-definer-overwrite.md",
       "# VULN-001 — Definer-rights package overwrites views\n\n## Status\nCANDIDATE\n\n"
       "## Classification\n- **CWE**: CWE-863 — Incorrect Authorization\n")
    _w(t / "findings" / "VULN-002-quota-bypass.md",
       "# VULN-002 — Quota bypass\n\n## Status\nCONFIRMED\n\n## Classification\n"
       "- **Severity**: Medium\n- **CVSS (computed)**: 6.5 — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H\n\n"
       "## Location\n- **File**: `rdbms/admin/initdbj.sql:1013`\n")

    # ── broken-index: findings.json is not valid JSON ──────────────────────────
    _w(root / "broken-index" / "findings" / "findings.json", '{"project": "broken-index", "findings": [')

    # ── not a target (no findings/): must be ignored ───────────────────────────
    _w(root / "tools" / "README.md", "not a target\n")
    return root


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "demo-targets")
    print(f"Demo targets written to {build(out).resolve()}")
