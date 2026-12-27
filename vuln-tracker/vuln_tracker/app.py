"""Web dashboard, REST API and MCP endpoint over the research targets."""
from __future__ import annotations

import asyncio
import json
import secrets
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import date
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markdown_it import MarkdownIt
from markupsafe import Markup
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.routing import Route

from . import advisory, fixbranch, pvr_queue, runner, scanner, writer
from .mcp_server import build_mcp
from .scanner import LIFECYCLE, MAX_VIEW_BYTES, SEVERITIES, VIEWABLE_DIRS, Finding, Project
from .store import Store, TokenInfo

HERE = Path(__file__).parent
LOOPBACK_HOSTS = ["127.0.0.1", "localhost", "[::1]"]
CSRF_COOKIE = "vt_csrf"

# Finding files quote attacker-style payloads (XSS, etc.): raw HTML in markdown is escaped,
# and markdown-it refuses javascript:/vbscript:/file: links.
_md = MarkdownIt("commonmark", {"html": False}).enable(["table", "strikethrough"])

CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def render_markdown(text: str) -> Markup:
    return Markup(_md.render(text))


def http_url(value) -> str | None:
    """Only http(s) URLs become links."""
    if isinstance(value, str) and value.startswith(("https://", "http://")):
        return value
    return None


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def bearer(request_headers) -> str | None:
    value = request_headers.get("authorization", "")
    return value[7:].strip() if value.lower().startswith("bearer ") else None


class McpTokenGuard:
    """Pure ASGI guard: /mcp needs a valid token before any MCP message is processed.
    (Tools then re-check the scope they need.)"""

    def __init__(self, app, store: Store):
        self.app, self.store = app, store

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].rstrip("/") == "/mcp":
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
            if not self.store.verify_token(bearer(headers)):
                await JSONResponse({"error": "Thiếu hoặc sai token"}, status_code=401)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def create_app(roots: list[Path], store: Store, allowed_hosts: list[str] | None = None,
               runner_config: runner.RunnerConfig | None = None,
               submit_config: advisory.SubmitConfig | None = None) -> FastAPI:
    roots = [r.expanduser() for r in roots]

    def projects() -> list[Project]:
        return scanner.load_all(roots)

    def get_project(slug: str) -> Project:
        project = next((p for p in projects() if p.slug == slug), None)
        if not project:
            raise HTTPException(404, "Không có project này")
        return project

    def get_finding(p: Project, finding_id: str) -> Finding:
        f = p.finding(finding_id)
        if not f:
            raise HTTPException(404, "Không có finding này")
        return f

    hosts = allowed_hosts or LOOPBACK_HOSTS
    submit_cfg = submit_config or advisory.SubmitConfig()

    def save_job_result(job: dict, project: Project, result: dict) -> None:
        if job["kind"] == "advisory_draft":
            draft = result.get("structured_output")
            if not isinstance(draft, dict):
                raise ValueError("job không trả về bản nháp có cấu trúc")
            advisory.save_draft(store, project, job["finding_id"], draft, f"job:{job['id']}")
        store.log_event(project.path, job["finding_id"], "job",
                        {"job": job["id"], "kind": job["kind"], "status": "succeeded"}, f"job:{job['id']}")

    job_runner = runner.Runner(store, runner_config or runner.RunnerConfig(), on_result=save_job_result,
                               load_project=lambda path, slug: scanner.load_project(path, slug))
    queue_worker = advisory.QueueWorker(store, submit_cfg, projects)
    mcp = build_mcp(projects, store, _project_summary, _finding_json)
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/mcp", stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection="*" not in hosts,
            allowed_hosts=[f"{h}:*" for h in hosts] + hosts,
            allowed_origins=[f"http://{h}:*" for h in hosts]))

    @asynccontextmanager
    async def lifespan(_app):
        job_runner.start()
        queue_worker.start()
        try:
            async with mcp_app.router.lifespan_context(mcp_app):
                yield
        finally:
            queue_worker.stop()
            job_runner.stop()

    app = FastAPI(title="Vuln Tracker", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.roots, app.state.store, app.state.queue_worker = roots, store, queue_worker
    for route in mcp_app.routes:
        if isinstance(route, Route) and route.path == "/mcp":
            app.router.routes.append(route)

    app.add_middleware(McpTokenGuard, store=store)
    # Blocks DNS-rebinding: a malicious site cannot reach this server through its own hostname.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        token = request.cookies.get(CSRF_COOKIE)
        request.state.csrf = token if token and len(token) == 43 else secrets.token_urlsafe(32)
        response = await call_next(request)
        if request.state.csrf != token and not request.url.path.startswith(("/api", "/mcp", "/static")):
            response.set_cookie(CSRF_COOKIE, request.state.csrf, httponly=True, samesite="strict")
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        # not "no-referrer": with it, browsers send "Origin: null" on our own form posts
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["markdown"] = render_markdown
    templates.env.filters["http_url"] = http_url
    templates.env.filters["size"] = human_size
    templates.env.globals.update(RUNNER=job_runner, JOB_KINDS=runner.JOB_KINDS, ECOSYSTEMS=advisory.ECOSYSTEMS,
                                 GH_SEVERITIES=advisory.GH_SEVERITIES, SUBMIT_REPOS=submit_cfg.repos,
                                 SUBMIT_METHODS=list(advisory.METHODS), AUTOSEND=submit_cfg.autosend,
                                 QUEUE_BLOCKERS=lambda p, e: advisory.queue_blockers(submit_cfg, p, e),
                                 QUEUE_DUE=lambda e: pvr_queue.is_due(e))
    templates.env.globals.update(LIFECYCLE=LIFECYCLE, SEVERITIES=SEVERITIES, CHOICES=writer.CHOICES,
                                 DATE_FIELDS=writer.DATE_FIELDS)

    def page(request: Request, name: str, status_code: int = 200, **ctx) -> HTMLResponse:
        ctx.setdefault("today", date.today())
        ctx["csrf"] = request.state.csrf
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)

    # ── auth helpers ──────────────────────────────────────────────────────

    def require(scope: str):
        def dependency(request: Request) -> TokenInfo:
            info = store.verify_token(bearer(request.headers))
            if not info:
                raise HTTPException(401, "Thiếu hoặc sai token", headers={"WWW-Authenticate": "Bearer"})
            if not info.allows(scope):
                raise HTTPException(403, f"Token '{info.name}' không có quyền {scope}")
            return info
        return dependency

    async def browser_form(request: Request) -> dict[str, str]:
        """Parse a form POST from our own pages: same-origin + CSRF double-submit token."""
        expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
        origin = request.headers.get("origin")
        referer = request.headers.get("referer", "")
        if origin != expected and not (origin is None and referer.startswith(expected + "/")):
            raise HTTPException(403, "Yêu cầu không đến từ chính dashboard")
        body = await request.body()
        if len(body) > 200_000:
            raise HTTPException(413, "Form quá lớn")
        form = {k: v[-1] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}
        cookie = request.cookies.get(CSRF_COOKIE)
        if not cookie or not secrets.compare_digest(form.get("csrf", ""), cookie):
            raise HTTPException(403, "CSRF token không hợp lệ, hãy tải lại trang")
        return form

    def api_error(e: writer.WriteError) -> JSONResponse:
        body = {"error": str(e)}
        if isinstance(e, writer.Conflict) and e.current_etag:
            body["current_etag"] = e.current_etag
        return JSONResponse(body, status_code=e.status)

    # ── pages ─────────────────────────────────────────────────────────────

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return Response(status_code=204)

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        ps = projects()
        all_findings = [f for p in ps for f in p.findings]
        totals = {k: sum(1 for f in all_findings if f.lifecycle == k) for k in LIFECYCLE}
        deadlines = sorted(
            ((p, f) for p in ps for f in p.findings if f.deadline and f.deadline_level != "closed"),
            key=lambda pf: pf[1].deadline)
        return page(request, "index.html", projects=ps, totals=totals, deadlines=deadlines,
                    finding_count=len(all_findings), roots=roots,
                    urgent=sum(1 for _, f in deadlines if f.deadline_level in ("soon", "overdue")))

    @app.get("/p/{slug}", response_class=HTMLResponse)
    def project_page(request: Request, slug: str, state: str | None = None, severity: str | None = None,
                     created: int = 0):
        p = get_project(slug)
        shown = [f for f in p.findings
                 if (not state or f.lifecycle == state) and (not severity or f.severity == severity)]
        return page(request, "project.html", p=p, shown=shown, state=state, severity=severity,
                    created=created, events=store.events(p.path, limit=30), jobs=store.jobs(p.path, limit=10))

    def render_finding(request: Request, p: Project, f: Finding, status_code: int = 200, **extra):
        body = _read_limited(p.path / f.md_rel)[0] if f.md_rel else None
        log = [row for row in p.disclosure_log if row["vuln_id"] == f.id]
        return page(request, "finding.html", status_code, p=p, f=f, body=body, related=p.reports_for(f.id),
                    log=log, etag=writer.current_etag(p), notes=store.notes(p.path, f.id),
                    events=store.events(p.path, f.id), jobs=store.jobs(p.path, f.id, 10),
                    has_draft=advisory.load_draft(p, f.id) is not None,
                    submissions=store.submissions(p.path, f.id), queue=p.queued(f.id), **extra)

    @app.get("/p/{slug}/f/{finding_id}", response_class=HTMLResponse)
    def finding_page(request: Request, slug: str, finding_id: str, saved: int = 0, noted: int = 0):
        p = get_project(slug)
        return render_finding(request, p, get_finding(p, finding_id), saved=saved, noted=noted)

    @app.post("/p/{slug}/f/{finding_id}/edit", response_class=HTMLResponse)
    async def finding_edit(request: Request, slug: str, finding_id: str):
        form = await browser_form(request)
        p = get_project(slug)
        f = get_finding(p, finding_id)
        changes = {k: (form[k] or None) for k in writer.EDITABLE if k in form}
        changes = {k: v for k, v in changes.items() if v != f.raw.get(k) and not (v is None and f.raw.get(k) in (None, ""))}
        if not changes and not form.get("note", "").strip():
            return RedirectResponse(f"/p/{slug}/f/{finding_id}", status_code=303)
        try:
            if changes:
                writer.update_finding(store, p, finding_id, changes, "web",
                                      expected_etag=form.get("etag") or None, note=form.get("note") or None)
            else:
                writer.add_note(store, p, finding_id, form["note"], "web")
        except writer.WriteError as e:
            p = get_project(slug)
            return render_finding(request, p, get_finding(p, finding_id), e.status, error=str(e))
        return RedirectResponse(f"/p/{slug}/f/{finding_id}?saved=1", status_code=303)

    @app.post("/p/{slug}/f/{finding_id}/notes", response_class=HTMLResponse)
    async def finding_note(request: Request, slug: str, finding_id: str):
        form = await browser_form(request)
        p = get_project(slug)
        get_finding(p, finding_id)
        try:
            writer.add_note(store, p, finding_id, form.get("text", ""), "web")
        except writer.WriteError as e:
            return render_finding(request, p, get_finding(p, finding_id), e.status, error=str(e))
        return RedirectResponse(f"/p/{slug}/f/{finding_id}?noted=1", status_code=303)

    @app.post("/p/{slug}/init-index")
    async def project_init_index(request: Request, slug: str):
        await browser_form(request)
        p = get_project(slug)
        try:
            writer.init_index(store, p, "web")
        except writer.WriteError as e:
            raise HTTPException(e.status, str(e)) from None
        return RedirectResponse(f"/p/{slug}?created=1", status_code=303)

    @app.get("/p/{slug}/file", response_class=HTMLResponse)
    def file_page(request: Request, slug: str, path: str):
        p = get_project(slug)
        full = resolve_artifact(p, path)
        if not full:
            raise HTTPException(404, "File không tồn tại hoặc nằm ngoài findings/, report/, catalog/")
        text, truncated = _read_limited(full)
        rel = full.relative_to(p.path.resolve()).as_posix()
        return page(request, "file.html", p=p, rel=rel, text=text, truncated=truncated,
                    is_markdown=full.suffix.lower() == ".md", size=full.stat().st_size)

    # ── REST API (bearer token) ───────────────────────────────────────────

    @app.get("/api/projects")
    def api_projects(_: TokenInfo = Depends(require("read"))):
        return [_project_summary(p) for p in projects()]

    @app.get("/api/projects/{slug}")
    def api_project(slug: str, _: TokenInfo = Depends(require("read"))):
        p = get_project(slug)
        data = _project_summary(p)
        data.update(
            etag=writer.current_etag(p),
            findings=[_finding_json(f) for f in p.findings],
            disclosure_log=p.disclosure_log,
            reports=[asdict(a) for a in p.reports],
            catalog=[asdict(a) for a in p.catalog],
            tool_outputs=[asdict(a) for a in p.tool_outputs],
            advisory_links=p.advisory_links,
            warnings=p.warnings,
        )
        return JSONResponse(data)

    @app.get("/api/projects/{slug}/findings/{finding_id}")
    def api_finding(slug: str, finding_id: str, _: TokenInfo = Depends(require("read"))):
        p = get_project(slug)
        f = get_finding(p, finding_id)
        return {**_finding_json(f), "etag": writer.current_etag(p), "notes": store.notes(p.path, f.id),
                "history": store.events(p.path, f.id), "related_reports": [a.rel for a in p.reports_for(f.id)]}

    @app.patch("/api/projects/{slug}/findings/{finding_id}")
    async def api_update_finding(slug: str, finding_id: str, request: Request,
                                 token: TokenInfo = Depends(require("write"))):
        body = await _json_body(request)
        p = get_project(slug)
        expected = body.get("expected_etag") or (request.headers.get("if-match") or "").strip('"') or None
        try:
            return writer.update_finding(store, p, finding_id, body.get("changes") or {}, f"token:{token.name}",
                                         expected_etag=expected, note=body.get("note"))
        except writer.WriteError as e:
            return api_error(e)

    @app.post("/api/projects/{slug}/findings/{finding_id}/notes", status_code=201)
    async def api_add_note(slug: str, finding_id: str, request: Request,
                           token: TokenInfo = Depends(require("write"))):
        body = await _json_body(request)
        try:
            return writer.add_note(store, get_project(slug), finding_id, body.get("text", ""), f"token:{token.name}")
        except writer.WriteError as e:
            return api_error(e)

    @app.put("/api/projects/{slug}/reports/{filename}")
    async def api_put_report(slug: str, filename: str, request: Request,
                             token: TokenInfo = Depends(require("write"))):
        body = await _json_body(request)
        try:
            return writer.put_report(store, get_project(slug), filename, body.get("content", ""),
                                     f"token:{token.name}", overwrite=bool(body.get("overwrite")))
        except writer.WriteError as e:
            return api_error(e)

    @app.post("/api/projects/{slug}/init-index", status_code=201)
    def api_init_index(slug: str, token: TokenInfo = Depends(require("write"))):
        try:
            return writer.init_index(store, get_project(slug), f"token:{token.name}")
        except writer.WriteError as e:
            return api_error(e)

    @app.get("/api/projects/{slug}/events")
    def api_events(slug: str, _: TokenInfo = Depends(require("read"))):
        return store.events(get_project(slug).path)

    # ── runner (jobs) ─────────────────────────────────────────────────────

    @app.post("/p/{slug}/jobs")
    async def start_job(request: Request, slug: str):
        form = await browser_form(request)
        p = get_project(slug)
        finding = get_finding(p, form["finding_id"]) if form.get("finding_id") else None
        try:
            job_id = job_runner.enqueue(form.get("kind", ""), p, finding, "web")
        except ValueError as e:
            back = f"/p/{slug}" + (f"/f/{finding.id}" if finding else "")
            return page(request, "error.html", 400, title="Không tạo được job", message=str(e), back=back)
        return RedirectResponse(f"/jobs/{job_id}", status_code=303)

    @app.get("/jobs", response_class=HTMLResponse)
    def jobs_page(request: Request):
        return page(request, "jobs.html", jobs=store.jobs(limit=200))

    def get_job(job_id: int) -> dict:
        job = store.job(job_id)
        if not job:
            raise HTTPException(404, "Không có job này")
        return job

    @app.get("/jobs/{job_id}", response_class=HTMLResponse)
    def job_page(request: Request, job_id: int):
        job = get_job(job_id)
        items = runner.render_events(runner.read_lines(job_runner.log_path(job_id)))
        return page(request, "job.html", job=job, items=items, finished=job["status"] in runner.FINISHED,
                    kind=runner.JOB_KINDS.get(job["kind"]))

    @app.get("/jobs/{job_id}/stream")
    async def job_stream(job_id: int, after: int = -1):
        get_job(job_id)
        log = job_runner.log_path(job_id)

        async def events():
            sent = after + 1
            while True:
                lines = runner.read_lines(log, sent)
                if lines:
                    for item in runner.render_events(lines, start=sent):
                        yield f"id: {item['n']}\ndata: {json.dumps(item, ensure_ascii=False)}\n\n"
                    sent += len(lines)
                job = store.job(job_id)
                if job is None or job["status"] in runner.FINISHED:
                    if not runner.read_lines(log, sent):
                        yield f"event: done\ndata: {json.dumps({'status': job and job['status']})}\n\n"
                        return
                await asyncio.sleep(0.5)

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @app.post("/jobs/{job_id}/cancel")
    async def cancel_job(request: Request, job_id: int):
        await browser_form(request)
        get_job(job_id)
        job_runner.cancel(job_id)
        return RedirectResponse(f"/jobs/{job_id}", status_code=303)

    # ── advisory draft & submission ───────────────────────────────────────

    def render_advisory(request: Request, p: Project, f: Finding, status_code: int = 200, **extra):
        draft = extra.pop("draft", None) or advisory.load_draft(p, f.id)
        mode = {r: advisory.submission_mode(p, r) for r in submit_cfg.repos}
        preview = None
        if draft:
            try:
                preview = advisory.build_payload(advisory.validate_draft(draft), p, f, "test")
            except advisory.AdvisoryError as e:
                extra.setdefault("error", f"Bản nháp chưa hợp lệ: {e}")
        return page(request, "advisory.html", status_code, p=p, f=f, draft=draft, preview=preview,
                    modes=mode, own_repo=advisory.project_repo(p), account=submit_cfg.account,
                    submissions=store.submissions(p.path, f.id), queue=p.queued(f.id),
                    jobs=[j for j in store.jobs(p.path, f.id, 20) if j["kind"] == "advisory_draft"], **extra)

    @app.get("/p/{slug}/f/{finding_id}/advisory", response_class=HTMLResponse)
    def advisory_page(request: Request, slug: str, finding_id: str, saved: int = 0, submitted: int = 0,
                      queued: int = 0, removed: int = 0):
        p = get_project(slug)
        return render_advisory(request, p, get_finding(p, finding_id), saved=saved, submitted=submitted,
                               queued=queued, removed=removed)

    @app.post("/p/{slug}/f/{finding_id}/advisory", response_class=HTMLResponse)
    async def advisory_save(request: Request, slug: str, finding_id: str):
        form = await browser_form(request)
        p = get_project(slug)
        f = get_finding(p, finding_id)
        data = {k: form.get(k, "") for k in advisory.DRAFT_SCHEMA["properties"]}
        try:
            advisory.save_draft(store, p, finding_id, data, "web")
        except writer.WriteError as e:
            return render_advisory(request, p, f, e.status, error=str(e), draft=data)
        return RedirectResponse(f"/p/{slug}/f/{finding_id}/advisory?saved=1", status_code=303)

    @app.post("/p/{slug}/f/{finding_id}/advisory/submit", response_class=HTMLResponse)
    async def advisory_submit(request: Request, slug: str, finding_id: str):
        form = await browser_form(request)
        p = get_project(slug)
        f = get_finding(p, finding_id)
        destination = form.get("destination", "")
        if form.get("confirm", "").strip() != destination or form.get("reviewed") != "yes":
            return render_advisory(request, p, f, 400,
                                   error="Hãy đánh dấu đã đọc bản nháp và gõ lại đúng tên repo đích để xác nhận.")
        try:
            result = await asyncio.to_thread(advisory.submit, store, submit_cfg, p, finding_id, destination,
                                             form.get("method", ""), "web", form.get("other_channel") == "yes")
        except writer.WriteError as e:
            return render_advisory(request, get_project(slug), f, e.status, error=str(e))
        flag = "submitted" if result["result"] == pvr_queue.SENT else "queued"
        return RedirectResponse(f"/p/{slug}/f/{finding_id}/advisory?{flag}=1", status_code=303)

    @app.get("/p/{slug}/f/{finding_id}/fix", response_class=HTMLResponse)
    async def fix_page(request: Request, slug: str, finding_id: str):
        p = get_project(slug)
        f = get_finding(p, finding_id)
        branch = str(f.get("fix_branch") or "")
        if not branch:
            raise HTTPException(404, f"{finding_id} chưa có fix_branch")
        try:
            log, text, truncated = await asyncio.to_thread(fixbranch.diff, p, branch)
        except fixbranch.FixBranchError as e:
            return page(request, "fix.html", 404, p=p, f=f, branch=branch, error=str(e))
        return page(request, "fix.html", p=p, f=f, branch=branch, log=log, diff=text, truncated=truncated)

    @app.post("/p/{slug}/f/{finding_id}/advisory/queue", response_class=HTMLResponse)
    async def advisory_queue_action(request: Request, slug: str, finding_id: str):
        form = await browser_form(request)
        p = get_project(slug)
        f = get_finding(p, finding_id)
        repo, action = form.get("repo", ""), form.get("action", "")
        try:
            if action == "remove":
                advisory.remove_queued(store, p, finding_id, repo, "web")
                return RedirectResponse(f"/p/{slug}/f/{finding_id}/advisory?removed=1", status_code=303)
            if action != "send":
                raise writer.WriteError("action phải là send hoặc remove")
            result = await asyncio.to_thread(advisory.send_queued, store, submit_cfg, p, finding_id, repo, "web",
                                             form.get("checked") == "yes")
        except (writer.WriteError, pvr_queue.QueueError) as e:
            return render_advisory(request, get_project(slug), f, getattr(e, "status", 400), error=str(e))
        if result["result"] == pvr_queue.SENT:
            return RedirectResponse(f"/p/{slug}/f/{finding_id}/advisory?submitted=1", status_code=303)
        if result["result"] in (pvr_queue.RATE_LIMITED, pvr_queue.DEFERRED):
            return RedirectResponse(f"/p/{slug}/f/{finding_id}/advisory?queued=1", status_code=303)
        return render_advisory(request, get_project(slug), f, 502, error=f"Gửi lại thất bại: {result['error']}")

    return app


async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(400, "Body phải là JSON") from None
    if not isinstance(body, dict):
        raise HTTPException(400, "Body phải là JSON object")
    return body


def resolve_artifact(p: Project, rel: str) -> Path | None:
    """Resolve a user-supplied path, allowing only regular files under findings/, report/, catalog/."""
    root = p.path.resolve()
    try:
        full = (root / rel).resolve()
    except (OSError, ValueError):
        return None
    allowed = [(root / d).resolve() for d in VIEWABLE_DIRS]
    if not any(full.is_relative_to(a) for a in allowed) or not full.is_file():
        return None
    return full


def _read_limited(path: Path) -> tuple[str, bool]:
    with open(path, "rb") as fh:
        data = fh.read(MAX_VIEW_BYTES + 1)
    return data[:MAX_VIEW_BYTES].decode("utf-8", errors="replace"), len(data) > MAX_VIEW_BYTES


def _project_summary(p: Project) -> dict:
    nd = p.next_deadline
    return {
        "slug": p.slug, "name": p.name, "path": str(p.path), "repo_url": p.repo_url,
        "branch": p.branch, "commit": p.commit, "scan_date": p.scan_date, "error": p.error,
        "has_findings_json": p.has_index, "phase": p.phase, "next_actions": p.next_actions,
        "severity_counts": p.severity_counts, "lifecycle_counts": p.lifecycle_counts,
        "next_deadline": {"id": nd.id, "date": nd.deadline.isoformat(), "days_left": nd.days_left} if nd else None,
        "pvr_queue": [{k: v for k, v in e.items() if k != "payload"} for e in p.pvr_queue],
    }


def _finding_json(f: Finding) -> dict:
    return {
        **f.fields,
        "source": f.source,
        "derived_fields": f.derived,
        "lifecycle": f.lifecycle,
        "md_file": f.md_rel,
        "md_status": f.md_status,
        "deadline": f.deadline.isoformat() if f.deadline else None,
        "deadline_computed": f.deadline_computed,
        "days_left": f.days_left,
        "reported_via": f.reported_via,
    }
