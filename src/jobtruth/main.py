"""FastAPI application factory, security headers, error handlers, and static UI mount."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Receive, Scope, Send

from jobtruth import __version__
from jobtruth.api.routes import router as api_router
from jobtruth.config import Settings, get_settings
from jobtruth.core.logging import configure_logging
from jobtruth.core.service import InvestigationService
from jobtruth.storage.db import init_db
from jobtruth.storage.repo import InvestigationRepository

class VercelPathMiddleware:
    """Recover original request route when running behind Vercel serverless rewrites."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = dict(scope.get("headers", []))
            matched_path = headers.get(b"x-matched-path")
            if matched_path:
                orig = matched_path.decode("utf-8")
                if "?" in orig:
                    orig = orig.split("?", 1)[0]
                scope["path"] = orig
            else:
                path = scope.get("path", "")
                if path.startswith("/api/index.py/"):
                    scope["path"] = path[len("/api/index.py") :]
                elif path == "/api/index.py":
                    scope["path"] = "/"
                elif path.startswith("/api/index/"):
                    scope["path"] = path[len("/api/index") :]
                elif path == "/api/index":
                    scope["path"] = "/"
        await self.app(scope, receive, send)


def _find_static_dir() -> Path | None:
    """Locate static directory across local, Docker, and Vercel environments."""
    candidates = [
        Path(__file__).resolve().parent / "static",
        Path.cwd() / "src" / "jobtruth" / "static",
        Path.cwd() / "public" / "static",
        Path.cwd() / "static",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure a JobTruth FastAPI application instance."""
    settings = custom_settings or get_settings()
    logger = configure_logging(settings.log_level)

    # Ensure schema exists before handling requests (including serverless cold starts)
    init_db(settings.db_path)
    repo = InvestigationRepository(settings.db_path)
    service = InvestigationService(settings=settings, repo=repo)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        init_db(settings.db_path)
        logger.info("JobTruth started (env=%s)", settings.env)
        yield

    application = FastAPI(
        title="JobTruth",
        version=__version__,
        description="Evidence-based job advertisement investigation API.",
        lifespan=lifespan,
    )
    application.add_middleware(VercelPathMiddleware)
    application.state.settings = settings
    application.state.repo = repo
    application.state.service = service

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next: object) -> object:
        response = await call_next(request)  # type: ignore[misc]
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; style-src 'self'; script-src 'self'; "
                "img-src 'self' data:; object-src 'none'; base-uri 'self'"
            )
        return response

    @application.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        safe_details = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "validation_error")),
            }
            for err in exc.errors()
        ]
        first_msg = safe_details[0]["msg"] if safe_details else "Invalid input parameters."
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": first_msg,
                    "details": safe_details,
                }
            },
        )

    @application.exception_handler(HTTPException)
    async def http_error_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": "HTTP_ERROR",
                    "message": str(exc.detail),
                    "details": [],
                }
            },
        )

    @application.exception_handler(Exception)
    async def unhandled_error_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "An unexpected error occurred.",
                    "details": [],
                }
            },
        )

    application.include_router(api_router)

    static_dir = _find_static_dir()
    if static_dir and static_dir.exists():
        application.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        index_file = static_dir / "index.html"
        if not index_file.is_file() and (static_dir.parent / "index.html").is_file():
            index_file = static_dir.parent / "index.html"

        if index_file.is_file():
            @application.get("/", include_in_schema=False)
            def serve_index() -> FileResponse:
                return FileResponse(str(index_file))
        else:
            @application.get("/", include_in_schema=False)
            def serve_fallback() -> HTMLResponse:
                return HTMLResponse("<!DOCTYPE html><html><body><h1>JobTruth</h1><p>Running. <a href='/docs'>API Docs</a></p></body></html>")
    else:
        @application.get("/", include_in_schema=False)
        def serve_minimal() -> HTMLResponse:
            return HTMLResponse("<!DOCTYPE html><html><body><h1>JobTruth</h1><p>Running. <a href='/docs'>API Docs</a></p></body></html>")

    return application


app = create_app()
