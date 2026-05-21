"""
Hokage Intel — main FastAPI application.

Responsibilities:
  - mount /api routers
  - serve /static
  - render Jinja2 templates for module pages
  - start/stop background scheduler
  - 127.0.0.1 reminder
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__
from .api import (
    actors, admiralty, ai, c2, campaigns, cert, cves, enrich, extras, feeds,
    health, iocs, keys, ransomware, recon, settings, sources, stealers,
)
from .config import STATIC_DIR, TEMPLATES_DIR
from .db import init_db
from .db.bootstrap import main as run_bootstrap
from .ingestion.scheduler import start_scheduler, stop_scheduler
from .utils.http import close_client

log = logging.getLogger("hokage")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Make sure schema + seeds are in place even if user skipped the bootstrap script.
    try:
        run_bootstrap()
    except Exception as e:
        log.warning("Bootstrap failed (continuing): %s", e)
        init_db()
    start_scheduler()
    log.info("Hokage Intel %s ready on http://127.0.0.1:8080", __version__)
    try:
        yield
    finally:
        stop_scheduler()
        await close_client()


app = FastAPI(
    title="Hokage Intel",
    version=__version__,
    description="Local-first threat intelligence platform.",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

# --- API routes -----------------------------------------------------
app.include_router(health.router, prefix="/api", tags=["health"])
app.include_router(feeds.router, prefix="/api", tags=["feeds"])
app.include_router(sources.router, prefix="/api", tags=["sources"])
app.include_router(iocs.router, prefix="/api", tags=["iocs"])
app.include_router(enrich.router, prefix="/api", tags=["enrich"])
app.include_router(keys.router, prefix="/api", tags=["keys"])
app.include_router(settings.router, prefix="/api", tags=["settings"])
app.include_router(campaigns.router, prefix="/api", tags=["campaigns"])
app.include_router(extras.router, prefix="/api", tags=["extras"])
app.include_router(cert.router, prefix="/api", tags=["cert"])
app.include_router(recon.router, prefix="/api", tags=["recon"])
app.include_router(actors.router, prefix="/api", tags=["actors"])
app.include_router(ransomware.router, prefix="/api", tags=["ransomware"])
app.include_router(stealers.router, prefix="/api", tags=["stealers"])
app.include_router(admiralty.router, prefix="/api", tags=["admiralty"])
app.include_router(ai.router, prefix="/api", tags=["ai"])
app.include_router(c2.router, prefix="/api", tags=["c2"])
app.include_router(cves.router, prefix="/api", tags=["cves"])

# --- Static / templates --------------------------------------------
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


# --- Module pages --------------------------------------------------

def _page(name: str):
    """Factory for a route that renders a single template."""
    async def view(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name=name,
            context={"version": __version__, "active": name.replace(".html", "")},
        )
    return view


app.add_api_route("/", _page("dashboard.html"), include_in_schema=False)
app.add_api_route("/feeds", _page("feeds.html"), include_in_schema=False)
app.add_api_route("/iocs", _page("iocs.html"), include_in_schema=False)
app.add_api_route("/enrich", _page("enrich.html"), include_in_schema=False)
app.add_api_route("/cert", _page("cert.html"), include_in_schema=False)
app.add_api_route("/recon", _page("recon.html"), include_in_schema=False)
app.add_api_route("/actors", _page("actors.html"), include_in_schema=False)
app.add_api_route("/actors/{actor_id}", _page("actor_detail.html"), include_in_schema=False)
app.add_api_route("/stealers", _page("stealers.html"), include_in_schema=False)
app.add_api_route("/stealers/{family_id:path}", _page("stealer_detail.html"), include_in_schema=False)
app.add_api_route("/c2", _page("c2.html"), include_in_schema=False)
app.add_api_route("/cves", _page("cves.html"), include_in_schema=False)
app.add_api_route("/campaigns", _page("campaigns.html"), include_in_schema=False)
app.add_api_route("/campaigns/{campaign_id}", _page("campaign_detail.html"), include_in_schema=False)
app.add_api_route("/extras", _page("extras.html"), include_in_schema=False)
app.add_api_route("/sources", _page("sources.html"), include_in_schema=False)
app.add_api_route("/settings", _page("settings.html"), include_in_schema=False)


# --- Default error formatter for the API ---------------------------

@app.exception_handler(404)
async def not_found(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": "not_found", "path": request.url.path}, status_code=404)
    return templates.TemplateResponse(
        request=request, name="404.html", context={"path": request.url.path},
        status_code=404,
    )
