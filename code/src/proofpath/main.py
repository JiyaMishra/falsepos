"""FastAPI entry point. Run with: python -m proofpath.main (binds 0.0.0.0:8080 by default)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from proofpath import __version__
from proofpath.app.api import router
from proofpath.app.auth import install_local_auth
from proofpath.core.settings import load_settings

app = FastAPI(
    title="ProofPath",
    version=__version__,
    description=(
        "Decision support for triaging scanner findings. It recommends; only a human reviewer sets the final decision."
    ),
)


app.include_router(router)


@app.middleware("http")
async def no_stale_pages(request, call_next):
    """Browsers must re-check the page and its scripts, so a new version shows up right away."""
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check used by Docker HEALTHCHECK and the submission self-check."""
    return {"status": "ok", "version": __version__}


WEB = Path(__file__).parent / "web"
install_local_auth(app, WEB)
app.mount("/static", StaticFiles(directory=WEB), name="static")


@app.get("/", include_in_schema=False)
def root() -> FileResponse:
    """The web UI (plain HTML/CSS/JS, served by this app)."""
    return FileResponse(WEB / "index.html")


def run() -> None:
    import uvicorn

    settings = load_settings()
    uvicorn.run(app, host=settings.host, port=settings.port)


if __name__ == "__main__":
    run()
