# ProofPath: evidence-based triage for security scanner findings
# Build:  docker build -t proofpath .
# Run:    docker run --env-file .env.example -p 8080:8080 proofpath
# Tests:  docker run --rm --network=none proofpath python -m pytest -q
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src \
    APP_HOST=0.0.0.0 \
    APP_PORT=8080

WORKDIR /app

# Dependencies first, for layer caching. Every version is pinned.
COPY code/requirements.txt code/requirements-dev.txt ./
# The dev set (pytest, ruff) is included so the test suite can run inside this image, offline.
RUN pip install -r requirements-dev.txt

# Application source, tests and test config (tests run inside this image, offline).
COPY code/pyproject.toml ./pyproject.toml
COPY code/src ./src
COPY code/test ./test
COPY code/scripts ./scripts
# The organisers' data zip is NOT in this repo or the image. Mount it read-only at run time if you have it:
#   docker run -v "$PWD/official_data:/app/official:ro" ...   (the app looks for /app/official/<zip name>)
# Without it the app runs on the team-created synthetic data only.

# Run as a non-root user. The app only ever reads code samples; it never writes to them.
RUN useradd --create-home --uid 10001 appuser && chown -R appuser /app
USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('APP_PORT','8080'), timeout=2)" || exit 1

CMD ["python", "-m", "proofpath"]
