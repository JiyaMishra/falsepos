"""Runtime settings. Read only from environment variables (see .env.example).

The app listens on 127.0.0.1 unless APP_HOST says otherwise (the Docker image sets 0.0.0.0 inside the
container; Compose publishes it on the host loopback only).
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8080


def load_settings() -> Settings:
    return Settings(
        host=os.environ.get("APP_HOST", "127.0.0.1"),
        port=int(os.environ.get("APP_PORT", "8080")),
    )
