"""Runtime configuration, read from environment variables only.

Secrets (API key, DB password) are injected at runtime by the platform
(docker compose `.env` locally, AWS Secrets Manager on ECS) and never baked
into the image or committed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class Settings:
    database_url: str
    api_key: str
    enable_docs: bool
    host: str
    port: int


def _bool(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    api_key = os.environ.get("LEDGER_API_KEY", "")
    if len(api_key) < 16:
        raise RuntimeError("LEDGER_API_KEY must be set and at least 16 characters long")
    return Settings(
        database_url=os.environ.get("DATABASE_URL", "sqlite+pysqlite:///:memory:"),
        api_key=api_key,
        enable_docs=_bool(os.environ.get("LEDGER_ENABLE_DOCS")),
        # Binding all interfaces is required inside a container; the network
        # boundary is enforced by the ALB/security groups, not the bind address.
        host=os.environ.get("LEDGER_HOST", "0.0.0.0"),  # noqa: S104  # nosec B104
        port=int(os.environ.get("LEDGER_PORT", "8080")),
    )
