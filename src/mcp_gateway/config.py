"""Settings, read from environment variables and validated at startup."""

from __future__ import annotations

import os
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr

Backend = Literal["sqlite", "postgres"]


class Settings(BaseModel):
    """Everything a process needs to run. Limits have upper bounds that the environment can't raise."""

    model_config = ConfigDict(frozen=True)

    backend: Backend = "sqlite"
    sqlite_path: Path = Path("output/ops.db")
    owner_database_url: str | None = None
    gateway_database_url: str | None = None
    executor_database_url: str | None = None
    statement_timeout_ms: int = Field(default=5_000, ge=100, le=5_000)

    access_token_digests: str
    signing_key: SecretStr = Field(min_length=32)
    access_review_token: SecretStr | None = Field(default=None, min_length=20)

    row_cap: int = Field(default=50, ge=1, le=50)
    request_ttl_sec: int = Field(default=900, ge=1, le=86_400)
    spend_limit: Decimal = Field(default=Decimal("500.00"), gt=0, decimal_places=2)

    approval_base_url: str = "http://127.0.0.1:8002"
    approval_webhook_url: str | None = None
    approval_webhook_secret: SecretStr = SecretStr("")
    webhook_outbox: Path = Path("output/approval_webhooks.jsonl")
    allowed_hosts: tuple[str, ...] = ("127.0.0.1:*", "localhost:*")

    @property
    def spend_limit_cents(self) -> int:
        return int(self.spend_limit * 100)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Build settings from the environment. Unset and empty variables fall back to the defaults."""
        env = os.environ if env is None else env
        names = {
            "sqlite_path": "SQLITE_PATH",
            "owner_database_url": "DATABASE_URL",
            "gateway_database_url": "GATEWAY_DATABASE_URL",
            "executor_database_url": "EXECUTOR_DATABASE_URL",
            "access_token_digests": "ACCESS_TOKEN_DIGESTS",
            "signing_key": "SIGNING_KEY",
            "access_review_token": "ACCESS_REVIEW_TOKEN",
            "row_cap": "ROW_CAP",
            "request_ttl_sec": "REQUEST_TTL_SEC",
            "spend_limit": "SPEND_LIMIT",
            "approval_base_url": "APPROVAL_BASE_URL",
            "approval_webhook_url": "APPROVAL_WEBHOOK_URL",
            "approval_webhook_secret": "APPROVAL_WEBHOOK_SECRET",
            "webhook_outbox": "WEBHOOK_OUTBOX",
        }
        values: dict[str, object] = {field: env[name] for field, name in names.items() if env.get(name)}
        values["backend"] = pick_backend(env)
        if env.get("GATEWAY_ALLOWED_HOSTS"):
            values["allowed_hosts"] = tuple(host.strip() for host in env["GATEWAY_ALLOWED_HOSTS"].split(","))
        missing = [names[field] for field in ("access_token_digests", "signing_key") if field not in values]
        if missing:
            raise SystemExit(f"Missing settings: {', '.join(missing)}. See .env.example.")
        return cls.model_validate(values)


def pick_backend(env: Mapping[str, str]) -> Backend:
    """TEST_BACKEND wins. Without it, any configured database URL selects Postgres."""
    chosen = env.get("TEST_BACKEND", "").strip().lower()
    if chosen in ("sqlite", "postgres"):
        return chosen  # type: ignore[return-value]
    if chosen:
        raise SystemExit(f"TEST_BACKEND must be sqlite or postgres, not {chosen!r}.")
    urls = ("DATABASE_URL", "GATEWAY_DATABASE_URL", "EXECUTOR_DATABASE_URL")
    return "postgres" if any(env.get(name) for name in urls) else "sqlite"
