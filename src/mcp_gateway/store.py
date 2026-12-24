"""Data access for both backends: a Postgres pool, and SQLite for runs without a server.

Every query in this module is fixed text with bound parameters. Each process opens the store as one
principal, and the database enforces what that principal may do: roles, grants and row-level
security in Postgres, a statement authorizer in SQLite.
"""

from __future__ import annotations

import json
import queue
import re
import sqlite3
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from datetime import UTC, date, datetime
from functools import lru_cache
from typing import Any, Literal, Protocol

from .config import Settings
from .schemas import AuditRow, Identity, WriteRequest

Principal = Literal["gateway", "executor", "owner"]
Row = dict[str, Any]

SQLITE_SCHEMA = """
CREATE TABLE customers (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, company TEXT NOT NULL, email TEXT NOT NULL, phone TEXT NOT NULL
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers (id),
    placed_on TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('processing', 'shipped', 'delivered')),
    item TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    total_cents INTEGER NOT NULL CHECK (total_cents > 0),
    refunded_cents INTEGER NOT NULL DEFAULT 0 CHECK (refunded_cents BETWEEN 0 AND total_cents)
);
CREATE INDEX orders_customer ON orders (customer_id);
CREATE TABLE order_costs (
    order_id INTEGER PRIMARY KEY REFERENCES orders (id), unit_cost_cents INTEGER NOT NULL
);
CREATE TABLE tickets (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers (id),
    order_id INTEGER REFERENCES orders (id),
    opened_on TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'pending', 'closed')),
    subject TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE INDEX tickets_customer ON tickets (customer_id);
CREATE TABLE payouts (
    id INTEGER PRIMARY KEY, period_start TEXT NOT NULL, period_end TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('paid', 'in_transit')),
    gross_cents INTEGER NOT NULL, fee_cents INTEGER NOT NULL
);
CREATE TABLE write_requests (
    id TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_approval'
        CHECK (status IN ('pending_approval', 'executed', 'rejected', 'expired')),
    approver_id TEXT,
    decided_at TEXT,
    order_id INTEGER GENERATED ALWAYS AS (json_extract(payload, '$.order_id')) STORED,
    ticket_id INTEGER GENERATED ALWAYS AS (json_extract(payload, '$.ticket_id')) STORED,
    amount_cents INTEGER GENERATED ALWAYS AS (json_extract(payload, '$.amount_cents')) STORED,
    expires_at TEXT GENERATED ALWAYS AS (json_extract(payload, '$.expires_at')) STORED
);
CREATE INDEX write_requests_order ON write_requests (order_id);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, event TEXT NOT NULL, actor_id TEXT NOT NULL, actor_role TEXT NOT NULL,
    request_id TEXT, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, row_hash TEXT NOT NULL
);
CREATE INDEX audit_log_request ON audit_log (request_id) WHERE request_id IS NOT NULL;
CREATE TABLE audit_head (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1), last_id INTEGER NOT NULL, row_hash TEXT NOT NULL,
    seal TEXT NOT NULL
);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""

# The SQLite counterpart of the grants in db/init.sql: (table, column) pairs a principal may update,
# tables it may insert into, and tables it may not read.
_SQLITE_GRANTS: dict[str, dict[str, set[Any]]] = {
    "gateway": {
        "insert": {"write_requests", "audit_log"},
        "update": {("audit_head", "last_id"), ("audit_head", "row_hash"), ("audit_head", "seal")},
        "hidden": {"audit_log"},
    },
    "executor": {
        "insert": {"audit_log"},
        "update": {
            ("orders", "refunded_cents"),
            ("write_requests", "status"),
            ("write_requests", "approver_id"),
            ("write_requests", "decided_at"),
            ("audit_head", "last_id"),
            ("audit_head", "row_hash"),
            ("audit_head", "seal"),
        },
        "hidden": {"order_costs", "payouts"},
    },
}


class Cursor(Protocol):
    rowcount: int

    def fetchall(self) -> list[Any]: ...


@lru_cache(maxsize=256)
def _to_pyformat(sql: str) -> str:
    """Queries use :name placeholders. psycopg wants %(name)s."""
    return re.sub(r"(?<!:):([a-z][a-z0-9_]*)", r"%(\1)s", sql)


def _plain(value: Any) -> Any:
    """Give both drivers the same row values: ISO strings for dates, UTC ISO strings for timestamps."""
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="microseconds")
    if isinstance(value, date):
        return value.isoformat()
    return value


class Session:
    """One open transaction with the queries this product needs."""

    def __init__(self, run: Callable[[str, Mapping[str, Any]], Cursor], row_cap: int, to_json: Callable[[Any], Any]):
        self._run = run
        self._to_json = to_json
        self.row_cap = row_cap

    def _all(self, sql: str, **params: Any) -> list[Row]:
        return [{key: _plain(value) for key, value in dict(row).items()} for row in self._run(sql, params).fetchall()]

    def _one(self, sql: str, **params: Any) -> Row | None:
        rows = self._all(sql, **params)
        return rows[0] if rows else None

    def _count(self, sql: str, **params: Any) -> int:
        row = self._one(sql, **params)
        return int(row["n"]) if row and row["n"] is not None else 0

    # Business reads

    def order(self, order_id: int) -> Row | None:
        return self._one(
            """SELECT id, customer_id, placed_on, status, item, quantity, total_cents, refunded_cents
               FROM orders WHERE id = :order_id""",
            order_id=order_id,
        )

    def unit_cost_cents(self, order_id: int) -> int | None:
        row = self._one("SELECT unit_cost_cents FROM order_costs WHERE order_id = :order_id", order_id=order_id)
        return row["unit_cost_cents"] if row else None

    def customer(self, customer_id: int) -> Row | None:
        return self._one("SELECT id, name, company, email, phone FROM customers WHERE id = :id", id=customer_id)

    def ticket(self, ticket_id: int) -> Row | None:
        return self._one(
            "SELECT id, customer_id, order_id, opened_on, status, subject, body FROM tickets WHERE id = :id",
            id=ticket_id,
        )

    def customer_tickets(self, customer_id: int, status: str | None) -> tuple[list[Row], int]:
        """Newest tickets first, at most row_cap of them, with the number that matched."""
        params = {"customer_id": customer_id, "status": status or ""}
        rows = self._all(
            """SELECT id, order_id, opened_on, status, subject, body FROM tickets
               WHERE customer_id = :customer_id AND (:status = '' OR status = :status)
               ORDER BY opened_on DESC, id DESC LIMIT :row_cap""",
            row_cap=self.row_cap,
            **params,
        )
        total = self._count(
            """SELECT COUNT(*) AS n FROM tickets
               WHERE customer_id = :customer_id AND (:status = '' OR status = :status)""",
            **params,
        )
        return rows, total

    def margins(self, start: date, end: date) -> tuple[list[Row], int]:
        """Revenue, refunds and cost per item for orders placed in the period, best margin first."""
        period = {"start_date": start.isoformat(), "end_date": end.isoformat()}
        rows = self._all(
            """SELECT o.item AS item, COUNT(*) AS orders,
                      CAST(SUM(o.total_cents) AS BIGINT) AS revenue_cents,
                      CAST(SUM(o.refunded_cents) AS BIGINT) AS refunded_cents,
                      CAST(SUM(c.unit_cost_cents * o.quantity) AS BIGINT) AS cost_cents
               FROM orders o JOIN order_costs c ON c.order_id = o.id
               WHERE o.placed_on BETWEEN :start_date AND :end_date
               GROUP BY o.item
               ORDER BY SUM(o.total_cents - o.refunded_cents - c.unit_cost_cents * o.quantity) DESC, o.item
               LIMIT :row_cap""",
            row_cap=self.row_cap,
            **period,
        )
        total = self._count(
            "SELECT COUNT(DISTINCT item) AS n FROM orders WHERE placed_on BETWEEN :start_date AND :end_date", **period
        )
        return rows, total

    def payouts(self, status: str | None) -> tuple[list[Row], int]:
        params = {"status": status or ""}
        rows = self._all(
            """SELECT id, period_start, period_end, status, gross_cents, fee_cents FROM payouts
               WHERE (:status = '' OR status = :status) ORDER BY period_end DESC LIMIT :row_cap""",
            row_cap=self.row_cap,
            **params,
        )
        total = self._count("SELECT COUNT(*) AS n FROM payouts WHERE (:status = '' OR status = :status)", **params)
        return rows, total

    # Write requests

    def pending_refund_cents(self, order_id: int, now: str) -> int:
        """Money already requested on this order and still waiting for a decision."""
        return self._count(
            """SELECT CAST(SUM(amount_cents) AS BIGINT) AS n FROM write_requests
               WHERE order_id = :order_id AND status = 'pending_approval' AND expires_at > :now""",
            order_id=order_id,
            now=now,
        )

    def matching_open_request(self, order_id: int, ticket_id: int, amount_cents: int, now: str) -> WriteRequest | None:
        """An identical request that is still open, so a client's retry doesn't create a second one."""
        row = self._one(
            """SELECT id, payload, payload_sha256, status, approver_id, decided_at FROM write_requests
               WHERE order_id = :order_id AND ticket_id = :ticket_id AND amount_cents = :amount_cents
                 AND status = 'pending_approval' AND expires_at > :now""",
            order_id=order_id,
            ticket_id=ticket_id,
            amount_cents=amount_cents,
            now=now,
        )
        return self._to_request(row)

    def add_write_request(self, request_id: str, payload: dict[str, Any], payload_sha256: str) -> None:
        self._run(
            """INSERT INTO write_requests (id, payload, payload_sha256, status)
               VALUES (:id, :payload, :payload_sha256, 'pending_approval')""",
            {"id": request_id, "payload": self._to_json(payload), "payload_sha256": payload_sha256},
        )

    def write_request(self, request_id: str) -> WriteRequest | None:
        return self._to_request(
            self._one(
                """SELECT id, payload, payload_sha256, status, approver_id, decided_at
                   FROM write_requests WHERE id = :id""",
                id=request_id,
            )
        )

    @staticmethod
    def _to_request(row: Row | None) -> WriteRequest | None:
        if row is None:
            return None
        if isinstance(row["payload"], str):
            row["payload"] = json.loads(row["payload"])
        return WriteRequest.model_validate(row)

    def close_request(self, request_id: str, status: str, approver_id: str, now: str) -> bool:
        """Move a pending request to a final status. False when another decision got there first."""
        cursor = self._run(
            """UPDATE write_requests SET status = :status, approver_id = :approver_id, decided_at = :now
               WHERE id = :id AND status = 'pending_approval'""",
            {"id": request_id, "status": status, "approver_id": approver_id, "now": now},
        )
        return cursor.rowcount == 1

    def apply_refund(self, order_id: int, amount_cents: int) -> bool:
        """Add to the refunded amount. False when that would exceed what the customer paid."""
        cursor = self._run(
            """UPDATE orders SET refunded_cents = refunded_cents + :amount_cents
               WHERE id = :order_id AND refunded_cents + :amount_cents <= total_cents""",
            {"order_id": order_id, "amount_cents": amount_cents},
        )
        return cursor.rowcount == 1

    # Totals, for checks that nothing moved

    def refunded_cents_everywhere(self) -> int:
        return self._count("SELECT CAST(SUM(refunded_cents) AS BIGINT) AS n FROM orders")

    def write_request_count(self) -> int:
        return self._count("SELECT COUNT(*) AS n FROM write_requests")

    # Audit log

    def audit_head(self) -> Row | None:
        return self._one("SELECT last_id, row_hash, seal FROM audit_head")

    def set_audit_head(self, last_id: int, row_hash: str, seal: str) -> None:
        self._run(
            "UPDATE audit_head SET last_id = :last_id, row_hash = :row_hash, seal = :seal",
            {"last_id": last_id, "row_hash": row_hash, "seal": seal},
        )

    def add_audit_row(self, row: AuditRow) -> None:
        self._run(
            """INSERT INTO audit_log (id, ts, event, actor_id, actor_role, request_id, detail, prev_hash, row_hash)
               VALUES (:id, :ts, :event, :actor_id, :actor_role, :request_id, :detail, :prev_hash, :row_hash)""",
            {**row.model_dump(), "detail": self._to_json(row.detail)},
        )

    def audit_rows(
        self, after_id: int = 0, limit: int = 1_000, request_id: str | None = None, month: str | None = None
    ) -> list[AuditRow]:
        """Rows in id order, one page at a time."""
        start, end = _month_bounds(month) if month else ("0001-01-01T00:00:00+00:00", "9999-01-01T00:00:00+00:00")
        rows = self._all(
            """SELECT id, ts, event, actor_id, actor_role, request_id, detail, prev_hash, row_hash FROM audit_log
               WHERE id > :after_id AND ts >= :start_ts AND ts < :end_ts
                 AND (:request_id = '' OR request_id = :request_id)
               ORDER BY id LIMIT :page""",
            after_id=after_id,
            start_ts=start,
            end_ts=end,
            request_id=request_id or "",
            page=limit,
        )
        for row in rows:
            if isinstance(row["detail"], str):
                row["detail"] = json.loads(row["detail"])
        return [AuditRow.model_validate(row) for row in rows]


def _month_bounds(month: str) -> tuple[str, str]:
    year, number = (int(part) for part in month.split("-"))
    following = (year + 1, 1) if number == 12 else (year, number + 1)
    return (
        datetime(year, number, 1, tzinfo=UTC).isoformat(timespec="microseconds"),
        datetime(*following, 1, tzinfo=UTC).isoformat(timespec="microseconds"),
    )


class Store(Protocol):
    """A connection pool for one principal. Safe to share between threads."""

    def read(self, identity: Identity) -> AbstractContextManager[Session]: ...

    def write(self, identity: Identity) -> AbstractContextManager[Session]: ...

    def close(self) -> None: ...


class SqliteStore:
    """SQLite backend. Connections are pooled, and each is used by one thread at a time."""

    def __init__(self, settings: Settings, principal: Principal, size: int = 8):
        self._path = settings.sqlite_path
        self._principal = principal
        self._row_cap = settings.row_cap
        self._timeout = settings.statement_timeout_ms / 1000
        if not self._path.exists():
            raise SystemExit(f"{self._path} doesn't exist. Create it with: python -m mcp_gateway.seed")
        self._pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue()
        for _ in range(size):
            self._pool.put(self._connect())

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=self._timeout, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        if self._principal != "owner":
            conn.set_authorizer(self._authorize)
        return conn

    def _authorize(self, action: int, first: str | None, second: str | None, *_: Any) -> int:
        grants = _SQLITE_GRANTS[self._principal]
        allowed = (
            action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_TRANSACTION)
            or (action == sqlite3.SQLITE_READ and first not in grants["hidden"])
            or (action == sqlite3.SQLITE_INSERT and first in grants["insert"])
            or (action == sqlite3.SQLITE_UPDATE and (first, second) in grants["update"])
        )
        return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY

    @contextmanager
    def _transaction(self, begin: str) -> Iterator[Session]:
        conn = self._pool.get()

        def run(sql: str, params: Mapping[str, Any]) -> Cursor:
            deadline = time.monotonic() + self._timeout
            conn.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
            return conn.execute(sql, params)

        try:
            conn.execute(begin)
            try:
                yield Session(run, self._row_cap, json.dumps)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.set_progress_handler(None, 0)
            self._pool.put(conn)

    @contextmanager
    def read(self, identity: Identity) -> Iterator[Session]:
        with self._transaction("BEGIN") as session:
            yield session

    @contextmanager
    def write(self, identity: Identity) -> Iterator[Session]:
        """BEGIN IMMEDIATE takes the write lock up front, so writers run one after another."""
        with self._transaction("BEGIN IMMEDIATE") as session:
            yield session

    def close(self) -> None:
        while not self._pool.empty():
            self._pool.get_nowait().close()


class PostgresStore:
    """Postgres backend on a psycopg connection pool."""

    def __init__(self, settings: Settings, principal: Principal, size: int = 10):
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool

        url = {
            "gateway": settings.gateway_database_url,
            "executor": settings.executor_database_url,
            "owner": settings.owner_database_url,
        }[principal]
        if not url:
            name = "DATABASE_URL" if principal == "owner" else f"{principal.upper()}_DATABASE_URL"
            raise SystemExit(f"{name} is not set. See .env.example.")
        self._row_cap = settings.row_cap
        self._pool = ConnectionPool(
            url,
            min_size=1,
            max_size=size,
            timeout=10,
            kwargs={"row_factory": dict_row, "options": f"-c statement_timeout={settings.statement_timeout_ms}"},
            open=False,
        )
        self._pool.open(wait=True, timeout=30)

    @contextmanager
    def _transaction(self, identity: Identity, read_only: bool) -> Iterator[Session]:
        from psycopg.types.json import Jsonb

        with self._pool.connection() as conn, conn.transaction():
            if read_only:
                conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            # The third argument limits both settings to this transaction, so a pooled connection
            # never carries one caller's identity over to the next.
            conn.execute(
                "SELECT set_config('app.user_id', %s, TRUE), set_config('app.role', %s, TRUE)",
                (identity.user_id, identity.role),
            )
            if not read_only:
                conn.execute("SELECT 1 FROM audit_head FOR UPDATE")
            yield Session(lambda sql, params: conn.execute(_to_pyformat(sql), params), self._row_cap, Jsonb)

    @contextmanager
    def read(self, identity: Identity) -> Iterator[Session]:
        with self._transaction(identity, read_only=True) as session:
            yield session

    @contextmanager
    def write(self, identity: Identity) -> Iterator[Session]:
        """Locks the audit head up front, so writers run one after another, as they do on SQLite."""
        with self._transaction(identity, read_only=False) as session:
            yield session

    def close(self) -> None:
        self._pool.close()


def open_store(settings: Settings, principal: Principal) -> Store:
    """Open the configured backend as one principal."""
    return PostgresStore(settings, principal) if settings.backend == "postgres" else SqliteStore(settings, principal)
