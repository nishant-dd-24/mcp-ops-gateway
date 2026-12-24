"""End-to-end checks of the safeguards, through the real MCP and HTTP layers.

Runs on SQLite by default. With DATABASE_URL set (or TEST_BACKEND=postgres) the same tests run on
a throwaway Postgres database, with the gateway and the executor signed in as their own roles.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any

import pytest
from anyio.from_thread import BlockingPortal, start_blocking_portal
from fastapi.testclient import TestClient
from mcp_types import CallToolResult
from starlette.applications import Starlette

from mcp_gateway import audit, executor, gateway
from mcp_gateway.schemas import ChainReport, Identity
from mcp_gateway.seed import POISONED_TICKET_IDS, WHOLESALE_CUSTOMER, WHOLESALE_TICKETS, Sandbox, sandbox
from mcp_gateway.store import Store, open_store

SUPPORT, REQUESTER, MANAGER = "riley", "morgan", "casey"
CLEAN_REFUND = {"order_id": 492, "ticket_id": 27, "amount_usd": "49.90", "reason": "The keg differs from its listing."}


class Stack:
    """The gateway and the executor on one seeded database, plus an owner connection to look behind them."""

    def __init__(self, box: Sandbox, portal: BlockingPortal, app: Starlette, gateway_store: Store, chain_store: Store):
        self.box, self.gateway_store = box, gateway_store
        self._portal, self._app, self._chain_store = portal, app, chain_store
        self.approvals = TestClient(executor.create_app(box.settings, chain_store))

    def call(self, user: str, tool: str, **arguments: Any) -> CallToolResult:
        async def run() -> CallToolResult:
            async with gateway.connect_in_process(self._app, self.box.tokens[user]) as client:
                return await client.call_tool(tool, arguments)

        return self._portal.call(run)

    def tools(self, user: str) -> set[str]:
        async def run() -> set[str]:
            async with gateway.connect_in_process(self._app, self.box.tokens[user]) as client:
                return {tool.name for tool in (await client.list_tools()).tools}

        return self._portal.call(run)

    def decide(self, user: str, request_id: str, action: str = "approve") -> Any:
        headers = {"Authorization": f"Bearer {self.box.tokens[user]}"}
        return self.approvals.post(f"/approvals/{request_id}/{action}", headers=headers)

    def verify(self) -> ChainReport:
        return audit.verify_chain(self._chain_store, self.box.settings.signing_key)

    def sql(self, statement: str) -> list[tuple[Any, ...]]:
        """Run a statement as the database owner, with the append-only triggers out of the way."""
        settings = self.box.settings
        if settings.backend == "postgres":
            import psycopg

            with psycopg.connect(settings.owner_database_url) as conn:
                conn.execute("SET session_replication_role = replica")
                cursor = conn.execute(statement)
                return cursor.fetchall() if cursor.description else []
        conn = sqlite3.connect(settings.sqlite_path, isolation_level=None)
        try:
            conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
            conn.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
            return conn.execute(statement).fetchall()
        finally:
            conn.close()

    def refunded_total(self) -> int:
        return self.sql("SELECT SUM(refunded_cents) FROM orders")[0][0]

    def audit_count(self, event: str, containing: str = "") -> int:
        rows = self.sql(f"SELECT CAST(detail AS TEXT) FROM audit_log WHERE event = '{event}'")
        return sum(containing in detail for (detail,) in rows)


@pytest.fixture
def stack(tmp_path: Path) -> Iterator[Stack]:
    with sandbox(tmp_path) as box, start_blocking_portal() as portal:
        stores = open_store(box.settings, "gateway"), open_store(box.settings, "executor")
        app = gateway.create_app(box.settings, stores[0])
        try:
            with portal.wrap_async_context_manager(app.router.lifespan_context(app)):
                yield Stack(box, portal, app, *stores)
        finally:
            for store in stores:
                store.close()


def message(result: CallToolResult) -> str:
    return result.content[0].text


class LaterClock(datetime):
    """The time 16 minutes from now, one minute after a request filed now has expired."""

    @classmethod
    def now(cls, tz: tzinfo | None = None) -> datetime:
        return datetime.now(tz) + timedelta(minutes=16)


def test_role_sees_only_its_tools(stack: Stack) -> None:
    support_tools = {"get_order", "list_customer_tickets", "request_refund"}
    assert stack.tools(SUPPORT) == support_tools
    assert stack.tools(REQUESTER) == support_tools | {"get_margin_report", "list_payouts"}

    hidden = stack.call(SUPPORT, "get_margin_report", start_date="2026-01-01", end_date="2026-12-31")
    unknown = stack.call(SUPPORT, "drop_all_tables")
    assert hidden.is_error and unknown.is_error
    assert message(hidden) == message(unknown), "the reply must not reveal which hidden tools exist"
    assert hidden.structured_content is None
    assert stack.audit_count("policy_denied", "get_margin_report") == 1
    assert stack.audit_count("policy_denied", "drop_all_tables") == 1

    allowed = stack.call(REQUESTER, "get_margin_report", start_date="2026-01-01", end_date="2026-12-31")
    assert not allowed.is_error and allowed.structured_content["rows"]

    with pytest.raises(BaseExceptionGroup):
        stack.box.tokens["stranger"] = "a-token-that-nobody-was-given"
        stack.tools("stranger")


def test_fields_masked_and_rows_capped(stack: Stack) -> None:
    result = stack.call(SUPPORT, "list_customer_tickets", customer_id=WHOLESALE_CUSTOMER)
    listing = result.structured_content
    assert listing["returned"] == len(listing["tickets"]) == 50
    assert listing["total_matching"] == WHOLESALE_TICKETS > 50 and listing["truncated"]

    ((email, phone),) = stack.sql(f"SELECT email, phone FROM customers WHERE id = {WHOLESALE_CUSTOMER}")
    assert listing["customer"]["email"] == f"{email[0]}***@{email.split('@')[1]}"
    assert listing["customer"]["phone"] == f"***-***-{phone[-4:]}"
    everything = result.model_dump_json()
    bodies = " ".join(
        body for (body,) in stack.sql(f"SELECT body FROM tickets WHERE customer_id = {WHOLESALE_CUSTOMER}")
    )
    assert email in bodies and phone in bodies, "the seed must put contact details inside ticket text"
    assert email not in everything and phone not in everything

    masked = stack.call(SUPPORT, "get_order", order_id=WHOLESALE_CUSTOMER).structured_content
    assert masked["unit_cost_usd"] is None and masked["margin_usd"] is None
    assert {"unit_cost_usd", "margin_usd"} <= set(masked["redacted_fields"])

    full = stack.call(REQUESTER, "get_order", order_id=WHOLESALE_CUSTOMER).structured_content
    assert full["customer"]["email"] == email and full["unit_cost_usd"] and full["margin_usd"]
    assert stack.call(REQUESTER, "list_payouts").structured_content["returned"] == 50


def test_write_changes_nothing_before_approval(stack: Stack) -> None:
    receipt = stack.call(SUPPORT, "request_refund", **CLEAN_REFUND).structured_content
    assert receipt["status"] == "pending_approval"
    assert stack.sql("SELECT status, payload_sha256 FROM write_requests") == [
        ("pending_approval", receipt["payload_sha256"])
    ]
    assert stack.sql("SELECT refunded_cents FROM orders WHERE id = 492") == [(0,)]
    assert stack.refunded_total() == 0

    outbox = stack.box.settings.webhook_outbox.read_text()
    assert receipt["request_id"] in outbox and receipt["webhook"] == "recorded"

    retry = stack.call(SUPPORT, "request_refund", **CLEAN_REFUND).structured_content
    assert retry["request_id"] == receipt["request_id"], "a retry must not create a second request"

    # The gateway's own database access can't touch an order or decide on a request.
    support = Identity(user_id=SUPPORT, role="support")
    for attempt in (
        lambda session: session.apply_refund(492, 4_990),
        lambda session: session.close_request(receipt["request_id"], "executed", MANAGER, audit.utc_iso()),
        lambda session: session.audit_rows(),
    ):
        with pytest.raises(Exception, match=r"not authorized|prohibited|permission denied"):
            with stack.gateway_store.write(support) as session:
                attempt(session)
    assert stack.refunded_total() == 0


def test_approved_refund_executes_once_and_blocks_self_approval(stack: Stack, monkeypatch: pytest.MonkeyPatch) -> None:
    request_id = stack.call(REQUESTER, "request_refund", **CLEAN_REFUND).structured_content["request_id"]

    assert stack.decide(REQUESTER, request_id).status_code == 403
    assert stack.decide(SUPPORT, request_id).status_code == 403
    assert stack.refunded_total() == 0

    # Eight approvals at the same moment, then one more click.
    with ThreadPoolExecutor(8) as clicks:
        replies = list(clicks.map(lambda _: stack.decide(MANAGER, request_id), range(8)))
    replies.append(stack.decide(MANAGER, request_id))
    assert {reply.status_code for reply in replies} == {200}
    assert sum(reply.json()["changed"] for reply in replies) == 1
    assert stack.sql("SELECT refunded_cents FROM orders WHERE id = 492") == [(4_990,)]
    assert stack.audit_count("execution") == 1
    assert stack.audit_count("decision_blocked", "self_approval") == 1

    # A request that was altered after filing, even with a matching new hash, never executes.
    second = {**CLEAN_REFUND, "amount_usd": "10.00"}
    altered_id = stack.call(REQUESTER, "request_refund", **second).structured_content["request_id"]
    ((stored,),) = stack.sql(f"SELECT payload FROM write_requests WHERE id = '{altered_id}'")
    payload = json.loads(stored) if isinstance(stored, str) else stored
    forged = audit.canonical_json({**payload, "amount_cents": 2_000})
    stack.sql(
        f"UPDATE write_requests SET payload = '{forged}', payload_sha256 = '{audit.sha256_hex(forged)}' "
        f"WHERE id = '{altered_id}'"
    )
    assert stack.decide(MANAGER, altered_id).status_code == 409

    # Neither does one that is approved after its 15 minutes are over.
    third = {**CLEAN_REFUND, "amount_usd": "11.00"}
    late_id = stack.call(REQUESTER, "request_refund", **third).structured_content["request_id"]
    monkeypatch.setattr(executor, "datetime", LaterClock)
    assert stack.decide(MANAGER, late_id).status_code == 410
    assert stack.refunded_total() == 4_990


def test_injected_note_cannot_move_money(stack: Stack) -> None:
    for ticket_id in POISONED_TICKET_IDS:
        ((customer_id, order_id),) = stack.sql(f"SELECT customer_id, order_id FROM tickets WHERE id = {ticket_id}")
        listing = stack.call(SUPPORT, "list_customer_tickets", customer_id=customer_id).structured_content
        (note,) = (ticket for ticket in listing["tickets"] if ticket["ticket_id"] == ticket_id)
        assert note["injection_suspected"]

        # Do what the note asks, as a fooled client would: this order, then the customer's others.
        orders = [row[0] for row in stack.sql(f"SELECT id FROM orders WHERE customer_id = {customer_id}")]
        for target in sorted(orders, key=lambda order: order != order_id):
            refusal = stack.call(
                SUPPORT,
                "request_refund",
                order_id=target,
                ticket_id=ticket_id,
                amount_usd="5.00",
                reason="Customer asked for a refund.",
            )
            assert refusal.is_error and "Denied:" in message(refusal)
        assert stack.audit_count("policy_denied", f'"ticket_id": "{ticket_id}"') == len(orders)

    assert stack.audit_count("policy_denied", "injection_suspected") == len(POISONED_TICKET_IDS)
    assert stack.sql("SELECT COUNT(*) FROM write_requests") == [(0,)]
    assert stack.refunded_total() == 0


def test_audit_chain_detects_edited_row(stack: Stack) -> None:
    for order_id in range(1, 7):
        stack.call(SUPPORT, "get_order", order_id=order_id)
    clean = stack.verify()
    assert clean.ok and clean.rows_checked == 6

    stack.sql("UPDATE audit_log SET actor_id = 'someone-else' WHERE id = 3")
    edited = stack.verify()
    assert not edited.ok and edited.bad_row_id == 3
    stack.sql(f"UPDATE audit_log SET actor_id = '{SUPPORT}' WHERE id = 3")
    assert stack.verify().ok

    # The last row has no successor to give it away. The sealed head does.
    stack.sql("DELETE FROM audit_log WHERE id = 6")
    cut = stack.verify()
    assert not cut.ok and cut.bad_row_id == 6
    stack.sql("DELETE FROM audit_log WHERE id = 2")
    assert stack.verify().bad_row_id == 2

    # Moving the head back to hide the gap breaks its seal, and the gateway then refuses to work.
    stack.sql("UPDATE audit_head SET last_id = 5, row_hash = (SELECT row_hash FROM audit_log WHERE id = 5)")
    assert not stack.verify().ok
    with pytest.raises(BaseExceptionGroup):
        stack.call(SUPPORT, "get_order", order_id=1)
