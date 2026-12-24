"""Append-only audit log in which every row carries the hash of the row before it.

row_hash = sha256(prev_hash + canonical JSON of the row). Editing or removing a row breaks the
chain at that point. Removing the last row leaves the rest intact, so the newest id and hash are
also kept in audit_head, sealed with an HMAC key that isn't in the database.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime
from typing import Any

from pydantic import SecretStr

from .config import Settings
from .schemas import AuditRow, ChainReport, Identity
from .store import Session, Store, open_store

GENESIS_HASH = "0" * 64
AUDITOR = Identity(user_id="auditor", role="admin")
_UNSAFE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")


class AuditBroken(RuntimeError):
    """The audit head is missing or its seal is wrong. Nothing may be logged or done on top of it."""


def canonical_json(value: Any) -> str:
    """One byte-for-byte representation per value: sorted keys, no spaces, ASCII only."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utc_iso(moment: datetime | None = None) -> str:
    return (moment or datetime.now(UTC)).astimezone(UTC).isoformat(timespec="microseconds")


def clean_text(value: str, limit: int = 200) -> str:
    """Make caller-supplied text safe to store: no control characters, bounded length."""
    return _UNSAFE.sub(" ", value)[:limit]


def hash_row(row: AuditRow) -> str:
    body = row.model_dump(exclude={"prev_hash", "row_hash"})
    return sha256_hex(row.prev_hash + canonical_json(body))


def seal_head(key: SecretStr, last_id: int, row_hash: str) -> str:
    message = f"audit-head:{last_id}:{row_hash}".encode()
    return hmac.new(key.get_secret_value().encode(), message, hashlib.sha256).hexdigest()


def append(
    session: Session,
    key: SecretStr,
    event: str,
    actor: Identity,
    detail: dict[str, Any],
    request_id: str | None = None,
) -> AuditRow:
    """Add one row inside the caller's write transaction, which already holds the lock on the head."""
    head = session.audit_head()
    if head is None or not hmac.compare_digest(head["seal"], seal_head(key, head["last_id"], head["row_hash"])):
        raise AuditBroken("The audit head doesn't match its seal. Run python -m mcp_gateway.audit.")
    row = AuditRow(
        id=head["last_id"] + 1,
        ts=utc_iso(),
        event=event,
        actor_id=actor.user_id,
        actor_role=actor.role,
        request_id=request_id,
        detail=detail,
        prev_hash=head["row_hash"],
        row_hash="",
    )
    row.row_hash = hash_row(row)
    session.add_audit_row(row)
    session.set_audit_head(row.id, row.row_hash, seal_head(key, row.id, row.row_hash))
    return row


def verify_chain(store: Store, key: SecretStr) -> ChainReport:
    """Walk the whole log and report the first row that was edited or is missing."""
    checked, last_id, last_hash = 0, 0, GENESIS_HASH

    def broken(row_id: int, problem: str) -> ChainReport:
        return ChainReport(ok=False, rows_checked=checked, head_hash=last_hash, bad_row_id=row_id, problem=problem)

    with store.read(AUDITOR) as session:
        while rows := session.audit_rows(after_id=last_id):
            for row in rows:
                if row.id != last_id + 1:
                    return broken(last_id + 1, f"Row {last_id + 1} is missing.")
                if hash_row(row) != row.row_hash:
                    return broken(row.id, f"Row {row.id} was edited: its content doesn't match its hash.")
                if row.prev_hash != last_hash:
                    return broken(last_id, f"Row {last_id} was rewritten: row {row.id} was chained to other content.")
                checked, last_id, last_hash = checked + 1, row.id, row.row_hash
        head = session.audit_head()
    if head is None or not hmac.compare_digest(head["seal"], seal_head(key, head["last_id"], head["row_hash"])):
        return broken(last_id, "The audit head is missing or was changed outside this application.")
    if head["last_id"] > last_id:
        return broken(last_id + 1, f"Rows {last_id + 1} to {head['last_id']} are missing from the end of the log.")
    if head["last_id"] < last_id or head["row_hash"] != last_hash:
        return broken(last_id, f"Row {last_id} doesn't match the sealed audit head.")
    return ChainReport(ok=True, rows_checked=checked, head_hash=last_hash)


def main() -> None:
    """Check the log from the command line. Exits with 1 when the chain is broken."""
    settings = Settings.from_env()
    store = open_store(settings, "executor")
    try:
        report = verify_chain(store, settings.signing_key)
    finally:
        store.close()
    if report.ok:
        print(f"Audit chain intact: {report.rows_checked} rows, head {report.head_hash}")
        return
    print(f"AUDIT CHAIN BROKEN at row {report.bad_row_id}: {report.problem}")
    raise SystemExit(1)


if __name__ == "__main__":
    main()
