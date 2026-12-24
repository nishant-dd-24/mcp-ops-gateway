"""The approval service: a page for the person who decides, and the only code that changes an order.

It runs as its own process with its own database credentials. Approvers sign in with their user id
and token (HTTP Basic, so the browser asks for them) or send the token as a bearer token.
"""

import base64
import binascii
import hashlib
import hmac
import logging
import os
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from html import escape
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from . import audit, policy
from .config import Settings
from .schemas import AccessReview, AuditRow, ChainReport, DecisionResult, Identity, RefundPayload, WriteRequest, usd
from .store import Session, Store, open_store

Action = Literal["approve", "reject"]


class Blocked(Exception):
    """A decision that was refused, with the HTTP status that explains it."""

    def __init__(self, http_status: int, code: str, message: str):
        super().__init__(message)
        self.http_status = http_status
        self.code = code
        self.message = message


# Decisions


def verified_payload(session: Session, request: WriteRequest) -> RefundPayload:
    """Return the payload, or raise unless the audit log vouches for it.

    The hash stored next to the payload could be edited along with it, so it is also compared with
    the hash that the log recorded when the request was filed. A request that the log shows as
    executed can't go back to pending either.
    """
    history = [row for row in session.audit_rows(request_id=request.id) if audit.hash_row(row) == row.row_hash]
    filed = [row.detail.get("payload_sha256") for row in history if row.event == "write_request_created"]
    executed = any(row.event == "execution" for row in history)
    digest = audit.sha256_hex(audit.canonical_json(request.payload))
    if digest == request.payload_sha256 and filed == [digest] and executed == (request.status == "executed"):
        payload = RefundPayload.model_validate(request.payload)
        if payload.request_id == request.id:
            return payload
    raise Blocked(
        409,
        "payload_mismatch",
        "The stored request no longer matches the audit log, so it can't be approved. "
        "Reject it and ask for a new request.",
    )


def decide(
    store: Store, settings: Settings, request_id: str, approver: Identity, action: Action, seen_sha256: str | None
) -> DecisionResult:
    """Approve or reject one request. Everything happens in a single transaction.

    Writers take turns (see Store.write), so of two approvals that arrive together the second one
    finds the request already executed and changes nothing.
    """
    blocked: Blocked | None = None
    result: DecisionResult | None = None
    with store.write(approver) as session:
        now = datetime.now(UTC)
        request = session.write_request(request_id)
        if request is None:
            raise Blocked(404, "not_found", "There is no request with this id.")

        def record(event: str, **detail: Any) -> None:
            audit.append(session, settings.signing_key, event, approver, detail, request_id=request_id)

        try:
            if not policy.can_decide(approver):
                raise Blocked(403, "role_not_permitted", f"The {approver.role} role can't decide on refunds.")
            if action == "approve":
                result = _approve(session, request, approver, seen_sha256, now, record)
            else:
                result = _reject(session, request, approver, now, record)
        except Blocked as refusal:
            # Leave the transaction normally, so that the refusal itself is committed to the log.
            blocked = refusal
            record("decision_blocked", action=action, code=refusal.code)
            if refusal.code == "expired" and request.status == "pending_approval":
                session.close_request(request_id, "expired", approver.user_id, audit.utc_iso(now))
    if result is None:
        raise blocked or RuntimeError(f"No decision was made on {request_id}")
    return result


def _approve(
    session: Session, request: WriteRequest, approver: Identity, seen_sha256: str | None, now: datetime, record: Any
) -> DecisionResult:
    payload = verified_payload(session, request)
    if approver.user_id == payload.requester_id:
        raise Blocked(403, "self_approval", "You requested this refund, so someone else has to approve it.")
    if seen_sha256 is not None and seen_sha256 != request.payload_sha256:
        raise Blocked(409, "payload_mismatch", "The page you approved showed different content. Reload it and check.")
    if request.status == "executed":
        record("approval_repeated", status=request.status)
        return _result(session, request, payload.order_id, changed=False, message="Already refunded. Nothing changed.")
    if request.status == "rejected":
        raise Blocked(409, "already_rejected", "This request was already rejected.")
    if request.status == "expired" or now >= datetime.fromisoformat(payload.expires_at):
        raise Blocked(410, "expired", "This request has expired. Nothing was refunded. Ask for a new request.")
    if not session.apply_refund(payload.order_id, payload.amount_cents):
        raise Blocked(409, "exceeds_order", "This refund is more than what is left on the order. Nothing was refunded.")
    if not session.close_request(request.id, "executed", approver.user_id, audit.utc_iso(now)):
        raise RuntimeError(f"{request.id} changed status inside a locked transaction")
    record("approval", payload_sha256=request.payload_sha256)
    record("execution", order_id=payload.order_id, amount_cents=payload.amount_cents)
    done = request.model_copy(update={"status": "executed", "approver_id": approver.user_id})
    return _result(session, done, payload.order_id, changed=True, message="Refunded.")


def _reject(session: Session, request: WriteRequest, approver: Identity, now: datetime, record: Any) -> DecisionResult:
    # A tampered request can still be rejected: that is how it gets closed.
    order_id = request.payload.get("order_id") if isinstance(request.payload.get("order_id"), int) else None
    if request.status == "rejected":
        record("rejection_repeated", status=request.status)
        return _result(session, request, order_id, changed=False, message="Already rejected. Nothing changed.")
    if request.status == "executed" or any(
        row.event == "execution" for row in session.audit_rows(request_id=request.id)
    ):
        raise Blocked(409, "already_executed", "This refund was already approved and carried out.")
    if request.status == "expired":
        raise Blocked(410, "expired", "This request has expired. Nothing was refunded.")
    session.close_request(request.id, "rejected", approver.user_id, audit.utc_iso(now))
    record("rejection", payload_sha256=request.payload_sha256)
    done = request.model_copy(update={"status": "rejected", "approver_id": approver.user_id})
    return _result(session, done, order_id, changed=True, message="Rejected. Nothing was refunded.")


def _result(
    session: Session, request: WriteRequest, order_id: int | None, *, changed: bool, message: str
) -> DecisionResult:
    order = session.order(order_id) if order_id else None
    return DecisionResult(
        request_id=request.id,
        status=request.status,
        changed=changed,
        order_id=order_id,
        refunded_usd=usd(order["refunded_cents"]) if order else None,
        decided_by=request.approver_id,
        message=message,
    )


# Access review


def access_review(store: Store, settings: Settings, directory: policy.TokenDirectory, month: str) -> AccessReview:
    """Summarise one month of the audit log and check the whole chain."""
    events: Counter[str] = Counter()
    denials: Counter[str] = Counter()
    calls: Counter[str] = Counter()
    decisions: list[dict[str, Any]] = []
    with store.read(audit.AUDITOR) as session:
        last_id = 0
        while rows := session.audit_rows(after_id=last_id, month=month):
            for row in rows:
                events[row.event] += 1
                calls[row.actor_id] += 1
                if "code" in row.detail:
                    denials[row.detail["code"]] += 1
                if row.event in ("approval", "rejection"):
                    request = session.write_request(row.request_id or "")
                    payload = request.payload if request else {}
                    cents = payload.get("amount_cents")
                    decisions.append(
                        {
                            "request_id": row.request_id,
                            "decision": row.event,
                            "decided_by": row.actor_id,
                            "requested_by": payload.get("requester_id"),
                            "amount_usd": f"{cents / 100:.2f}" if isinstance(cents, int) else None,
                        }
                    )
            last_id = rows[-1].id
    return AccessReview(
        month=month,
        users=[
            {
                "user_id": person.user_id,
                "role": person.role,
                "tools": sorted(policy.allowed_tools(person.role)),
                "can_approve": policy.can_decide(person),
                "log_entries": calls[person.user_id],
            }
            for person in directory.people()
        ],
        events=dict(sorted(events.items())),
        denials_by_code=dict(sorted(denials.items())),
        decisions=decisions,
        chain=audit.verify_chain(store, settings.signing_key),
    )


# Page

# Tokens first: components below only use the variables. Every face ships with an operating system,
# so the page needs no network.
_CSS = """
:root {
  color-scheme: light dark;
  --paper: #f4f8f4; --ink: #16211b; --muted: #4d5b53; --rule: #b9c6bd; --quote: #e8efe9;
  --action: #1b5a3c; --action-press: #12432c; --on-action: #ffffff; --problem: #9c2f16;
  --display: Charter, "Bitstream Charter", "Sitka Text", Cambria, serif;
  --text: Seravek, "Gill Sans Nova", Ubuntu, Calibri, Carlito, "DejaVu Sans", sans-serif;
  --code: ui-monospace, "Cascadia Code", Menlo, Consolas, "DejaVu Sans Mono", monospace;
  --s1: 0.25rem; --s2: 0.5rem; --s3: 0.75rem; --s5: 1.25rem; --s8: 2rem; --s12: 3rem;
  --small: 0.875rem; --body: 1rem; --lead: 1.25rem; --title: 2rem; --corner: 3px;
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #131a16; --ink: #e3ebe5; --muted: #a3b2a8; --rule: #3a4940; --quote: #1c2620;
    --action: #8ccfa9; --action-press: #a9dfc0; --on-action: #0d1f15; --problem: #f0997f;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--paper); color: var(--ink); font: var(--body)/1.5 var(--text); }
main { max-width: 42rem; padding: var(--s8) var(--s5) var(--s12); }
h1 { font: 700 var(--title)/1.15 var(--display); margin: 0 0 var(--s8); text-wrap: balance; }
h2 { font: 700 var(--lead)/1.3 var(--display); margin: var(--s8) 0 var(--s2); }
p { margin: 0 0 var(--s3); max-width: 65ch; }
.state { margin-bottom: var(--s5); }
.problem::before { content: "!"; color: var(--problem); font: 700 var(--lead)/1 var(--display);
  margin-right: var(--s2); }
.ledger { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums lining-nums; }
.ledger th { text-align: left; font-weight: 400; padding: var(--s1) var(--s3) var(--s1) 0; }
.ledger td { text-align: right; font-family: var(--display); padding: var(--s1) 0; white-space: nowrap; }
.ledger .this th, .ledger .this td { font-size: var(--lead); font-weight: 700; }
.ledger .rest th, .ledger .rest td { border-top: 4px double var(--ink); padding-top: var(--s2); }
dl { display: grid; grid-template-columns: minmax(7rem, 11rem) 1fr; gap: var(--s1) var(--s5); margin: var(--s8) 0 0; }
dt { color: var(--muted); }
dd { margin: 0; overflow-wrap: anywhere; }
blockquote { margin: 0 0 var(--s2); padding: var(--s3) var(--s5); background: var(--quote); white-space: pre-line;
  overflow-wrap: anywhere; }
.aside { color: var(--muted); font-size: var(--small); }
form { display: flex; flex-wrap: wrap; gap: var(--s3); margin: var(--s8) 0 var(--s3); }
button { font: 700 var(--body)/1.2 var(--text); min-height: 44px; padding: var(--s2) var(--s5); cursor: pointer;
  border: 1px solid var(--action); border-radius: var(--corner); background: transparent; color: var(--action); }
button:hover { background: var(--quote); }
button.primary { background: var(--action); color: var(--on-action); }
button.primary:hover, button.primary:active { background: var(--action-press); border-color: var(--action-press); }
button:active { background: var(--rule); }
:focus-visible { outline: 3px solid var(--ink); outline-offset: 2px; }
a { color: var(--action); }
code { font: var(--small)/1.5 var(--code); word-break: break-all; }
pre { margin: 0 0 var(--s3); white-space: pre-wrap; }
details { margin-top: var(--s8); }
summary { cursor: pointer; min-height: 24px; }
summary + * { margin-top: var(--s3); }
ol { list-style: none; margin: 0; padding: 0; }
li { padding: var(--s2) 0; border-top: 1px solid var(--rule); }
li time { color: var(--muted); font-size: var(--small); display: block; }
@media (max-width: 30rem) {
  dl { grid-template-columns: 1fr; gap: 0; }
  dd { margin-bottom: var(--s2); }
  form button { flex: 1 1 100%; }
}
@media (forced-colors: active) { button { border-color: ButtonText; } }
"""
_CSP = (
    f"default-src 'none'; style-src 'sha256-{base64.b64encode(hashlib.sha256(_CSS.encode()).digest()).decode()}'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
PAGE_HEADERS = {
    "Content-Security-Policy": _CSP,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}

_EVENTS = {
    "write_request_created": "Requested by {actor}",
    "approval": "Approved by {actor}",
    "execution": "Refund carried out",
    "rejection": "Rejected by {actor}",
    "approval_repeated": "Approved again by {actor}, no change",
    "rejection_repeated": "Rejected again by {actor}, no change",
}
_BLOCKED_EVENTS = {
    "self_approval": "Approval by {actor} blocked: they made the request",
    "expired": "Decision by {actor} blocked: the request had expired",
    "payload_mismatch": "Approval by {actor} blocked: the content had changed",
    "role_not_permitted": "Decision by {actor} blocked: their role can't approve",
}


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    """Wrap already escaped markup in the page shell."""
    html = (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{escape(title)}</title>'
        f'<meta name="viewport" content="width=device-width, initial-scale=1"><style>{_CSS}</style></head>'
        f"<body><main>{body}</main></body></html>"
    )
    return HTMLResponse(html, status_code=status, headers=PAGE_HEADERS)


def message_page(title: str, message: str, status: int, back: str | None = None) -> HTMLResponse:
    link = f'<p><a href="{escape(back)}">Back to the request</a></p>' if back else ""
    return page(title, f"<h1>{escape(title)}</h1><p>{escape(message)}</p>{link}", status)


def render_request(session: Session, request: WriteRequest, viewer: Identity, form_token: str) -> HTMLResponse:
    """Show a request in whatever state it is in. All stored text is escaped here."""
    tampered = None
    try:
        verified_payload(session, request)
    except Blocked as refusal:
        tampered = refusal
    payload = request.payload
    order_id, amount = payload.get("order_id"), payload.get("amount_cents")
    order = session.order(order_id) if isinstance(order_id, int) else None
    customer = session.customer(order["customer_id"]) if order else None
    ticket = session.ticket(payload["ticket_id"]) if isinstance(payload.get("ticket_id"), int) else None
    amount = amount if isinstance(amount, int) else 0
    expires_at = _moment(payload.get("expires_at"))
    state, problem, buttons = _state(request, viewer, payload, tampered, expires_at)

    heading = f"Refund {_money(amount)} on order {order_id}"
    parts = [f'<p class="state{" problem" if problem else ""}">{escape(state)}</p>', f"<h1>{escape(heading)}</h1>"]
    if order:
        still_open = request.status == "pending_approval" and not tampered and not _is_over(expires_at)
        parts.append(_ledger(order["total_cents"], order["refunded_cents"], amount, request.status, still_open))
    details = {
        "Reason given": payload.get("reason"),
        "Requested by": f"{payload.get('requester_id')} ({payload.get('requester_role')})",
        "Customer": f"{customer['name']}, {customer['company']}" if customer else None,
        "Order": f"{order['quantity']} × {order['item']}, {order['status']}, placed {_day(order['placed_on'])}"
        if order
        else None,
    }
    rows = "".join(f"<dt>{escape(k)}</dt><dd>{escape(str(v))}</dd>" for k, v in details.items() if v)
    parts.append(f"<dl>{rows}</dl>")
    if ticket:
        subject, body = (escape(policy.mask_contacts_in_text(ticket[part])) for part in ("subject", "body"))
        parts.append(
            f"<h2>What the customer wrote</h2><blockquote><strong>{subject}</strong>\n{body}</blockquote>"
            f'<p class="aside">Ticket {ticket["id"]}, {_day(ticket["opened_on"])}. Nobody has checked these claims.</p>'
        )
    if buttons:
        parts.append(_form(request, form_token, amount, buttons))
    parts.append(_sealed(request))
    parts.append(_history(session.audit_rows(request_id=request.id)))
    return page(heading, "".join(parts))


def _state(
    request: WriteRequest,
    viewer: Identity,
    payload: dict[str, Any],
    tampered: Blocked | None,
    expires_at: datetime | None,
) -> tuple[str, bool, tuple[Action, ...]]:
    """The sentence at the top, whether it reports a problem, and the actions that make sense."""
    decided = f"{request.approver_id} on {_clock(request.decided_at)}" if request.decided_at else ""
    decider = policy.can_decide(viewer)
    if request.status == "executed":
        note = " The stored request has been changed since then." if tampered else ""
        return f"Refunded. Approved by {decided}.{note}", bool(tampered), ()
    if request.status == "rejected":
        return f"Rejected by {decided}. Nothing was refunded.", False, ()
    if tampered:
        return tampered.message, True, ("reject",) if decider else ()
    if request.status == "expired" or _is_over(expires_at):
        return f"This request expired on {_clock(expires_at)}. Nothing was refunded.", True, ()
    if viewer.user_id == payload.get("requester_id"):
        until = f" It expires on {_clock(expires_at)}."
        return f"You requested this refund, so someone else has to approve it.{until}", False, ()
    minutes = max(1, round((expires_at - datetime.now(UTC)).total_seconds() / 60))
    unit = "minute" if minutes == 1 else "minutes"
    return (
        f"Waiting for your decision. Expires in {minutes} {unit}, on {_clock(expires_at)}.",
        False,
        ("approve", "reject"),
    )


def _is_over(expires_at: datetime | None) -> bool:
    return expires_at is None or datetime.now(UTC) >= expires_at


def _ledger(total: int, refunded: int, amount: int, status: str, still_open: bool) -> str:
    """The arithmetic behind the decision. After execution the order already includes this refund."""
    others = refunded - amount if status == "executed" else refunded
    applies = still_open or status == "executed"
    left = total - others - (amount if applies else 0)
    label = "This refund" if applies else "This refund (not carried out)"
    lines = (
        ("", "Order total", _money(total)),
        ("", "Other refunds", _money(others)),
        ("this", label, _money(amount)),
        ("rest", "Left on the order", _money(left)),
    )
    rows = "".join(f'<tr class="{c}"><th scope="row">{escape(k)}</th><td>{v}</td></tr>' for c, k, v in lines)
    return f'<table class="ledger">{rows}</table>'


def _form(request: WriteRequest, form_token: str, amount: int, actions: tuple[Action, ...]) -> str:
    base = f"/approvals/{escape(request.id)}"
    labels = {"approve": f"Approve refund of {_money(amount)}", "reject": "Reject request"}
    buttons = "".join(
        f'<button type="submit" formaction="{base}/{action}"{" class=primary" if action == "approve" else ""}>'
        f"{labels[action]}</button>"
        for action in actions
    )
    return (
        f'<form method="post" action="{base}/reject">'
        f'<input type="hidden" name="payload_sha256" value="{escape(request.payload_sha256)}">'
        f'<input type="hidden" name="form_token" value="{form_token}">{buttons}</form>'
    )


def _sealed(request: WriteRequest) -> str:
    return (
        "<details><summary>Exact content and fingerprint</summary>"
        f"<pre><code>{escape(audit.canonical_json(request.payload))}</code></pre>"
        f"<p>SHA-256 <code>{escape(request.payload_sha256)}</code></p></details>"
    )


def _history(rows: list[AuditRow]) -> str:
    items = []
    for row in rows:
        code = row.detail.get("code")
        text = _EVENTS.get(row.event) or _BLOCKED_EVENTS.get(str(code)) or f"{row.event} ({code}) by {{actor}}"
        moment = datetime.fromisoformat(row.ts)
        items.append(
            f'<li>{escape(text.format(actor=row.actor_id))}<time datetime="{row.ts}">{_clock(moment)}, '
            f"log row {row.id}</time></li>"
        )
    return f"<h2>Record</h2><ol>{''.join(items)}</ol>" if items else ""


def _money(cents: int) -> str:
    return f"${cents / 100:,.2f}"


def _moment(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else None


def _clock(moment: datetime | None) -> str:
    return f"{moment.astimezone(UTC):%-d %b %Y at %H:%M} UTC" if moment else "an unknown date"


def _day(iso: str) -> str:
    return f"{datetime.fromisoformat(iso):%-d %b %Y}"


# HTTP


@dataclass(frozen=True)
class Caller:
    identity: Identity
    via_browser: bool


def create_app(settings: Settings, store: Store) -> FastAPI:
    directory = policy.TokenDirectory(settings.access_token_digests)
    app = FastAPI(title="Refund approvals", docs_url=None, redoc_url=None, openapi_url=None)

    def signed_in(request: Request) -> Caller:
        """Accept a bearer token, or HTTP Basic with the user id and the token as its password."""
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer" and (identity := directory.identify(value)):
            return Caller(identity, via_browser=False)
        if scheme.lower() == "basic":
            try:
                user_id, _, token = base64.b64decode(value, validate=True).decode().partition(":")
            except (binascii.Error, UnicodeDecodeError):
                user_id, token = "", ""
            identity = directory.identify(token)
            if identity and identity.user_id == user_id:
                return Caller(identity, via_browser=True)
        raise HTTPException(401, "Sign in with your user id and access token.")

    SignedIn = Annotated[Caller, Depends(signed_in)]

    def form_token(request_id: str, identity: Identity) -> str:
        """Ties the form to this person and request, so another site can't submit it for them."""
        key = settings.signing_key.get_secret_value().encode()
        return hmac.new(key, f"form:{request_id}:{identity.user_id}".encode(), hashlib.sha256).hexdigest()

    def wants_page(request: Request) -> bool:
        return "text/html" in request.headers.get("accept", "")

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, error: HTTPException) -> Response:
        headers = (
            {"WWW-Authenticate": 'Basic realm="Refund approvals", charset="UTF-8"'} if error.status_code == 401 else {}
        )
        if wants_page(request):
            title = "Sign in to continue" if error.status_code == 401 else "This request was refused"
            response: Response = message_page(title, str(error.detail), error.status_code)
        else:
            response = JSONResponse({"code": "http_error", "message": error.detail}, status_code=error.status_code)
        response.headers.update(headers)
        return response

    @app.exception_handler(Blocked)
    async def blocked(request: Request, error: Blocked) -> Response:
        if not wants_page(request):
            return JSONResponse({"code": error.code, "message": error.message}, status_code=error.http_status)
        if error.code == "not_found":
            return message_page("Request not found", "Check the link, or ask for the refund again.", 404)
        path = re.sub(r"/(approve|reject)$", "", request.url.path)
        return message_page("Nothing was changed", error.message, error.http_status, back=path)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/approvals/{request_id}")
    def show(request_id: str, caller: SignedIn) -> HTMLResponse:
        with store.read(caller.identity) as session:
            request = session.write_request(request_id)
            # Someone who may not see a request gets the same answer as for one that doesn't exist.
            is_requester = request is not None and request.payload.get("requester_id") == caller.identity.user_id
            if request is None or not (policy.can_decide(caller.identity) or is_requester):
                raise Blocked(404, "not_found", "There is no request with this id.")
            return render_request(session, request, caller.identity, form_token(request_id, caller.identity))

    async def submitted(request: Request) -> dict[str, str]:
        """Fields of the form, or of a JSON body. An empty body is fine for API callers."""
        if request.headers.get("content-type", "").startswith("application/json"):
            try:
                body = await request.json()
            except ValueError:
                raise HTTPException(400, "The body isn't valid JSON.") from None
            body = body if isinstance(body, dict) else {}
        else:
            body = dict(await request.form())
        return {name: value for name, value in body.items() if isinstance(value, str)}

    def respond(request: Request, request_id: str, action: Action, caller: Caller, fields: dict[str, str]) -> Response:
        if caller.via_browser:
            expected = form_token(request_id, caller.identity)
            if not hmac.compare_digest(fields.get("form_token", "").encode(), expected.encode()):
                raise HTTPException(403, "The form didn't come from the approval page. Open the request and try again.")
        result = decide(store, settings, request_id, caller.identity, action, fields.get("payload_sha256"))
        if wants_page(request):
            return RedirectResponse(f"/approvals/{result.request_id}", status_code=303)
        return JSONResponse(result.model_dump(mode="json"))

    @app.post("/approvals/{request_id}/approve")
    def approve(
        request: Request, request_id: str, caller: SignedIn, fields: Annotated[dict[str, str], Depends(submitted)]
    ) -> Response:
        return respond(request, request_id, "approve", caller, fields)

    @app.post("/approvals/{request_id}/reject")
    def reject(
        request: Request, request_id: str, caller: SignedIn, fields: Annotated[dict[str, str], Depends(submitted)]
    ) -> Response:
        return respond(request, request_id, "reject", caller, fields)

    def reviewer(request: Request) -> None:
        """Admins, and the access review workflow, whose token opens these two reports and nothing else."""
        given = request.headers.get("authorization", "").removeprefix("Bearer ")
        review_token = settings.access_review_token
        if review_token and hmac.compare_digest(given.encode(), review_token.get_secret_value().encode()):
            return
        if signed_in(request).identity.role not in policy.REVIEW_ROLES:
            raise HTTPException(403, "Only an admin can read the audit reports.")

    @app.get("/audit/verify", dependencies=[Depends(reviewer)])
    def verify() -> ChainReport:
        return audit.verify_chain(store, settings.signing_key)

    @app.get("/audit/summary", dependencies=[Depends(reviewer)])
    def summary(
        month: Annotated[str | None, Query(pattern=r"^20\d{2}-(0[1-9]|1[0-2])$")] = None,
    ) -> AccessReview:
        return access_review(store, settings, directory, month or f"{datetime.now(UTC):%Y-%m}")

    return app


def main() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    host, port = os.environ.get("EXECUTOR_HOST", "127.0.0.1"), int(os.environ.get("EXECUTOR_PORT", "8002"))
    settings = Settings.from_env()
    store = open_store(settings, "executor")
    try:
        uvicorn.run(create_app(settings, store), host=host, port=port)
    finally:
        store.close()


if __name__ == "__main__":
    main()
