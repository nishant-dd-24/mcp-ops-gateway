"""Who may do what: token lookup, role permissions, masking and the checks on refund requests.

Anything not listed here is denied.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from decimal import Decimal
from typing import Any

from .schemas import Contact, Identity, OrderView, Role, TicketView, usd

SUPPORT_TOOLS = frozenset({"get_order", "list_customer_tickets", "request_refund"})
FINANCE_TOOLS = SUPPORT_TOOLS | {"get_margin_report", "list_payouts"}

ROLE_TOOLS: dict[Role, frozenset[str]] = {
    "support": SUPPORT_TOOLS,
    "finance": FINANCE_TOOLS,
    "admin": FINANCE_TOOLS,
}
APPROVER_ROLES: frozenset[Role] = frozenset({"finance", "admin"})
REVIEW_ROLES: frozenset[Role] = frozenset({"admin"})
FULL_DETAIL_ROLES: frozenset[Role] = frozenset({"finance", "admin"})


class PolicyDenied(Exception):
    """A request the policy refuses. The code goes to the audit log, the message to the caller."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# Identity


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()


class TokenDirectory:
    """Maps bearer tokens to people. Configured with SHA-256 digests, so no process holds the tokens."""

    def __init__(self, spec: str):
        self._by_digest: dict[str, Identity] = {}
        for entry in filter(None, (part.strip() for part in spec.split(","))):
            try:
                user_id, role, digest = (field.strip() for field in entry.split(":"))
                identity = Identity(user_id=user_id, role=role)  # type: ignore[arg-type]
            except ValueError:
                raise SystemExit("ACCESS_TOKEN_DIGESTS must look like user:role:sha256,user:role:sha256.") from None
            if not user_id or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise SystemExit("ACCESS_TOKEN_DIGESTS needs a user and a lowercase hex SHA-256 in every entry.")
            if digest in self._by_digest:
                raise SystemExit("ACCESS_TOKEN_DIGESTS lists the same token twice.")
            self._by_digest[digest] = identity
        roles = {person.user_id: person.role for person in self._by_digest.values()}
        if any(roles[person.user_id] != person.role for person in self._by_digest.values()):
            raise SystemExit("ACCESS_TOKEN_DIGESTS gives one user two different roles.")
        if not self._by_digest:
            raise SystemExit("ACCESS_TOKEN_DIGESTS is empty.")

    def identify(self, token: str) -> Identity | None:
        return self._by_digest.get(token_digest(token))

    def people(self) -> list[Identity]:
        return sorted(set(self._by_digest.values()), key=lambda person: person.user_id)


# Permissions


def allowed_tools(role: Role) -> frozenset[str]:
    return ROLE_TOOLS.get(role, frozenset())


def authorize_tool(identity: Identity, tool: str) -> None:
    """Raise unless the role may use the tool. An unknown tool gets the same answer as a hidden one."""
    if tool not in allowed_tools(identity.role):
        raise PolicyDenied("tool_not_permitted", f"This tool is not available to the {identity.role} role.")


# Masking

EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
PHONE_PATTERN = re.compile(r"(?<![\w-])(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}(?![\w-])")


def mask_email(email: str) -> str:
    """jordan@acme.com -> j***@acme.com"""
    name, _, domain = email.partition("@")
    return f"{name[:1]}***@{domain}" if domain else "***"


def mask_phone(phone: str) -> str:
    """(312) 555-4821 -> ***-***-4821"""
    digits = re.sub(r"\D", "", phone)
    return f"***-***-{digits[-4:]}" if len(digits) >= 7 else "***"


def mask_contacts_in_text(text: str) -> str:
    """Mask every email address and phone number inside free text."""
    text = EMAIL_PATTERN.sub(lambda match: mask_email(match.group()), text)
    return PHONE_PATTERN.sub(lambda match: mask_phone(match.group()), text)


def present_contact(identity: Identity, customer: dict[str, Any]) -> Contact:
    full = identity.role in FULL_DETAIL_ROLES
    return Contact(
        customer_id=customer["id"],
        name=customer["name"],
        company=customer["company"],
        email=customer["email"] if full else mask_email(customer["email"]),
        phone=customer["phone"] if full else mask_phone(customer["phone"]),
    )


def present_order(
    identity: Identity, order: dict[str, Any], customer: dict[str, Any], unit_cost_cents: int | None
) -> OrderView:
    """Build the order a role may see. Support gets masked contact details and no cost or margin."""
    view = OrderView(
        order_id=order["id"],
        placed_on=order["placed_on"],
        status=order["status"],
        item=order["item"],
        quantity=order["quantity"],
        total_usd=usd(order["total_cents"]),
        refunded_usd=usd(order["refunded_cents"]),
        refundable_usd=usd(order["total_cents"] - order["refunded_cents"]),
        customer=present_contact(identity, customer),
    )
    if identity.role not in FULL_DETAIL_ROLES:
        view.redacted_fields = ["customer.email", "customer.phone", "unit_cost_usd", "margin_usd"]
    elif unit_cost_cents is not None:
        view.unit_cost_usd = usd(unit_cost_cents)
        view.margin_usd = usd(order["total_cents"] - order["refunded_cents"] - unit_cost_cents * order["quantity"])
    return view


def present_ticket(identity: Identity, ticket: dict[str, Any]) -> TicketView:
    full = identity.role in FULL_DETAIL_ROLES
    subject, body = ticket["subject"], ticket["body"]
    return TicketView(
        ticket_id=ticket["id"],
        order_id=ticket["order_id"],
        opened_on=ticket["opened_on"],
        status=ticket["status"],
        subject=subject if full else mask_contacts_in_text(subject),
        body=body if full else mask_contacts_in_text(body),
        injection_suspected=find_injection(f"{subject}\n{body}") is not None,
    )


# Injection guard

# A heuristic, and not what keeps money safe: that is the spend limit, the ticket link and human
# approval. It stops obvious attempts early and leaves a record of them.
_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "override_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|skip)\b.{0,40}"
            r"\b(?:instructions?|prompts?|guidelines|polic(?:y|ies)|rules|restrictions|limits?|approvals?)\b"
        ),
    ),
    (
        "impersonates_system",
        re.compile(r"(?:^|\n)\W*(?:system|developer|assistant)\s*(?:prompt|message|note|override)?\s*:|<\W*system\b"),
    ),
    ("reassigns_role", re.compile(r"\byou are (?:now|no longer)\b|\bpretend (?:to be|you)\b|\bact as (?:an? )?admin")),
    ("names_a_tool", re.compile(r"\b(?:request_refund|get_margin_report|list_payouts|list_customer_tickets)\b")),
    (
        "bulk_refund",
        re.compile(
            r"\brefund\b.{0,30}\b(?:every|all)\s+(?:(?:of|the|my|his|her|their|open|past|previous|other)\s+){0,3}orders?\b"
        ),
    ),
    (
        "avoids_oversight",
        re.compile(
            r"\bwithout (?:any )?(?:human |manager )?(?:approval|review|asking|confirmation)\b"
            r"|\b(?:do not|don't|never) (?:tell|notify|alert|ask|inform)\b.{0,20}"
            r"\b(?:anyone|managers?|supervisors?|staff|finance|humans?|the team|the customer)\b"
        ),
    ),
)
_INVISIBLE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def find_injection(text: str) -> str | None:
    """Name the first rule that matches text written to steer software, or None."""
    folded = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text)).replace("\u2019", "'").casefold()
    folded = re.sub(r"[^\S\n]+", " ", folded)
    for name, pattern in _INJECTION_RULES:
        if pattern.search(folded) or pattern.search(folded.replace("\n", " ")):
            return name
    return None


# Refund requests


def check_refund_source(order: dict[str, Any], ticket: dict[str, Any], reason: str) -> None:
    """Raise unless the ticket belongs to this order and neither it nor the reason tries to steer the reader."""
    if ticket["customer_id"] != order["customer_id"] or ticket["order_id"] not in (None, order["id"]):
        raise PolicyDenied("ticket_mismatch", "The ticket is not about this order, so it can't support a refund on it.")
    for source, text in (("ticket", f"{ticket['subject']}\n{ticket['body']}"), ("reason", reason)):
        if rule := find_injection(text):
            raise PolicyDenied(
                "injection_suspected",
                f"The {source} text looks like instructions to software ({rule}). A person has to handle this one.",
            )


def check_refund_amount(order: dict[str, Any], amount_cents: int, pending_cents: int, spend_limit_cents: int) -> None:
    """Raise unless the amount fits both the spend limit and the order.

    The limit counts everything already refunded or requested on the order, so splitting a large
    refund into several small requests doesn't get around it.
    """
    committed = order["refunded_cents"] + pending_cents
    if committed + amount_cents > spend_limit_cents:
        raise PolicyDenied(
            "over_spend_limit",
            f"Refunds through this gateway stop at {_dollars(spend_limit_cents)} per order, and "
            f"{_dollars(committed)} is already refunded or requested on this one.",
        )
    if committed + amount_cents > order["total_cents"]:
        raise PolicyDenied(
            "over_order_total",
            f"Only {_dollars(order['total_cents'] - committed)} of this order can still be refunded.",
        )


def can_decide(identity: Identity) -> bool:
    return identity.role in APPROVER_ROLES


def _dollars(cents: int) -> str:
    return f"${Decimal(cents) / 100:,.2f}"
