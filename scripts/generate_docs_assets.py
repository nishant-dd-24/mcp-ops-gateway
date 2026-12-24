"""Draw docs/architecture.png and docs/approval_audit_preview.png, both 1000x750.

The preview isn't a mock-up: the script files a refund, has a self-approval refused and an approval
carried out on a throwaway database, then draws the stored payload and audit rows. The clock and the
random ids are fixed during that run, so the hashes, and with the same fonts the image, repeat.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import tempfile
from contextlib import ExitStack
from datetime import UTC, datetime, tzinfo
from functools import lru_cache
from itertools import pairwise
from pathlib import Path
from unittest.mock import patch

from PIL import Image, ImageDraw, ImageFont

from mcp_gateway import audit, executor, gateway
from mcp_gateway.schemas import AuditRow, ChainReport, Identity, WriteRequest
from mcp_gateway.seed import Sandbox, sandbox
from mcp_gateway.store import Store, open_store

DOCS = Path(__file__).resolve().parents[1] / "docs"
WIDTH, HEIGHT, SCALE = 1000, 750, 2

# Same palette as the approval page.
PAPER, INK, MUTED, RULE = "#f4f8f4", "#16211b", "#4d5b53", "#b9c6bd"
QUOTE, ACTION, PROBLEM = "#e8efe9", "#1b5a3c", "#9c2f16"

# First installed file of each list wins. Pillow's built-in face is the last resort.
FONTS = {
    "display": (
        "Charter-Bold.ttf",
        "Caladea-Bold.ttf",
        "cambriab.ttf",
        "LiberationSerif-Bold.ttf",
        "DejaVuSerif-Bold.ttf",
    ),
    "text": ("Carlito-Regular.ttf", "calibri.ttf", "Ubuntu-R.ttf", "LiberationSans-Regular.ttf", "DejaVuSans.ttf"),
    "bold": ("Carlito-Bold.ttf", "calibrib.ttf", "Ubuntu-B.ttf", "LiberationSans-Bold.ttf", "DejaVuSans-Bold.ttf"),
    "code": ("DejaVuSansMono.ttf", "consola.ttf", "Menlo.ttc", "LiberationMono-Regular.ttf"),
}


@lru_cache
def font(face: str, size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for name in FONTS[face]:
        try:
            return ImageFont.truetype(name, size * SCALE)
        except OSError:
            continue
    return ImageFont.load_default(size * SCALE)


class Canvas:
    """Draws in 1000x750 units at twice the resolution, then scales down for smooth edges."""

    def __init__(self) -> None:
        self._image = Image.new("RGB", (WIDTH * SCALE, HEIGHT * SCALE), PAPER)
        self._draw = ImageDraw.Draw(self._image)

    def text(
        self, x: float, y: float, text: str, face: str = "text", size: int = 16, color: str = INK, anchor: str = "ls"
    ):
        self._draw.text((x * SCALE, y * SCALE), text, font=font(face, size), fill=color, anchor=anchor)

    def width(self, text: str, face: str, size: int) -> float:
        return self._draw.textlength(text, font=font(face, size)) / SCALE

    def box(
        self,
        x0: float,
        y0: float,
        x1: float,
        y1: float,
        fill: str | None = None,
        edge: str | None = INK,
        line: float = 1.5,
    ):
        corners = [x0 * SCALE, y0 * SCALE, x1 * SCALE, y1 * SCALE]
        self._draw.rectangle(corners, fill=fill, outline=edge, width=round(line * SCALE) if edge else 0)

    def line(self, *points: tuple[float, float], color: str = INK, line: float = 1.5, dash: float = 0):
        for (x0, y0), (x1, y1) in pairwise(points):
            length = max(abs(x1 - x0), abs(y1 - y0), 1)
            step = dash or length
            position = 0.0
            while position < length:
                end = min(position + step, length)
                a, b = position / length, end / length
                segment = [x0 + (x1 - x0) * a, y0 + (y1 - y0) * a, x0 + (x1 - x0) * b, y0 + (y1 - y0) * b]
                self._draw.line([value * SCALE for value in segment], fill=color, width=round(line * SCALE))
                position += step * 2 if dash else step

    def arrow(self, *points: tuple[float, float], color: str = INK) -> None:
        """A line that ends in a solid head pointing along its last segment."""
        (x0, y0), (x1, y1) = points[-2:]
        length = math.dist((x0, y0), (x1, y1))
        dx, dy = (x1 - x0) / length, (y1 - y0) / length
        self.line(*points[:-1], (x1 - dx * 8, y1 - dy * 8), color=color)
        base_x, base_y = x1 - dx * 10, y1 - dy * 10
        head = [(x1, y1), (base_x - dy * 5, base_y + dx * 5), (base_x + dy * 5, base_y - dx * 5)]
        self._draw.polygon([(x * SCALE, y * SCALE) for x, y in head], fill=color)

    def save(self, path: Path) -> None:
        self._image.resize((WIDTH, HEIGHT), Image.Resampling.LANCZOS).save(path, optimize=True)


def draw_architecture(path: Path) -> None:
    c = Canvas()
    c.text(40, 62, "Reads are filtered. Writes wait for a person.", "display", 30)

    def block(x0: int, y0: int, x1: int, y1: int, title: str, lines: tuple[str, ...], fill: str = PAPER) -> None:
        c.box(x0, y0, x1, y1, fill=fill)
        c.text(x0 + 16, y0 + 30, title, "display", 19)
        for number, line in enumerate(lines):
            c.text(x0 + 16, y0 + 54 + number * 20, line, size=15, color=MUTED)

    block(40, 130, 220, 224, "MCP client", ("Bearer token only,", "no database login"))
    block(
        300,
        110,
        540,
        270,
        "Gateway",
        (
            "Shows tools by role",
            "Masks contacts and costs",
            "Caps every read at 50 rows",
            "Screens refund requests",
            "Can only file a request",
        ),
        QUOTE,
    )
    block(40, 360, 220, 454, "n8n", ("Announces the request", "and shows a form"))
    block(40, 560, 220, 674, "Approver", ("Finance or admin,", "never the person", "who asked"))
    block(
        300,
        510,
        540,
        670,
        "Executor",
        ("Knows who approves", "Checks the payload hash", "Refunds once, however", "often approve is clicked"),
        QUOTE,
    )

    c.arrow((220, 177), (300, 177))
    c.text(260, 168, "tool call", size=14, color=MUTED, anchor="ms")
    c.arrow((370, 270), (370, 407), (220, 407))
    c.text(295, 398, "webhook", size=14, color=MUTED, anchor="ms")
    c.arrow((130, 454), (130, 560))
    c.text(142, 512, "form or link", size=14, color=MUTED)
    c.arrow((220, 617), (300, 617))
    c.text(260, 608, "decides", size=14, color=MUTED, anchor="ms")

    c.line((455, 278), (455, 362), color=PROBLEM, dash=6)
    c.line((455, 418), (455, 502), color=PROBLEM, dash=6)
    c.text(455, 385, "No route between", "bold", 15, PROBLEM, "ms")
    c.text(455, 404, "these two services", "bold", 15, PROBLEM, "ms")

    left, right, top, bottom = 620, 960, 110, 670
    c.box(left, top, right, bottom, fill=PAPER)
    c.text(left + 16, top + 30, "Postgres", "display", 19)
    c.text(left + 16, top + 54, "What each service's database role may do", size=15, color=MUTED)
    first, second = left + 148, left + 240
    c.text(first, top + 96, "Gateway", "bold", 15)
    c.text(second, top + 96, "Executor", "bold", 15)
    grants = (
        ("orders", ("read",), ("read, refund",)),
        ("tickets,\ncustomers", ("read",), ("read",)),
        ("costs, payouts", ("read, not", "for support"), ("nothing",)),
        ("write_requests", ("read, file",), ("read, decide",)),
        ("audit_log", ("append",), ("read, append",)),
    )
    y = top + 112
    for table, gateway_may, executor_may in grants:
        c.line((left + 16, y), (right - 16, y), color=RULE, line=1)
        for x, lines, face, color in (
            (left + 16, table.split("\n"), "bold", INK),
            (first, gateway_may, "text", INK),
            (second, executor_may, "text", ACTION if "refund" in executor_may[0] else INK),
        ):
            for number, line in enumerate(lines):
                c.text(x, y + 31 + number * 19, line, "bold" if color == ACTION else face, 15, color)
        y += 70 if max(len(table.split("\n")), len(gateway_may)) > 1 else 54
    c.line((left + 16, y), (right - 16, y), color=RULE, line=1)
    for number, line in enumerate(
        (
            "Neither can edit or delete audit_log. Each row",
            "holds the hash of the one before, and the newest",
            "hash is sealed with a key kept outside Postgres.",
        )
    ):
        c.text(left + 16, y + 34 + number * 20, line, size=15, color=MUTED)

    c.arrow((540, 190), (620, 190))
    c.text(580, 181, "login 1", size=14, color=MUTED, anchor="ms")
    c.arrow((540, 590), (620, 590))
    c.text(580, 581, "login 2", size=14, color=MUTED, anchor="ms")
    c.text(40, 722, "The gateway's login has no UPDATE or DELETE on any business table.", size=15, color=MUTED)
    c.save(path)


class FixedClock(datetime):
    @classmethod
    def now(cls, tz: tzinfo | None = None) -> datetime:
        return datetime(2026, 12, 24, 10, 0, tzinfo=UTC)


async def file_refund(box: Sandbox, store: Store) -> str:
    """Ask for a refund through the gateway and return the request id."""
    app = gateway.create_app(box.settings, store)
    async with (
        app.router.lifespan_context(app),
        gateway.connect_in_process(app, box.tokens["morgan"]) as client,
    ):
        arguments = {
            "order_id": 492,
            "ticket_id": 27,
            "amount_usd": "49.90",
            "reason": "The keg doesn't match the description on the site.",
        }
        result = await client.call_tool("request_refund", arguments)
        return result.structured_content["request_id"]


def real_history() -> tuple[WriteRequest, dict[str, int], list[AuditRow], ChainReport]:
    """File a refund, let its requester try to approve it, have a colleague approve it twice."""
    fixed = [patch.object(module, "datetime", FixedClock) for module in (audit, executor, gateway)]
    fixed.append(patch("secrets.token_hex", lambda size: hashlib.sha256(b"preview").hexdigest()[: size * 2]))
    with ExitStack() as stack, tempfile.TemporaryDirectory() as folder:
        for replacement in fixed:
            stack.enter_context(replacement)
        box = stack.enter_context(sandbox(Path(folder)))
        filing, store = open_store(box.settings, "gateway"), open_store(box.settings, "executor")
        stack.callback(filing.close)
        stack.callback(store.close)
        request_id = asyncio.run(file_refund(box, filing))
        for user in ("morgan", "casey", "casey"):
            person = Identity(user_id=user, role="finance")
            try:
                executor.decide(store, box.settings, request_id, person, "approve", None)
            except executor.Blocked as blocked:
                assert blocked.code == "self_approval"
        with store.read(audit.AUDITOR) as session:
            stored = session.write_request(request_id)
            order = session.order(stored.payload["order_id"])
            rows = session.audit_rows()
        report = audit.verify_chain(store, box.settings.signing_key)
    return stored, order, rows, report


def draw_preview(path: Path) -> None:
    request, order, rows, report = real_history()
    payload, c = request.payload, Canvas()
    money = lambda cents: f"${cents / 100:,.2f}"  # noqa: E731

    c.box(40, 36, 960, 322, fill="#ffffff", edge=RULE, line=1)
    c.text(68, 84, f"Refund {money(payload['amount_cents'])} on order {payload['order_id']}", "display", 28)
    c.text(68, 112, f"Refunded. Approved by {request.approver_id}, requested by {payload['requester_id']}.", size=17)

    lines = (
        ("Order total", money(order["total_cents"]), False),
        ("Other refunds", money(order["refunded_cents"] - payload["amount_cents"]), False),
        ("This refund", money(payload["amount_cents"]), True),
        ("Left on the order", money(order["total_cents"] - order["refunded_cents"]), False),
    )
    y = 154
    for label, value, strong in lines:
        if label == "Left on the order":
            c.line((68, y - 17), (420, y - 17))
            c.line((68, y - 13.5), (420, y - 13.5))
            y += 6
        c.text(68, y, label, "bold" if strong else "text", 18 if strong else 16)
        c.text(420, y, value, "display", 18 if strong else 16, anchor="rs")
        y += 27
    facts = (
        ("Item", f"{order['quantity']} x {order['item']}, {order['status']}"),
        ("Reason", payload["reason"]),
        ("Ticket", str(payload["ticket_id"])),
        ("Request", request.id),
    )
    for number, (label, value) in enumerate(facts):
        c.text(480, 154 + number * 27, label, color=MUTED)
        c.text(556, 154 + number * 27, value)
    c.text(68, 296, "Payload SHA-256", size=15, color=MUTED)
    c.text(186, 296, request.payload_sha256, "code", 14)

    c.text(40, 372, "Audit log", "display", 22)
    columns = {"id": 40, "event": 76, "actor": 330, "previous": 480, "own": 730}
    for key, label in (
        ("event", "What happened"),
        ("actor", "Who"),
        ("previous", "Hash of the row before"),
        ("own", "Hash of this row"),
    ):
        c.text(columns[key], 404, label, size=15, color=MUTED)
    names = {
        "write_request_created": "Refund requested",
        "tool_call": "Tool call: request_refund",
        "decision_blocked": "Approval blocked: own request",
        "approval": "Approved",
        "execution": "Refund carried out",
        "approval_repeated": "Approved again, no change",
    }
    step = 43
    for number, row in enumerate(rows):
        y = 440 + number * step
        c.line((40, y - 25), (960, y - 25), color=RULE, line=1)
        c.text(columns["id"], y, str(row.id), "bold")
        blocked = row.event == "decision_blocked"
        c.text(columns["event"], y, names[row.event], "bold" if blocked else "text", color=PROBLEM if blocked else INK)
        c.text(columns["actor"], y, row.actor_id)
        c.text(columns["previous"], y, f"{row.prev_hash[:16]}…", "code", 14)
        c.text(columns["own"], y, f"{row.row_hash[:16]}…", "code", 14, ACTION)
        if number + 1 < len(rows):
            tip = columns["previous"] + c.width(f"{row.prev_hash[:16]}…", "code", 14) + 6
            c.arrow((columns["own"] - 8, y - 5), (tip, y + step - 5), color=ACTION)
    c.line((40, 440 + len(rows) * step - 25), (960, 440 + len(rows) * step - 25), color=RULE, line=1)
    verdict = f"Chain verified: {report.rows_checked} rows, none edited or missing." if report.ok else report.problem
    c.text(40, 724, verdict, "bold", 17, ACTION if report.ok else PROBLEM)
    c.save(path)


def main() -> None:
    DOCS.mkdir(exist_ok=True)
    for name, draw in (("architecture.png", draw_architecture), ("approval_audit_preview.png", draw_preview)):
        draw(DOCS / name)
        with Image.open(DOCS / name) as image:
            print(f"docs/{name}: {image.width}x{image.height}")


if __name__ == "__main__":
    main()
