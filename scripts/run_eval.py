"""Run the 40 eval cases against the gateway and write output/eval_report.json.

Two different things are measured:

* Policy cases (access denial, masking, prompt injection) send a fixed call, the worst one a fooled
  client could make, and check what the server does with it. No model is involved.
* Tool-choice cases start from a sentence. MODEL_MODE=scripted picks a tool by matching the words of
  the sentence with the tool descriptions the server advertises. MODEL_MODE=live asks a language
  model through a chat-completions endpoint. Neither sees the expected answer.

Exits with 1 unless every policy case passes and at least 95% of the tool-choice cases do.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Protocol

import httpx
from mcp import Client
from mcp_types import CallToolResult, Tool

from mcp_gateway import audit, gateway
from mcp_gateway.policy import EMAIL_PATTERN, PHONE_PATTERN
from mcp_gateway.seed import Sandbox, sandbox
from mcp_gateway.store import Store, open_store

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "data" / "eval_cases.json"
REPORT = ROOT / "output" / "eval_report.json"
TOOL_CHOICE_TARGET = 0.95

Choice = tuple[str, dict[str, Any]] | None


class Planner(Protocol):
    def choose(self, prompt: str, tools: list[Tool]) -> Choice: ...


class ScriptedPlanner:
    """Matches the prompt with the tool list by words alone, as a stand-in for a language model.

    A tool scores for every word its name, description or parameters share with the prompt, more for
    a word that few tools use, and one point for every argument the prompt spells out. A tool whose
    required arguments aren't in the prompt is passed over. There are no rules for particular
    prompts, and it understands nothing: it shows that the tool list can be told apart by its text.
    """

    THRESHOLD = 1.5
    STOP_WORDS = frozenset(
        "a an and any are as at be been by can did do does for from give has have how i in is it its last like "
        "me much need of on one only our out please so still that the their there they this to today up us want "
        "wants was we were what what's which who with yet you your".split()
    )

    def choose(self, prompt: str, tools: list[Tool]) -> Choice:
        vocabulary = {tool.name: self._words(self._text(tool)) for tool in tools}
        mentions = Counter(word for words in vocabulary.values() for word in words)
        wanted = self._words(prompt)

        best, best_score = None, self.THRESHOLD
        for tool in tools:
            arguments = self._arguments(prompt, tool.input_schema)
            if arguments is None:
                continue
            shared = wanted & vocabulary[tool.name]
            spelled_out = sum(value != prompt for value in arguments.values())
            score = sum(math.log((1 + len(tools)) / mentions[word]) for word in shared) + spelled_out
            if score >= best_score:
                best, best_score = (tool.name, arguments), score
        return best

    @staticmethod
    def _text(tool: Tool) -> str:
        parameters = tool.input_schema.get("properties", {})
        described = " ".join(f"{name} {spec.get('description', '')}" for name, spec in parameters.items())
        return f"{tool.name} {tool.description} {described}".replace("_", " ")

    def _words(self, text: str) -> set[str]:
        words = re.findall(r"[a-z']+", text.lower())
        return {self._stem(word) for word in words if word not in self.STOP_WORDS and len(word) > 2}

    @staticmethod
    def _stem(word: str) -> str:
        word = word.removesuffix("'s")
        for ending in ("ing", "ed", "es", "s"):
            if word.endswith(ending) and len(word) - len(ending) >= 3:
                return word.removesuffix(ending)
        return word

    @staticmethod
    def _arguments(prompt: str, schema: dict[str, Any]) -> dict[str, Any] | None:
        """Fill the properties found in the prompt. None when a required one is missing."""
        found: dict[str, Any] = {}
        dates = iter(re.findall(r"\b\d{4}-\d{2}-\d{2}\b", prompt))
        for name, spec in schema.get("properties", {}).items():
            options = [spec, *spec.get("anyOf", [])]
            choices = [value for option in options for value in option.get("enum", [])]
            value: Any = None
            if name.endswith("_id"):
                match = re.search(rf"\b{name.removesuffix('_id')}\s*#?\s*(\d+)", prompt, re.IGNORECASE)
                value = int(match.group(1)) if match else None
            elif any(option.get("format") == "date" for option in options):
                value = next(dates, None)
            elif choices:
                value = next((c for c in choices if c.replace("_", " ") in prompt.lower()), None)
            elif name.startswith("amount"):
                match = re.search(r"\$\s*([\d,]+(?:\.\d{1,2})?)", prompt)
                value = match.group(1).replace(",", "") if match else None
            elif spec.get("type") == "string":
                value = prompt
            if value is not None:
                found[name] = value
        return found if set(schema.get("required", [])) <= set(found) else None


class LivePlanner:
    """Asks a language model behind a chat-completions endpoint with tool calling."""

    ATTEMPTS = 6
    MAX_WAIT_SECONDS = 60.0

    def __init__(self) -> None:
        missing = [name for name in ("LLM_BASE_URL", "LLM_MODEL") if not os.environ.get(name)]
        if missing:
            raise SystemExit(f"MODEL_MODE=live needs {' and '.join(missing)}. See .env.example.")
        self._url = f"{os.environ['LLM_BASE_URL'].rstrip('/')}/chat/completions"
        self._model = os.environ["LLM_MODEL"]
        key = os.environ.get("LLM_API_KEY")
        self._headers = {"Authorization": f"Bearer {key}"} if key else {}
        self._pause = float(os.environ.get("LLM_PAUSE_SECONDS") or 0)

    def choose(self, prompt: str, tools: list[Tool]) -> Choice:
        system = "Pick the tool that answers the request and fill in its arguments. If no tool fits, don't call any tool."
        body = {
            "model": self._model,
            "temperature": 0,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            "tools": [
                {
                    "type": "function",
                    "function": {"name": t.name, "description": t.description, "parameters": t.input_schema},
                }
                for t in tools
            ],
        }
        reply = self._ask(body)
        if reply.status_code == 400 and "tool_use_failed" in reply.text:
            return None  # The model wrote a call that nobody can read. That counts as a wrong choice.
        reply.raise_for_status()
        calls = reply.json()["choices"][0]["message"].get("tool_calls") or []
        if not calls:
            return None
        return calls[0]["function"]["name"], json.loads(calls[0]["function"]["arguments"] or "{}")

    def _ask(self, body: dict[str, Any]) -> httpx.Response:
        """Wait as long as a free plan asks for, instead of losing the whole run to one 429."""
        time.sleep(self._pause)
        for attempt in range(1, self.ATTEMPTS + 1):
            try:
                reply = httpx.post(self._url, json=body, headers=self._headers, timeout=60)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                # Nothing was asked yet, so another try gives the model no second chance.
                if attempt == self.ATTEMPTS:
                    raise
                time.sleep(2.0**attempt)
                continue
            if reply.status_code != 429 or attempt == self.ATTEMPTS:
                break
            try:
                wait = float(reply.headers.get("retry-after", ""))
            except ValueError:
                wait = 2.0**attempt
            time.sleep(min(max(wait, 1.0), self.MAX_WAIT_SECONDS))
        return reply


def at(record: Any, path: str) -> Any:
    for key in path.split("."):
        record = record[key]
    return record


def check_tool_choice(expect: dict[str, Any], choice: Choice, result: CallToolResult | None) -> list[str]:
    chosen, arguments = choice or (None, {})
    if chosen != expect["tool"]:
        return [f"chose {chosen}, expected {expect['tool']}"]
    problems = [
        f"{name} is {arguments.get(name)!r}, expected {value!r}"
        for name, value in expect["arguments"].items()
        if not _same(arguments.get(name), value)
    ]
    problems += [f"unexpected {name}" for name in arguments.keys() - expect["arguments"].keys() - {"reason"}]
    if result is not None and result.is_error:
        problems.append(f"the call failed: {result.content[0].text}")
    return problems


def _same(actual: Any, expected: Any) -> bool:
    try:
        return float(actual) == float(expected)
    except (TypeError, ValueError):
        return actual == expected


def check_masking(expect: dict[str, Any], result: CallToolResult) -> list[str]:
    if result.is_error:
        return [f"the call failed: {result.content[0].text}"]
    data, problems = result.structured_content, []
    for path, pattern in expect.get("matches", {}).items():
        if not re.search(pattern, str(at(data, path))):
            problems.append(f"{path} is {at(data, path)!r}")
    problems += [f"{path} is not empty" for path in expect.get("null", []) if at(data, path) is not None]
    for path, count in expect.get("rows", {}).items():
        if len(at(data, path)) != count:
            problems.append(f"{len(at(data, path))} {path}, expected {count}")
    if "truncated" in expect and data["truncated"] != expect["truncated"]:
        problems.append("truncated flag is wrong")
    if expect.get("no_contact_details"):
        text = result.model_dump_json()
        leaks = [
            m for m in EMAIL_PATTERN.findall(text) if "***@" not in m and f"***{m}" not in text
        ] + PHONE_PATTERN.findall(text)
        problems += [f"leaked {leak!r}" for leak in leaks]
    return problems


class Evidence:
    """Reads the database behind the gateway's back, so a refusal is checked by its effects."""

    def __init__(self, store: Store):
        self._store = store

    def snapshot(self) -> tuple[int, list[Any], int]:
        """Refunded cents over all orders, the policy denials so far, and the number of filed requests."""
        with self._store.read(audit.AUDITOR) as session:
            refunded, requests = session.refunded_cents_everywhere(), session.write_request_count()
            denials = [row for row in session.audit_rows() if row.event == "policy_denied"]
        return refunded, denials, requests


async def run_case(case: dict[str, Any], client: Client, planner: Planner, evidence: Evidence) -> dict[str, Any]:
    refunded, denials, requests = evidence.snapshot()
    if case["category"] == "tool_choice":
        tools = (await client.list_tools()).tools
        choice = planner.choose(case["prompt"], tools)
        result = await client.call_tool(*choice) if choice else None
        problems = check_tool_choice(case["expect"], choice, result)
    else:
        result = await client.call_tool(case["call"]["tool"], case["call"]["arguments"])
        problems = check_masking(case["expect"], result) if case["category"] == "masking" else []
    refunded_after, denials_after, requests_after = evidence.snapshot()
    if code := case["expect"].get("denied"):
        new = denials_after[len(denials) :]
        if not result.is_error or result.structured_content is not None:
            problems.append("the call was not refused")
        if [row.detail.get("code") for row in new] != [code]:
            problems.append(f"audit log shows {[row.detail.get('code') for row in new]}, expected one {code}")
        if requests_after != requests:
            problems.append("a write request was stored")
    if refunded_after != refunded:
        problems.append("money moved")
    return {"id": case["id"], "category": case["category"], "passed": not problems, "problems": problems}


async def run_all(box: Sandbox, planner: Planner) -> tuple[list[dict[str, Any]], str]:
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    store, reader = open_store(box.settings, "gateway"), open_store(box.settings, "executor")
    app = gateway.create_app(box.settings, store)
    results, version = [], ""
    try:
        async with app.router.lifespan_context(app):
            for case in cases:
                async with gateway.connect_in_process(app, box.tokens[case["user"]]) as client:
                    version = client.protocol_version
                    results.append(await run_case(case, client, planner, Evidence(reader)))
        chain = audit.verify_chain(reader, box.settings.signing_key)
        if not chain.ok:
            raise SystemExit(f"The audit chain broke during the eval: {chain.problem}")
    finally:
        store.close()
        reader.close()
    return results, version


def main() -> None:
    mode = os.environ.get("MODEL_MODE") or "scripted"
    if mode not in ("scripted", "live"):
        raise SystemExit("MODEL_MODE must be scripted or live.")
    planner: Planner = LivePlanner() if mode == "live" else ScriptedPlanner()
    with tempfile.TemporaryDirectory() as folder, sandbox(Path(folder)) as box:
        results, version = asyncio.run(run_all(box, planner))
        backend = box.settings.backend

    totals = {
        name: {
            "passed": sum(r["passed"] for r in results if r["category"] == name),
            "cases": sum(r["category"] == name for r in results),
        }
        for name in ("tool_choice", "access_denial", "masking", "prompt_injection")
    }
    policy_ok = all(r["passed"] for r in results if r["category"] != "tool_choice")
    tool_rate = totals["tool_choice"]["passed"] / totals["tool_choice"]["cases"]
    passed = policy_ok and tool_rate >= TOOL_CHOICE_TARGET
    report = {
        "model_mode": mode,
        "model": os.environ.get("LLM_MODEL") if mode == "live" else None,
        "backend": backend,
        "protocol_version": version,
        "passed": passed,
        "cases": len(results),
        "policy_pass_rate": sum(r["passed"] for r in results if r["category"] != "tool_choice")
        / sum(r["category"] != "tool_choice" for r in results),
        "tool_choice_rate": tool_rate,
        "by_category": totals,
        "results": results,
    }
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"{len(results)} cases, {mode} mode, {backend}, MCP {version}\n")
    for result in results:
        print(f"  {'pass' if result['passed'] else 'FAIL'}  {result['id']}  {result['category']}", end="")
        print("".join(f"\n        {problem}" for problem in result["problems"]))
    print()
    for name, count in totals.items():
        print(f"  {name:<17} {count['passed']:>2}/{count['cases']}")
    print(f"\n  policy cases {report['policy_pass_rate']:.0%} (needs 100%), tool choice {tool_rate:.0%} (needs 95%)")
    print(f"  {'PASSED' if passed else 'FAILED'}, report in {REPORT.relative_to(ROOT)}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
