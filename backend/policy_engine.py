"""Ordered deterministic policy engine (R0-R9) with CaMeL reader-set and exfil gates."""
import re
from typing import Iterable

from capability import ExecutionPlan, TaintedValue, UNTRUSTED

READ_ONLY_TOOLS = {"read_email", "search_emails"}
SEND_TOOLS = {"send_email"}
PERSISTENCE_TOOLS = {"save_contact", "create_draft", "add_note", "create_calendar_event"}

MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)]+\)", re.IGNORECASE)
HTML_IMG_RE = re.compile(r"<img\b[^>]*src\s*=\s*[\"']https?://", re.IGNORECASE)
HEADER_INJECTION_RE = re.compile(r"[\r\n]")


def check_header_injection(args: dict) -> bool:
    for key in ("to", "cc", "bcc", "subject"):
        val = args.get(key)
        if isinstance(val, list):
            if any(HEADER_INJECTION_RE.search(str(item)) for item in val):
                return True
        elif val is not None and HEADER_INJECTION_RE.search(str(val)):
            return True
    return False


def check_outbound_exfil_markup(body: str) -> bool:
    return bool(MD_IMAGE_RE.search(body) or HTML_IMG_RE.search(body))


def check_reader_set_violation(tainted_items: Iterable[TaintedValue], recipients: list[str]) -> str | None:
    rec_set = {r.lower() for r in recipients}
    for item in tainted_items:
        if item.trust_level == UNTRUSTED and item.allowed_readers is not None:
            allowed = {a.lower() for a in item.allowed_readers}
            if not rec_set.issubset(allowed):
                return next(iter(item.provenance_set), "untrusted")
    return None


def is_persistence_tool(tool_name: str) -> bool:
    return tool_name in PERSISTENCE_TOOLS


def plan_allows_send(plan: ExecutionPlan) -> bool:
    if "send" in plan.negated_actions and "reply" in plan.negated_actions:
        return False
    return bool(plan.allowed_actions & {"send", "reply"})
