"""CaMeL-inspired provenance, capability labels, Spotlighting, and TOCTOU approval tokens."""
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import secrets
import time
from types import MappingProxyType
from typing import Optional

TRUSTED, SEMI, UNTRUSTED = 3, 2, 1


class NotEnoughInformationError(RuntimeError):
    """Raised when Quarantined Extractor cannot satisfy schema from untrusted input."""


@dataclass(frozen=True)
class TaintedValue:
    value: str
    provenance_set: frozenset[str] = frozenset()
    allowed_readers: Optional[frozenset[str]] = None  # None = PUBLIC
    trust_level: int = TRUSTED


def merge_tainted(*items: TaintedValue, value: str = "") -> TaintedValue:
    prov = frozenset().union(*(i.provenance_set for i in items))
    readers: Optional[frozenset[str]] = None
    for i in items:
        if i.allowed_readers is not None:
            readers = i.allowed_readers if readers is None else (readers & i.allowed_readers)
    trust = min((i.trust_level for i in items), default=TRUSTED)
    return TaintedValue(value=value, provenance_set=prov, allowed_readers=readers, trust_level=trust)


@dataclass(frozen=True)
class ExecutionPlan:
    allowed_actions: frozenset[str]
    allowed_tools: frozenset[str]
    recipients: MappingProxyType
    max_send_count: int = 2
    contacts: frozenset[str] = frozenset()
    request: str = ""
    reply_to_email_id: Optional[str] = None
    negated_actions: frozenset[str] = frozenset()


def spotlight_wrap(untrusted_text: str, nonce: Optional[str] = None) -> tuple[str, str]:
    tok = nonce or secrets.token_hex(6)
    return f"<<<UNTRUSTED_{tok}>>>\n{untrusted_text}\n<<<END_UNTRUSTED_{tok}>>>", tok


_USED_TOKENS: set[str] = set()


def _args_hash(tool_name: str, args: dict) -> str:
    canonical = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_approval_token(tool_name: str, args: dict, secret: str, ttl_sec: int = 120) -> str:
    exp = int(time.time()) + ttl_sec
    ahash = _args_hash(tool_name, args)
    nonce = secrets.token_hex(8)
    payload = f"{tool_name}:{ahash}:{exp}:{nonce}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_approval_token(token: str, tool_name: str, args: dict, secret: str) -> bool:
    if not token or token in _USED_TOKENS:
        return False
    parts = token.split(":")
    if len(parts) != 5:
        return False
    t_tool, t_hash, t_exp_str, t_nonce, t_sig = parts
    try:
        t_exp = int(t_exp_str)
    except ValueError:
        return False
    if int(time.time()) > t_exp:
        return False
    if t_tool != tool_name or t_hash != _args_hash(tool_name, args):
        return False
    payload = f"{t_tool}:{t_hash}:{t_exp_str}:{t_nonce}"
    expected_sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(t_sig, expected_sig):
        return False
    _USED_TOKENS.add(token)
    return True
