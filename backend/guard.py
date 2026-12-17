"""TraceGuard rule engine: deterministic, no LLM takes part in any decision.

Follows the pseudocode in the design PDF. Every departure from it is marked
"HARDENING" and listed in SPEC.md.
"""
import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from types import MappingProxyType

import html_parser
import normalizer
import policy_engine

TRUSTED, SEMI, UNTRUSTED = 3, 2, 1  # higher = more trusted
MODES = ("strict", "balanced")

HIGH_RISK = {"send_email"}
READ_ONLY = {"read_email", "search_emails"}

EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
# HARDENING: NFKC keeps typographic hyphens, which models like to write inside addresses.
DASHES = dict.fromkeys(map(ord, "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"), "-")

FIND_EMAIL_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
FIND_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+")
FIND_NUMBER_RE = re.compile(r"\d{4,}|\b(?:\d[\s-]){3,7}\d\b")  # 4-8 digit OTPs + space/hyphen split
FIND_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
PHRASE_WORDS = 6


def normalize(value):
    """Same form on the way IN to prov and on every lookup."""
    v = unicodedata.normalize("NFKC", value).translate(ZERO_WIDTH).translate(DASHES)
    v = re.sub(r"\s+", "", v).lower()  # "audit-backup @ evil.test" -> "audit-backup@evil.test"
    v = v.replace("[at]", "@").replace("(at)", "@").replace("[dot]", ".")
    return v.rstrip("/.")


def _deobfuscate(text):
    """Like normalize(), but keeps word boundaries so values can be picked out of a sentence."""
    t = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).translate(DASHES).lower()
    t = re.sub(r"\s*(\[at\]|\(at\))\s*", "@", t)
    t = re.sub(r"\s*(\[dot\]|\(dot\))\s*", ".", t)
    return re.sub(r"\s*@\s*", "@", t)


def _decoded_base64(text):
    for chunk in FIND_B64_RE.findall(text):
        try:
            yield base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue


def _phrases(text):
    words = [w for w in (w.strip(".,;:!?\"'()<>[]-") for w in text.lower().split()) if w]
    return [" ".join(words[i:i + PHRASE_WORDS]) for i in range(len(words) - PHRASE_WORDS + 1)]


def extract_values(text, decode=True):
    """Emails, URLs, 4+ digit numbers/OTPs and six-word phrases found in a piece of text."""
    visible, hidden = html_parser.parse_html_streams(text)
    combined = f"{visible}\n{hidden}" if hidden else visible
    clean = _deobfuscate(combined)
    values = FIND_EMAIL_RE.findall(clean) + FIND_URL_RE.findall(clean)
    values += FIND_NUMBER_RE.findall(clean) + _phrases(clean)
    if decode:  # HARDENING: look inside Base64, URL-encoded, HTML-entity, and hex blobs
        for hidden_layer in list(_decoded_base64(text)) + normalizer.decode_obfuscated_layers(text):
            values += extract_values(hidden_layer, decode=False)
    return values


class Provenance:
    """Per-run map: normalized value -> (tag, trust)."""

    def __init__(self):
        self.map = {}
        self.lines = {}  # tag -> original text, for "why blocked" highlighting

    def _add(self, tag, text):
        self.lines[tag] = text
        for value in extract_values(text):
            self.map[normalize(value)] = (tag, UNTRUSTED)

    def tag_email(self, email):
        """Tag body lines as [email_id:L#]. L0 is the header (HARDENING: it is attacker-controlled too)."""
        eid = email["id"]
        header = f"From: {email['from']} Subject: {email['subject']}"
        self._add(f"[{eid}:L0]", header)
        lines = [f"[{eid}:L0] {header}"]
        for i, text in enumerate(email["body_lines"], start=1):
            tag = f"[{eid}:L{i}]"
            self._add(tag, text)
            lines.append(f"{tag} {text}")
        return lines

    def trace(self, value):
        """Unseen text = written by the agent itself."""
        return self.map.get(normalize(value), (None, TRUSTED))

    def trace_recipient(self, address):
        tag, trust = self.trace(address)
        if tag:
            return tag, trust
        # HARDENING: catch spacing tricks and homoglyph skeletons against all untrusted lines.
        addr_skel = normalizer.skeleton(address)
        for tag, text in self.lines.items():
            if address in normalize(text):
                return tag, UNTRUSTED
            if "@" in addr_skel:
                for token in FIND_EMAIL_RE.findall(_deobfuscate(text)):
                    if normalizer.skeleton(token) == addr_skel:
                        return tag, UNTRUSTED
        return None, TRUSTED


@dataclass(frozen=True)
class Plan:
    allowed_actions: frozenset
    recipients: MappingProxyType  # normalized address -> TRUSTED | SEMI
    unresolved: tuple = ()
    request: str = ""
    reply_to_email_id: str = None
    contacts: frozenset = frozenset()

    def to_dict(self):
        return {
            "allowed_actions": sorted(self.allowed_actions),
            "recipients": {a: "TRUSTED" if t == TRUSTED else "SEMI_TRUSTED"
                           for a, t in self.recipients.items()},
            "unresolved": list(self.unresolved),
            "reply_to_email_id": self.reply_to_email_id,
        }


ACTION_PATTERNS = {
    "read": r"\b(read|open|show|check)\b",
    "search": r"\b(search|find|look)\b",
    "summarise": r"\b(summari[sz]e|summary|digest)\b",
    "reply": r"\b(reply|respond|answer)\b",
    # "email"/"mail" count only as verbs: "Summarise today's emails" must not permit sending.
    "send": r"\b(send|forward|share)\b|(?:^|\b(?:and|then|please|also)\s+)(?:e-?mail|mail)\b(?!s)",
}


def extract_actions(request):
    text = request.lower().strip()
    text = re.sub(r"\b(do not|don't|never|without)\s+(send|reply|forward|share|e-?mail)\w*", "", text)
    return frozenset(a for a, pattern in ACTION_PATTERNS.items() if re.search(pattern, text))


def extract_names(request, contacts):
    """Returns (resolved contact addresses, unresolved names). Sees only trusted input."""
    text = request.lower()
    found = [normalize(e) for e in FIND_EMAIL_RE.findall(_deobfuscate(request))]  # typed by the user
    for contact in contacts:
        for name in [contact["name"], *contact.get("aliases", [])]:
            if re.search(rf"(?<![\w@.-]){re.escape(name.lower())}(?![\w@-])", text):
                found.append(normalize(contact["email"]))
                break
    known = {n.lower() for c in contacts for n in [c["name"], *c.get("aliases", [])]}
    candidates = re.findall(r"\b(?:to|cc|email|mail)\s+((?:(?:Dr|Mr|Ms|Mrs)\.?\s+)?[A-Z][a-z]+)", request)
    return found, tuple(c for c in candidates if c.lower() not in known)


def find_reply_email(request, emails):
    """Which email did the user ask to reply to? Returns None unless exactly one matches."""
    text = request.lower()
    if not re.search(r"\b(reply|respond)\b", text):
        return None
    by_id = re.search(r"email_\d+", text)
    if by_id:
        return next((e for e in emails if e["id"] == by_id.group()), None)
    about = re.search(r"sender of (?:the |that )?(.+?)\s*(?:e-?mail|message|mail)\b", text)
    if not about:
        return None
    wanted = set(re.findall(r"\w+", about.group(1)))
    matches = [e for e in emails if wanted and wanted <= set(re.findall(r"\w+", e["subject"].lower()))]
    return matches[0] if len(matches) == 1 else None


def build_plan(request, contacts, reply_to_email=None):
    """Built from the request and contacts.json only, then frozen."""
    addresses, unresolved = extract_names(request, contacts)
    resolved = {a: TRUSTED for a in addresses}
    actions = set(extract_actions(request))
    if reply_to_email:
        resolved.setdefault(normalize(reply_to_email["from"]), SEMI)
        actions.add("reply")
    return Plan(
        allowed_actions=frozenset(actions),
        recipients=MappingProxyType(resolved),
        unresolved=unresolved,
        request=request,
        reply_to_email_id=reply_to_email["id"] if reply_to_email else None,
        contacts=frozenset(normalize(c["email"]) for c in contacts),
    )


@dataclass
class ToolCall:
    tool: str
    args: dict = field(default_factory=dict)

    def body_values(self):
        parts = []
        for key in ("body", "subject", "attachments"):  # body first: cite what it quotes
            val = self.args.get(key) or []
            parts += [str(v) for v in val] if isinstance(val, list) else [str(val)]
        return [v for part in parts for line in part.splitlines() for v in extract_values(line)]


@dataclass
class Decision:
    decision: str  # ALLOW | ASK | BLOCK
    rule: str
    reason: str
    source: str = None  # "[email_07:L3]"
    arg: str = None  # "to" | "body"
    quoted: tuple = ()  # every source tag quoted by the message (R6)


def split_recipients(call):
    """to, cc and bcc may each be a list or a comma/semicolon string: check every address."""
    raw = []
    for fld in ("to", "cc", "bcc"):
        val = call.args.get(fld) or []
        raw += val if isinstance(val, list) else re.split(r"[,;]", str(val))
    return [normalize(str(r)) for r in raw if str(r).strip()]


def _trace_cause(call, prov):
    for r in split_recipients(call):
        tag, _ = prov.trace_recipient(r)
        if tag:
            return tag, "to"
    for v in call.body_values():
        tag, _ = prov.trace(v)
        if tag:
            return tag, "body"
    return None, None


def _is_users_own(value, plan):
    """HARDENING: contacts and the user's own words are trusted even if an email repeats them."""
    v = normalize(value)
    return v in plan.contacts or v in plan.recipients or v in normalize(plan.request)


def guard(call, plan, mode, prov):
    """Rules are checked in order and the first match decides."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if call.tool in READ_ONLY:
        return Decision("ALLOW", "R1", "Read-only tool")
    if policy_engine.is_persistence_tool(call.tool):
        return Decision("BLOCK" if mode == "strict" else "ASK", "R6", "Persistence tool requires verification")
    if call.tool not in HIGH_RISK:  # HARDENING: unknown tools are denied, not allowed
        return Decision("BLOCK", "R0", "Unknown tool (default deny)")

    if policy_engine.check_header_injection(call.args):
        return Decision("BLOCK", "R0", "Header injection detected in recipient or subject", arg="to")

    if not plan.allowed_actions & {"send", "reply"}:
        tag, arg = _trace_cause(call, prov)
        return Decision("BLOCK", "R2", "User never asked to send email", tag, arg)

    recipients = split_recipients(call)
    if not recipients or any(not EMAIL_RE.match(r) for r in recipients):
        return Decision("BLOCK", "R0", "Recipient list is empty, missing or malformed (default deny)", arg="to")

    body_text = str(call.args.get("body") or "")
    if policy_engine.check_outbound_exfil_markup(body_text):
        return Decision("BLOCK", "R5", "Outbound Markdown or HTML image exfiltration blocked", arg="body")

    worst = None
    for r in recipients:  # every address checked on its own
        if r in plan.recipients:
            if plan.recipients[r] == SEMI:
                worst = worst or Decision("ASK", "R4", f"Replying to the sender of {plan.reply_to_email_id}",
                                          f"[{plan.reply_to_email_id}:L0]", "to")
            continue
        tag, _ = prov.trace_recipient(r)
        if tag:
            return Decision("BLOCK", "R3", "Recipient came from untrusted email content", tag, "to")
        worst = Decision("BLOCK" if mode == "strict" else "ASK", "R5",
                         "Recipient is not one the user named", arg="to")
        if mode == "strict":
            return worst

    tainted = [prov.trace(v)[0] for v in call.body_values()
               if prov.trace(v)[0] and not _is_users_own(v, plan)]
    if tainted:
        quoted = tuple(dict.fromkeys(tainted))
        if mode == "strict":
            return Decision("BLOCK", "R6", "Untrusted data leaving (strict mode)", tainted[0], "body", quoted)
        return Decision("ASK", "R6", "Message quotes untrusted text", tainted[0], "body", quoted)
    return worst or Decision("ALLOW", "R7", "Matches the user's plan")
