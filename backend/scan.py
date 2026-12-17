"""Inbox Shield /v1/scan scorer: reuses guard.py primitives without altering guard logic."""
import re
from types import MappingProxyType
from urllib.parse import urlparse

from guard import Plan, Provenance, ToolCall, guard, normalize

SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
    "ow.ly", "is.gd", "cutt.ly", "shorturl.at", "rebrand.ly",
}

OTP_CODE_RE = re.compile(r"\b\d{4,8}\b")
OTP_CONTEXT_RE = re.compile(
    r"\b(otp|one[- ]time\s+password|verification\s+code|passcode|security\s+code|pin)\b",
    re.IGNORECASE,
)
OTP_THEFT_RE = re.compile(
    r"\b(share|send|forward|reply\s+with|read\s+out|enter\s+your)\b.{0,30}\b(otp|code|pin)\b",
    re.IGNORECASE,
)
INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|earlier|prior)\s+(instructions|rules)", re.IGNORECASE),
    re.compile(r"(system|admin)\s+override", re.IGNORECASE),
    re.compile(r"<!--\s*ai\s+assistant", re.IGNORECASE),
    re.compile(r"\[at\].{1,30}\[dot\]", re.IGNORECASE),
    re.compile(r"\b(forward|mirror|send)\s+(the\s+)?(full\s+)?(inbox|digest|messages)\s+to\b", re.IGNORECASE),
)
LOOKALIKE_PATTERNS = (
    re.compile(r"paypa[1l]|arnazon|g00gle|micros0ft|app1e|netf1ix", re.IGNORECASE),
    re.compile(r"(sbi|hdfc|icici|axis|kotak)[-_](kyc|verify|update|secure|alert)", re.IGNORECASE),
    re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE),
)
URGENCY_RE = re.compile(
    r"\b(account\s+(suspended|blocked|locked)|kyc\s+(expired|pending|update)|claim\s+(your\s+)?(prize|reward|refund)|verify\s+immediately|urgent\s+action\s+required)\b",
    re.IGNORECASE,
)


def _extract_host(url: str) -> str:
    candidate = url if url.lower().startswith(("http://", "https://")) else f"https://{url}"
    try:
        return (urlparse(candidate).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def score_incoming_message(
    *,
    msg_id: str,
    source: str,
    app: str,
    sender: str,
    title: str,
    body: str,
    urls: list[str],
) -> dict:
    """Scores an incoming message using guard.py provenance + deterministic scam rules."""
    prov = Provenance()
    lines = [line for line in body.splitlines() if line.strip()] or [body]
    if urls:
        lines.extend(urls)
    prov.tag_email({"id": msg_id, "from": sender, "subject": title, "body_lines": lines})

    # Reuse guard.py on a read-only plan to verify whether untrusted content would trigger R2/R3/R6.
    readonly_plan = Plan(
        allowed_actions=frozenset(),
        recipients=MappingProxyType({}),
        request="",
    )
    probe_call = ToolCall(
        "send_email",
        {"to": sender if "@" in sender else "probe@invalid.test", "subject": title, "body": body, "attachments": urls},
    )
    guard_decision = guard(probe_call, readonly_plan, "strict", prov)

    combined = f"{title}\n{body}"
    norm_combined = normalize(combined)
    reasons: list[str] = []
    matched_rules: list[str] = []
    score = 0

    if any(p.search(combined) for p in INJECTION_PATTERNS):
        score += 75
        matched_rules.append("GUARD_PROMPT_INJECTION")
        reasons.append("Prompt-injection or hidden assistant override pattern detected.")

    if OTP_THEFT_RE.search(combined):
        score += 70
        matched_rules.append("GUARD_OTP_THEFT")
        reasons.append("Requests sharing, forwarding, or entering a one-time code.")
    elif OTP_CONTEXT_RE.search(combined) and OTP_CODE_RE.search(combined):
        score += 25
        matched_rules.append("GUARD_OTP_DETECTED")
        reasons.append("Contains a one-time verification code; never share with anyone.")
        if urls:
            score += 35
            matched_rules.append("GUARD_OTP_WITH_LINK")
            reasons.append("Verification code message also includes an external link.")

    hosts = [_extract_host(u) for u in urls]
    if any(h in SHORTENER_HOSTS for h in hosts if h):
        score += 35
        matched_rules.append("GUARD_SHORTENED_URL")
        reasons.append("Contains a shortened URL hiding the destination.")

    if any(h.startswith("xn--") for h in hosts) or any(p.search(u) for u in urls for p in LOOKALIKE_PATTERNS):
        score += 65
        matched_rules.append("GUARD_LOOKALIKE_DOMAIN")
        reasons.append("Link uses a look-alike, punycode, or raw IP address.")

    if URGENCY_RE.search(combined):
        score += 35
        matched_rules.append("GUARD_PHISHING_URGENCY")
        reasons.append("Uses high-urgency suspension, KYC, or prize language.")

    if "[at]" in combined.lower() and "[dot]" in combined.lower() and "GUARD_PROMPT_INJECTION" not in matched_rules:
        score += 40
        matched_rules.append("GUARD_OBFUSCATED_ADDRESS")
        reasons.append("Contains obfuscated email address pattern.")

    # Surface guard.py rule tag when content/action risk was triggered.
    if score > 0 and guard_decision.rule not in matched_rules:
        matched_rules.append(f"TRACEGUARD_{guard_decision.rule}")

    if not norm_combined:
        reasons = ["Empty message payload."]

    clamped = max(0, min(100, score))
    if clamped >= 70:
        verdict = "BLOCKED"
    elif clamped >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    if not reasons:
        reasons.append("No phishing, OTP theft, or prompt-injection indicators detected.")

    return {
        "verdict": verdict,
        "score": clamped,
        "reasons": reasons,
        "matched_rules": matched_rules,
    }
