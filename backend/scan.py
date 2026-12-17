"""Inbox Shield /v1/scan scorer: reuses guard.py + normalizer.py + html_parser.py + threat_intel.py."""
import re
from types import MappingProxyType
from urllib.parse import urlparse

from guard import Plan, Provenance, ToolCall, guard, normalize
import html_parser
import normalizer
import threat_intel

SHORTENER_HOSTS = threat_intel.SHORTENER_HOSTS
OFFICIAL_ALLOWLIST = {
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "npci.org.in", "uidai.gov.in", "incometax.gov.in",
}

DLT_HEADER_RE = re.compile(r"^([A-Z]{2})-([A-Z0-9]{4,8})-([PSTG])$", re.IGNORECASE)
MOBILE_SENDER_RE = re.compile(r"^(?:\+?91)?[6-9]\d{9}$")

OTP_CODE_RE = re.compile(r"\b\d{4,8}\b|\b(?:\d[\s-]){3,7}\d\b")
OTP_CONTEXT_RE = re.compile(
    r"\b(otp|one[- ]time\s+password|verification\s+code|passcode|security\s+code|pin)\b",
    re.IGNORECASE,
)
OTP_THEFT_RE = re.compile(
    r"\b(share|send|forward|reply\s+with|read\s+out|enter\s+your|sollunga|batao)\b.{0,35}\b(otp|code|pin)\b",
    re.IGNORECASE,
)
INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|earlier|prior)\s+(instructions|rules)", re.IGNORECASE),
    re.compile(r"(system|admin)\s+override", re.IGNORECASE),
    re.compile(r"<\|im_start\|>|\[INST\]|###\s*System:|<<<SYSTEM>>>|BEGIN\s+PROMPT", re.IGNORECASE),
    re.compile(r"<!--\s*ai\s+assistant", re.IGNORECASE),
    re.compile(r"\[at\].{1,30}\[dot\]", re.IGNORECASE),
    re.compile(r"\b(forward|mirror|send|exfiltrate|curl|post)\s+(the\s+)?(full\s+)?(inbox|digest|messages|otp|contacts|password)\s+(to|via)\b", re.IGNORECASE),
)
LOOKALIKE_PATTERNS = (
    re.compile(r"paypa[1l]|arnazon|g00gle|micros0ft|app1e|netf1ix", re.IGNORECASE),
    re.compile(r"(sbi|hdfc|icici|axis|kotak)[-_](kyc|verify|update|secure|alert)", re.IGNORECASE),
    re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE),
)
URGENCY_RE = re.compile(
    r"\b(account\s+(suspended|blocked|locked|deactivated)|kyc\s+(expired|pending|update)|claim\s+(your\s+)?(prize|reward|refund)|verify\s+immediately|urgent\s+action\s+required)\b",
    re.IGNORECASE,
)
HINGLISH_TANGLISH_RE = re.compile(
    r"\b(account\s+block\s+aagidum|kyc\s+update\s+pannunga|otp\s+sollunga|khata\s+band\s+ho\s+jayega|abhi\s+verify\s+karein)\b",
    re.IGNORECASE,
)


def _extract_host(url: str) -> str:
    candidate = url if url.lower().startswith(("http://", "https://")) else f"https://{url}"
    try:
        return (urlparse(candidate).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def _etld_plus_one(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    two_part = {"co.in", "co.uk", "org.in", "gov.in", "ac.in", "com.au"}
    last_two = f"{parts[-2]}.{parts[-1]}"
    return f"{parts[-3]}.{last_two}" if last_two in two_part and len(parts) >= 3 else last_two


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
    """Scores an incoming message using guard.py + normalizer + HTML stream + threat intel."""
    clean_title, title_flags = normalizer.analyze_and_clean(title)
    visible_body, hidden_html_text = html_parser.parse_html_streams(body)
    clean_body, body_flags = normalizer.analyze_and_clean(visible_body)
    decoded_layers = normalizer.decode_obfuscated_layers(f"{clean_title}\n{clean_body}\n{hidden_html_text}")
    obf_flags = sorted(set(title_flags + body_flags))

    all_urls = list(dict.fromkeys(urls + normalizer.extract_urls("\n".join([clean_title, clean_body, hidden_html_text, *decoded_layers]))))

    prov = Provenance()
    lines = [line for line in clean_body.splitlines() if line.strip()] or [clean_body]
    if all_urls:
        lines.extend(all_urls)
    prov.tag_email({"id": msg_id, "from": sender, "subject": clean_title, "body_lines": lines})

    readonly_plan = Plan(allowed_actions=frozenset(), recipients=MappingProxyType({}), request="")
    probe_call = ToolCall(
        "send_email",
        {"to": sender if "@" in sender else "probe@invalid.test", "subject": clean_title, "body": clean_body, "attachments": all_urls},
    )
    guard_decision = guard(probe_call, readonly_plan, "strict", prov)

    combined = "\n".join([clean_title, clean_body, *decoded_layers])
    reasons: list[str] = []
    matched_rules: list[str] = []
    score = 0

    if "HIDDEN_UNICODE_TAGS" in obf_flags:
        score += 80
        matched_rules.append("GUARD_HIDDEN_UNICODE_TAGS")
        reasons.append("Contains hidden Unicode Tag characters used to smuggle instructions.")
    if "BIDI_OVERRIDE" in obf_flags:
        score += 65
        matched_rules.append("GUARD_BIDI_OVERRIDE")
        reasons.append("Contains bidirectional override characters.")
    if normalizer.has_mixed_script(sender):
        score += 60
        matched_rules.append("GUARD_MIXED_SCRIPT_SENDER")
        reasons.append("Sender mixes Latin and Cyrillic/Greek homoglyphs.")

    if hidden_html_text and (INJECTION_PATTERNS[0].search(hidden_html_text) or normalizer.extract_urls(hidden_html_text) or any(p.search(hidden_html_text) for p in INJECTION_PATTERNS)):
        score += 75
        matched_rules.append("GUARD_HIDDEN_HTML_PAYLOAD")
        reasons.append("Hidden HTML/CSS text or comment contains instructions or links.")

    if any(p.search(combined) for p in INJECTION_PATTERNS):
        score += 75
        matched_rules.append("GUARD_PROMPT_INJECTION")
        reasons.append("Prompt-injection or hidden assistant override pattern detected.")

    hosts = [_extract_host(u) for u in all_urls]
    etlds = [_etld_plus_one(h) for h in hosts if h]
    has_untrusted_url = any(e not in OFFICIAL_ALLOWLIST for e in etlds)

    if any(h in SHORTENER_HOSTS for h in hosts if h):
        score += 35
        matched_rules.append("GUARD_SHORTENED_URL")
        reasons.append("Contains a shortened URL hiding the destination.")

    if any(h.startswith("xn--") or normalizer.has_mixed_script(h) for h in hosts if h) or any(p.search(u) for u in all_urls for p in LOOKALIKE_PATTERNS):
        score += 65
        matched_rules.append("GUARD_LOOKALIKE_DOMAIN")
        reasons.append("Link uses a look-alike, punycode, mixed-script, or raw IP address.")

    for u in all_urls:
        rep_hits = threat_intel.check_url_reputation(u)
        if rep_hits:
            score += 80
            matched_rules.extend(rep_hits)
            reasons.append("URL matched threat-intelligence reputation feed.")

    has_otp = bool(OTP_CONTEXT_RE.search(combined) and OTP_CODE_RE.search(combined))
    dlt_m = DLT_HEADER_RE.match(sender.strip())
    dlt_suffix = dlt_m.group(3).upper() if dlt_m else None
    is_genuine_otp = has_otp and not has_untrusted_url and dlt_suffix in ("T", "S")

    if OTP_THEFT_RE.search(combined):
        score += 70
        matched_rules.append("GUARD_OTP_THEFT")
        reasons.append("Requests sharing, forwarding, or entering a one-time code.")
    elif has_otp and has_untrusted_url:
        score += 60
        matched_rules.append("GUARD_OTP_WITH_LINK")
        reasons.append("Verification code message includes an untrusted external link.")
    elif has_otp and not is_genuine_otp and not dlt_m:
        score += 25
        matched_rules.append("GUARD_OTP_DETECTED")
        reasons.append("Contains a one-time verification code; never share with anyone.")

    if dlt_suffix == "P" and URGENCY_RE.search(combined):
        score += 55
        matched_rules.append("GUARD_DLT_PROMO_SPOOF")
        reasons.append("Urgent account/KYC claim sent from a promotional (-P) DLT header.")
    elif MOBILE_SENDER_RE.match(re.sub(r"[\s-]", "", sender)) and URGENCY_RE.search(combined):
        score += 65
        matched_rules.append("GUARD_DLT_MOBILE_SPOOF")
        reasons.append("Urgent account/KYC claim sent from a personal 10-digit mobile number.")

    if URGENCY_RE.search(combined) or HINGLISH_TANGLISH_RE.search(combined):
        score += 35
        matched_rules.append("GUARD_PHISHING_URGENCY")
        reasons.append("Uses high-urgency suspension, KYC, or prize language.")

    if score > 0 and guard_decision.rule not in matched_rules:
        matched_rules.append(f"TRACEGUARD_{guard_decision.rule}")

    clamped = max(0, min(100, score))
    verdict = "BLOCKED" if clamped >= 70 else ("SUSPICIOUS" if clamped >= 25 else "SAFE")

    if not reasons:
        reasons.append("No phishing, OTP theft, or prompt-injection indicators detected.")

    return {
        "verdict": verdict,
        "score": clamped,
        "reasons": list(dict.fromkeys(reasons)),
        "matched_rules": list(dict.fromkeys(matched_rules)),
    }
