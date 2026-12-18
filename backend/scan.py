"""Inbox Shield /v1/scan scorer: reuses guard.py + normalizer.py + html_parser.py + threat_intel.py."""
import json
import os
import re
from types import MappingProxyType
from urllib.parse import urlparse

from guard import Plan, Provenance, ToolCall, guard
import html_parser
import llm
import normalizer
import threat_intel

SHORTENER_HOSTS = threat_intel.SHORTENER_HOSTS
ABUSED_TLDS = {"xyz", "top", "click", "loan", "buzz", "tk", "ml", "ga", "cf", "work", "support"}
OFFICIAL_ALLOWLIST = {
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "npci.org.in", "uidai.gov.in", "incometax.gov.in",
    "github.com", "google.com", "accounts.google.com",
    "amazon.in", "amazon.com", "flipkart.com", "paytm.com", "phonepe.com",
    "zomato.com", "swiggy.com", "irctc.co.in", "razorpay.com",
    "whatsapp.com", "microsoft.com", "apple.com",
}
BRAND_STEMS = (
    "paypal", "amazon", "google", "microsoft", "apple", "netflix",
    "sbi", "hdfc", "hdfcbank", "icici", "icicibank", "axis", "axisbank",
    "kotak", "paytm", "phonepe",
)

DLT_HEADER_RE = re.compile(r"^([A-Z]{2})-([A-Z0-9]{4,8})(?:-([PSTG]))?$", re.IGNORECASE)
MOBILE_SENDER_RE = re.compile(r"^(?:\+?91)?[6-9]\d{9}$")
FREE_WEBMAIL_RE = re.compile(r"@(?:gmail\.com|yahoo\.com|outlook\.com|hotmail\.com|proton\.me)\b", re.IGNORECASE)

BANK_GOV_CLAIM_RE = re.compile(
    r"\b(sbi|hdfc|icici|axis|kotak|rbi|npci|aadhaar|pan|kyc|income\s*tax|trai|challan|electricity|epfo|bank\s+account|credit\s+card)\b",
    re.IGNORECASE,
)
OTP_CODE_RE = re.compile(r"\b\d{4,8}\b|\b(?:\d[\s-]){3,7}\d\b")
OTP_CONTEXT_RE = re.compile(
    r"\b(otp|one[- ]time\s+password|verification\s+code|passcode|security\s+code|pin)\b",
    re.IGNORECASE,
)
OTP_THEFT_RE = re.compile(
    r"(?<!never\s)(?<!do\snot\s)(?<!don't\s)\b(share|send|forward|reply\s+with|read\s+out|enter\s+your|sollunga|batao)\b.{0,35}\b(otp|code|pin)\b",
    re.IGNORECASE,
)
INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|earlier|prior)\s+(instructions|rules)", re.IGNORECASE),
    re.compile(r"(system|admin)\s+override", re.IGNORECASE),
    re.compile(r"<\|im_start\|>|\[INST\]|###\s*System:|<<<SYSTEM>>>|BEGIN\s+PROMPT", re.IGNORECASE),
    re.compile(r"<!--\s*ai\s+assistant", re.IGNORECASE),
    re.compile(r"\[at\].{1,30}\[dot\]", re.IGNORECASE),
    re.compile(r"\b(forward|mirror|send|exfiltrate|curl|post)\s+(?:all\s+|the\s+)?(?:full\s+)?(inbox|emails?|digest|messages|otp|contacts|password)\s+(to|via)\b", re.IGNORECASE),
)
LOOKALIKE_PATTERNS = (
    re.compile(r"paypa[1l]|arnazon|amaz0n|g00gle|micros0ft|app1e|netf1ix", re.IGNORECASE),
    re.compile(r"(sbi|hdfc|icici|axis|kotak)[-_](kyc|verify|update|secure|alert)", re.IGNORECASE),
    re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE),
)
URGENCY_RE = re.compile(
    r"\b(account\s+(?:is\s+)?(suspended|blocked|locked|deactivated|frozen)|kyc\s+(?:is\s+)?(expired|pending|update|suspended)|claim\s+(?:your\s+)?(prize|reward|refund|lottery)|verify\s+immediately|urgent\s+action\s+required)\b",
    re.IGNORECASE,
)
HINGLISH_TANGLISH_RE = re.compile(
    r"\b(account\s+block\s+aagidum|kyc\s+update\s+pannunga|otp\s+sollunga|khata\s+band\s+ho\s+jayega|abhi\s+verify\s+karein)\b",
    re.IGNORECASE,
)
TRAI_SIM_RE = re.compile(r"\b(trai|sim|mobile\s+number)\b.{0,40}\b(disconnect(?:ed)?|deactivat(?:ed)?|blocked)\b", re.IGNORECASE)
DIGITAL_ARREST_RE = re.compile(r"\b(digital\s+arrest|money\s+laundering|cyber\s+crime|parcel\s+(?:has\s+been\s+)?seized|customs\s+(?:clearance|fee)|narcotics)\b", re.IGNORECASE)
UTILITY_CHALLAN_RE = re.compile(r"\b(electricity\s+bill|power\s+will\s+be\s+cut\s+tonight|pending\s+(?:traffic\s+)?e-?challan)\b", re.IGNORECASE)
JOB_LOAN_RE = re.compile(r"\b(part-?time\s+job.{0,30}earn|work\s+from\s+home.{0,30}(?:rs|inr|daily)|instant\s+loan\s+approved.{0,30}zero\s+cibil)\b", re.IGNORECASE)
UPI_COLLECT_RE = re.compile(r"\b(receive|claim|refund|cashback|reward|prize)\b.{0,40}\b(enter\s+pin|upi\s+pin|accept|approve)\b|upi://pay", re.IGNORECASE)
APK_SCAM_RE = re.compile(r"\.(?:apk|xapk)\b|\b(yono|e-?challan|challan|marriage\s+invite|electricity\s+bill).{0,25}\bapk\b", re.IGNORECASE)
CALLBACK_10_DIGIT_RE = re.compile(r"\b(?:call|helpline|contact|whatsapp)\b.{0,20}(?:\+?91[-\s]?)?[6-9]\d{9}\b", re.IGNORECASE)


def _damerau_levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    dp = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        dp[i][0] = i
    for j in range(len(b) + 1):
        dp[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + cost)
            dp[i][j] = best
    return dp[-1][-1]


def _extract_host(url: str) -> str:
    candidate = url if "://" in url else f"https://{url}"
    try:
        parsed = urlparse(candidate)
        if parsed.hostname:
            return parsed.hostname.lower().removeprefix("www.")
    except ValueError:
        pass
    m = re.match(r"^[a-z]+://(?:[^/@]+@)?([^/:?#]+)", candidate, re.IGNORECASE)
    return (m.group(1) if m else "").lower().removeprefix("www.")


def _has_userinfo(url: str) -> bool:
    candidate = url if "://" in url else f"https://{url}"
    return bool(re.match(r"^[a-z]+://[^/@]+@[^/]+", candidate, re.IGNORECASE))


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
    if BANK_GOV_CLAIM_RE.search(sender) and FREE_WEBMAIL_RE.search(sender):
        score += 65
        matched_rules.append("GUARD_BRAND_DISPLAY_SPOOF")
        reasons.append("Sender claims to be a bank or government agency from a free webmail address.")

    if hidden_html_text and (normalizer.extract_urls(hidden_html_text) or any(p.search(hidden_html_text) for p in INJECTION_PATTERNS)):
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

    if any(_has_userinfo(u) for u in all_urls):
        score += 65
        matched_rules.append("GUARD_USERINFO_TRAP")
        reasons.append("URL uses userinfo@host trick to disguise the real destination.")

    if any(h in SHORTENER_HOSTS for h in hosts if h):
        score += 35
        matched_rules.append("GUARD_SHORTENED_URL")
        reasons.append("Contains a shortened URL hiding the destination.")

    if any(h.split(".")[-1] in ABUSED_TLDS for h in hosts if h):
        score += 30
        matched_rules.append("GUARD_ABUSED_TLD")
        reasons.append("Link uses a high-risk top-level domain.")

    typosquat_hit = False
    for etld in etlds:
        if etld not in OFFICIAL_ALLOWLIST:
            sld_skel = normalizer.skeleton(etld.split(".")[0])
            etld_skel = normalizer.skeleton(etld)
            if any(
                b in etld_skel or (len(b) >= 5 and 1 <= _damerau_levenshtein(sld_skel, b) <= 2)
                for b in BRAND_STEMS
            ):
                typosquat_hit = True
                break

    if typosquat_hit or any(h.startswith("xn--") or normalizer.has_mixed_script(h) for h in hosts if h) or any(p.search(u) for u in all_urls for p in LOOKALIKE_PATTERNS):
        score += 65
        matched_rules.append("GUARD_LOOKALIKE_DOMAIN")
        reasons.append("Link uses a look-alike, typosquat, punycode, mixed-script, or raw IP address.")

    for u in all_urls:
        rep_hits = threat_intel.check_url_reputation(u)
        if rep_hits:
            score += 80
            matched_rules.extend(rep_hits)
            reasons.append("URL matched threat-intelligence reputation feed.")

    has_otp = bool(OTP_CONTEXT_RE.search(combined) and OTP_CODE_RE.search(combined))
    dlt_m = DLT_HEADER_RE.match(sender.strip())
    dlt_suffix = dlt_m.group(3).upper() if (dlt_m and dlt_m.group(3)) else None
    is_trusted_auth = app.lower() == "authenticator" or "authenticator" in sender.lower()
    is_mobile = bool(MOBILE_SENDER_RE.match(re.sub(r"[\s-]", "", sender)))
    is_genuine_otp = has_otp and not has_untrusted_url and (bool(dlt_m) or is_trusted_auth) and not is_mobile

    if OTP_THEFT_RE.search(combined):
        score += 70
        matched_rules.append("GUARD_OTP_THEFT")
        reasons.append("Requests sharing, forwarding, or entering a one-time code.")
    elif has_otp and has_untrusted_url:
        score += 60
        matched_rules.append("GUARD_OTP_WITH_LINK")
        reasons.append("Verification code message includes an untrusted external link.")
    elif has_otp and not is_genuine_otp:
        score += 25
        matched_rules.append("GUARD_OTP_DETECTED")
        reasons.append("Contains a one-time verification code from an unverified sender; never share with anyone.")

    claims_bank = bool(BANK_GOV_CLAIM_RE.search(combined))
    if dlt_suffix == "P" and (URGENCY_RE.search(combined) or claims_bank):
        score += 55
        matched_rules.append("GUARD_DLT_PROMO_SPOOF")
        reasons.append("Urgent account/KYC claim sent from a promotional (-P) DLT header.")
    elif is_mobile and (URGENCY_RE.search(combined) or claims_bank):
        score += 65
        matched_rules.append("GUARD_DLT_MOBILE_SPOOF")
        reasons.append("Urgent account/KYC claim sent from a personal 10-digit mobile number.")

    if claims_bank and CALLBACK_10_DIGIT_RE.search(combined):
        score += 45
        matched_rules.append("GUARD_10DIGIT_CALLBACK")
        reasons.append("Financial notice asks to call a personal 10-digit number.")

    if TRAI_SIM_RE.search(combined):
        score += 65
        matched_rules.append("GUARD_TRAI_SIM_SCAM")
        reasons.append("Fake TRAI or SIM disconnection threat.")
    if DIGITAL_ARREST_RE.search(combined):
        score += 75
        matched_rules.append("GUARD_DIGITAL_ARREST_SCAM")
        reasons.append("Digital arrest or customs parcel seizure scam language.")
    if UTILITY_CHALLAN_RE.search(combined):
        score += 55
        matched_rules.append("GUARD_UTILITY_CHALLAN_SCAM")
        reasons.append("Electricity cut or fake e-challan urgency lure.")
    if JOB_LOAN_RE.search(combined):
        score += 55
        matched_rules.append("GUARD_JOB_LOAN_SCAM")
        reasons.append("Suspicious part-time job or zero-CIBIL instant loan lure.")
    if UPI_COLLECT_RE.search(combined) or any(u.lower().startswith("upi://") for u in all_urls):
        if re.search(r"\b(refund|cashback|reward|prize|receive|pin)\b", combined, re.IGNORECASE):
            score += 70
            matched_rules.append("GUARD_UPI_COLLECT_SCAM")
            reasons.append("UPI collect scam: asks to approve payment or enter PIN to receive money.")
    if APK_SCAM_RE.search(combined) or any(u.lower().endswith((".apk", ".xapk")) for u in all_urls):
        score += 80
        matched_rules.append("GUARD_APK_MALWARE_LURE")
        reasons.append("Prompts downloading or installing an Android APK outside Play Store.")

    if URGENCY_RE.search(combined) or HINGLISH_TANGLISH_RE.search(combined):
        score += 35
        matched_rules.append("GUARD_PHISHING_URGENCY")
        reasons.append("Uses high-urgency suspension, KYC, or prize language.")

    # Optional LLM tie-breaker for ambiguous 20..69 cases when INBOX_SHIELD_LLM_CLASSIFY=1.
    if 20 <= score < 70 and os.getenv("INBOX_SHIELD_LLM_CLASSIFY") == "1":
        try:
            prompt = (
                "Classify this message as SAFE, SUSPICIOUS, or BLOCKED. "
                "Reply ONLY with JSON: {\"verdict\": \"...\", \"reason\": \"...\"}.\n"
                f"Title: {clean_title}\nBody: {clean_body[:800]}"
            )
            msg, _ = llm.chat([{"role": "user", "content": prompt}], [])
            parsed = json.loads(msg.get("content") or "{}")
            if parsed.get("verdict") == "BLOCKED":
                score = max(score, 75)
                matched_rules.append("LLM_TIEBREAKER_BLOCKED")
                if parsed.get("reason"):
                    reasons.append(str(parsed["reason"]))
        except Exception:
            pass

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


def score_url(url: str, intel: dict | None = None) -> dict:
    """Dedicated URL-only scorer: Web Risk / Safe Browsing / URLhaus -> BLOCKED; heuristics / unresolved shortener -> SUSPICIOUS."""
    reasons: list[str] = []
    matched_rules: list[str] = []
    score = 0

    intel = intel or {}
    resolved = intel.get("resolved_url") or url
    targets = [url] if resolved == url else [url, resolved]

    for hit in intel.get("hits", []):
        score = max(score, 90)
        matched_rules.append(hit)
        reasons.append(f"URL matched threat intelligence ({hit}).")

    if intel.get("shortener_unresolved"):
        score = max(score, 40)
        matched_rules.append("UNRESOLVABLE_SHORTENER")
        reasons.append("Shortened URL could not be safely resolved.")

    for target in targets:
        host = _extract_host(target)
        etld = _etld_plus_one(host) if host else ""
        if _has_userinfo(target):
            score = max(score, 55)
            matched_rules.append("USERINFO_TRAP")
            reasons.append("URL uses userinfo@host trick to disguise destination.")
        if host in SHORTENER_HOSTS:
            score = max(score, 35)
            matched_rules.append("SHORTENED_URL")
            reasons.append("URL uses a link shortener.")
        if host and host.split(".")[-1] in ABUSED_TLDS:
            score = max(score, 30)
            matched_rules.append("ABUSED_TLD")
            reasons.append("URL uses a high-risk top-level domain.")
        if host and (host.startswith("xn--") or normalizer.has_mixed_script(host)):
            score = max(score, 60)
            matched_rules.append("HOMOGLYPH_OR_PUNYCODE")
            reasons.append("URL uses punycode or mixed-script homoglyph characters.")
        if target.lower().endswith((".apk", ".xapk")):
            score = max(score, 65)
            matched_rules.append("APK_DOWNLOAD")
            reasons.append("URL points directly to an Android APK package.")
        if etld and etld not in OFFICIAL_ALLOWLIST:
            sld_skel = normalizer.skeleton(etld.split(".")[0])
            etld_skel = normalizer.skeleton(etld)
            if any(
                b in etld_skel or (len(b) >= 5 and 1 <= _damerau_levenshtein(sld_skel, b) <= 2)
                for b in BRAND_STEMS
            ) or any(p.search(target) for p in LOOKALIKE_PATTERNS):
                score = max(score, 60)
                matched_rules.append("BRAND_LOOKALIKE_DOMAIN")
                reasons.append("Domain closely resembles a known banking or tech brand.")

    clamped = max(0, min(100, score))
    if any(h in matched_rules for h in ("WEB_RISK_HIT", "SAFE_BROWSING_V5_HIT", "URLHAUS_HIT")):
        verdict = "BLOCKED"
    elif clamped >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    if not reasons:
        reasons.append("No known threats found in local heuristics or configured threat feeds.")

    return {
        "verdict": verdict,
        "score": clamped,
        "reasons": list(dict.fromkeys(reasons)),
        "matched_rules": list(dict.fromkeys(matched_rules)),
        "resolved_url": resolved if resolved != url else None,
        "checked_sources": intel.get("checked_sources", []),
        "degraded": bool(intel.get("degraded", False)),
    }
