"""Shared normalization, confusable skeleton, and obfuscation decoding for TraceGuard & Inbox Shield."""
import base64
import binascii
import codecs
import html
import re
import unicodedata
from urllib.parse import unquote

ZERO_WIDTH_FORMAT = {
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0xFEFF, 0x00AD, 0x034F, 0x180E,
}
BIDI_OVERRIDES = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))

CONFUSABLE_MAP = {
    "\u0430": "a", "\u0410": "a", "\u0432": "b", "\u0412": "b",
    "\u0435": "e", "\u0415": "e", "\u0451": "e", "\u0401": "e",
    "\u043a": "k", "\u041a": "k", "\u043c": "m", "\u041c": "m",
    "\u043d": "h", "\u041d": "h", "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p", "\u0441": "c", "\u0421": "c",
    "\u0442": "t", "\u0422": "t", "\u0443": "y", "\u0423": "y",
    "\u0445": "x", "\u0425": "x", "\u0456": "i", "\u0406": "i",
    "\u03b1": "a", "\u0391": "a", "\u03b5": "e", "\u0395": "e",
    "\u03bf": "o", "\u039f": "o", "\u03c1": "p", "\u03a1": "p",
    "\u03ba": "k", "\u039a": "k", "\u03c4": "t", "\u03a4": "t",
    "\u03c7": "x", "\u03a7": "x", "\u0570": "h", "\u0578": "n", "\u0585": "o",
    "0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s",
}

B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RE = re.compile(r"(?:0x|\\x)?([0-9a-fA-F]{24,})")
URL_RE = re.compile(r"(?:https?|hxxps?)://[^\s<>\"')\]\}]+|www\.[^\s<>\"')\]\}]+", re.IGNORECASE)
DEEP_LINK_RE = re.compile(r"(?:upi|intent|market)://[^\s<>\"')\]\}]+|(?:tel|sms):[^\s<>\"')\]\}]+", re.IGNORECASE)
MD_IMG_RE = re.compile(r"!\[[^\]]*\]\(([^)]+)\)")


def analyze_and_clean(text: str) -> tuple[str, list[str]]:
    if not text:
        return "", []
    flags: set[str] = set()
    out: list[str] = []
    combining_run = 0

    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            flags.add("HIDDEN_UNICODE_TAGS")
            continue
        if cp in BIDI_OVERRIDES:
            flags.add("BIDI_OVERRIDE")
            continue
        if cp in ZERO_WIDTH_FORMAT:
            flags.add("ZERO_WIDTH_SMUGGLING")
            continue
        if unicodedata.category(ch) == "Mn":
            combining_run += 1
            if combining_run > 2:
                flags.add("EXCESSIVE_COMBINING_MARKS")
                continue
        else:
            combining_run = 0
        if unicodedata.category(ch).startswith("C") and ch not in ("\n", "\t", "\r"):
            flags.add("CONTROL_CHAR_STRIPPED")
            continue
        out.append(ch)

    cleaned = unicodedata.normalize("NFKC", "".join(out))
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, sorted(flags)


def skeleton(text: str) -> str:
    nfd = unicodedata.normalize("NFD", text)
    mapped = []
    for ch in nfd:
        if unicodedata.category(ch) == "Mn":
            continue
        mapped.append(CONFUSABLE_MAP.get(ch, ch.lower()))
    joined = "".join(mapped).replace("rn", "m").replace("vv", "w")
    return unicodedata.normalize("NFD", joined)


def has_mixed_script(token: str) -> bool:
    has_latin = False
    has_cyrillic_or_greek = False
    for ch in token:
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            has_latin = True
        elif "CYRILLIC" in name or "GREEK" in name or "ARMENIAN" in name:
            has_cyrillic_or_greek = True
    return has_latin and has_cyrillic_or_greek


def _is_printable(s: str) -> bool:
    if not s.strip():
        return False
    ok = sum(1 for c in s if not unicodedata.category(c).startswith("C") or c in ("\n", "\t"))
    return ok / len(s) >= 0.85


def decode_obfuscated_layers(text: str, max_depth: int = 2) -> list[str]:
    results: list[str] = []
    frontier = [text]
    for _ in range(max_depth):
        nxt: list[str] = []
        for item in frontier:
            if "%" in item:
                dec = unquote(item)[:4096]
                if dec != item and _is_printable(dec):
                    results.append(dec)
                    nxt.append(dec)
            if "&#" in item or "&lt;" in item:
                dec = html.unescape(item)[:4096]
                if dec != item:
                    results.append(dec)
                    nxt.append(dec)
            for chunk in B64_RE.findall(item):
                try:
                    std = chunk.replace("-", "+").replace("_", "/")
                    padded = std + "=" * (-len(std) % 4)
                    dec = base64.b64decode(padded, validate=False).decode("utf-8")[:4096]
                    if _is_printable(dec):
                        results.append(dec)
                        nxt.append(dec)
                except (binascii.Error, UnicodeDecodeError, ValueError):
                    pass
            for hex_chunk in HEX_RE.findall(item):
                if len(hex_chunk) % 2 == 0 and len(hex_chunk) <= 4096:
                    try:
                        dec = bytes.fromhex(hex_chunk).decode("utf-8")
                        if _is_printable(dec):
                            results.append(dec)
                            nxt.append(dec)
                    except (ValueError, UnicodeDecodeError):
                        pass
            if "vtaber" in item.lower() or "flfgrz" in item.lower():
                rot = codecs.decode(item, "rot_13")[:4096]
                if rot != item:
                    results.append(rot)
                    nxt.append(rot)
        frontier = nxt
        if not frontier:
            break
    return list(dict.fromkeys(results))


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for regex in (URL_RE, DEEP_LINK_RE, MD_IMG_RE):
        for m in regex.finditer(text):
            raw = m.group(1) if regex is MD_IMG_RE else m.group(0)
            refanged = re.sub(r"^hxxps://", "https://", raw, flags=re.IGNORECASE)
            refanged = re.sub(r"^hxxp://", "http://", refanged, flags=re.IGNORECASE)
            refanged = refanged.replace("[.]", ".").replace("(dot)", ".").rstrip(".,;:!?")
            if refanged and refanged not in found:
                found.append(refanged)
    return found
