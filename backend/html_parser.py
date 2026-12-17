"""Strict HTML parser separating visible text from hidden/comment/CSS-concealed text."""
from html.parser import HTMLParser
import re

_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*[01](?:px|pt|em|rem)?\b)",
    re.IGNORECASE,
)
_COLOR_RE = re.compile(r"(?:^|;)\s*color\s*:\s*([^;]+)", re.IGNORECASE)
_BG_RE = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)", re.IGNORECASE)
_HIDDEN_TAGS = {"noscript", "template", "script", "style"}


class _DualStreamHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self._hidden_stack: list[bool] = []
        self._skip_text = False

    def _is_hidden_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> bool:
        if tag in _HIDDEN_TAGS:
            return True
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if "hidden" in attr_map or attr_map.get("aria-hidden", "").lower() == "true":
            return True
        style = attr_map.get("style", "")
        if style:
            if _HIDDEN_STYLE_RE.search(style):
                return True
            fg = _COLOR_RE.search(style)
            bg = _BG_RE.search(style)
            if fg and bg and fg.group(1).strip().lower() == bg.group(1).strip().lower():
                return True
            if fg and fg.group(1).strip().lower() in {"#fff", "#ffffff", "white", "transparent"}:
                return True
        return False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style"}:
            self._skip_text = True
        parent_hidden = self._hidden_stack[-1] if self._hidden_stack else False
        self._hidden_stack.append(parent_hidden or self._is_hidden_attrs(tag_l, attrs))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"}:
            self._skip_text = False
        if self._hidden_stack:
            self._hidden_stack.pop()

    def handle_data(self, data: str) -> None:
        if self._skip_text or not data.strip():
            return
        if self._hidden_stack and self._hidden_stack[-1]:
            self.hidden.append(data.strip())
        else:
            self.visible.append(data.strip())

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.hidden.append(data.strip())


def parse_html_streams(raw_html: str) -> tuple[str, str]:
    """Returns (visible_text, hidden_text) without executing scripts or fetching resources."""
    if not raw_html or "<" not in raw_html:
        return raw_html or "", ""
    parser = _DualStreamHtmlParser()
    parser.feed(raw_html)
    parser.close()
    return " ".join(parser.visible), " ".join(parser.hidden)
