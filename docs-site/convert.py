"""Change GitHub Markdown into the Markdown that the site generator reads."""

from __future__ import annotations

import re
from typing import Callable, Optional

LIST_ITEM = re.compile(r"^( *)([-*+]|\d+[.)])( +)(?=\S)")
FENCE = re.compile(r"^ *(`{3,}|~{3,})")
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")
ALERT = re.compile(r"^> \[!(\w+)\]\s*$")
ALERT_TYPES = {"IMPORTANT": "info", "CAUTION": "danger"}

#: resolve(url, raw_html) -> the url to use on the site.
Resolve = Callable[[str, bool], str]


class Fences:
    """Tracks whether a line is inside a fenced code block."""

    def __init__(self) -> None:
        self.open: Optional[str] = None

    def feed(self, line: str) -> bool:
        """Take the next line. True if the line opens, closes or tries to close a block."""
        match = FENCE.match(line)
        if not match:
            return False
        if self.open is None:
            self.open = match[1]
        elif match[1].startswith(self.open) and line.strip() == match[1]:
            self.open = None
        return True


def rewrite_links(md: str, resolve: Resolve) -> str:
    """Point each link and image at its place on the site. Code stays as it is."""
    out = []
    fences = Fences()
    for line in md.split("\n"):
        if not fences.feed(line) and fences.open is None:
            line = _rewrite_line(line, resolve)
        out.append(line)
    return "\n".join(out)


def _rewrite_line(line: str, resolve: Resolve) -> str:
    def attribute(m: re.Match) -> str:
        return f'{m[1]}="{resolve(m[2], True)}"'

    parts = CODE_SPAN.split(line)  # text, backticks, code, text, backticks, code, ...
    res = ""
    for i in range(0, len(parts), 3):
        res += re.sub(r'\b(href|src|srcset)="([^"]*)"', attribute, parts[i])
        if i + 1 < len(parts):
            res += parts[i + 1] + parts[i + 2] + parts[i + 1]
    code = [m.span() for m in CODE_SPAN.finditer(res)]

    def link(m: re.Match) -> str:
        in_code = any(start <= m.start() < end for start, end in code)
        return m[0] if in_code else f"]({resolve(m[1], False)}{m[2]})"

    res = re.sub(r"\]\(([^)\s]+)((?:\s+\"[^\"]*\")?)\)", link, res)
    return re.sub(r"^(\[[^\]]+\]:\s+)(\S+)", lambda m: m[1] + resolve(m[2], False), res)


def indent_lists(md: str) -> str:
    """GitHub accepts list indents of 2 and 3 spaces. Python-Markdown needs 4, and a blank line before a list."""
    out: list[str] = []
    stack: list[int] = []  # the text column of each open list item
    fences = Fences()
    after_blank, in_list = True, False
    for line in md.split("\n"):
        indent = len(line) - len(line.lstrip(" "))
        if fences.open is None:
            if not line.strip():
                out.append("")
                after_blank = True
                continue
            item = LIST_ITEM.match(line)
            starts_block = FENCE.match(line) or line.lstrip().startswith(("#", "|", ">"))
            if item or after_blank or starts_block:
                while stack and indent < stack[-1]:
                    stack.pop()
            if item:
                if not after_blank and not in_list:
                    out.append("")
                out.append("    " * len(stack) + item[2].replace(")", ".") + " " + line[item.end():])
                stack.append(item.end())
                after_blank, in_list = False, True
                continue
            in_list = bool(stack)
        out.append("    " * len(stack) + line[min(stack[-1] if stack else 0, indent):])
        fences.feed(line)
        after_blank = False
    return "\n".join(out)


def stop_zoom(html: str) -> str:
    """The zoom puts a link around an image, which breaks an image in a link and the dark version of a <picture>."""
    return re.sub(r"<(picture|a)\b.*?</\1>",
                  lambda m: re.sub(r"<img (?!class)", '<img class="off-glb" ', m[0]), html)


def github_id(heading: str) -> str:
    text = re.sub(r"^#+ ", "", heading).lower()
    return re.sub(r"[^\w\- ]", "", text).strip().replace(" ", "-")


def convert_alerts(md: str) -> str:
    """`> [!NOTE]` becomes an admonition. A heading with <angle brackets> in code keeps the id that GitHub gives it."""
    out = []
    in_alert = False
    for line in stop_zoom(md).split("\n"):
        if re.match(r"#{2,6} .*`[^`]*<", line):
            line += f" {{ #{github_id(line)} }}"
        alert = ALERT.match(line)
        if alert:
            kind = ALERT_TYPES.get(alert[1], alert[1].lower())
            out += [f'!!! {kind} "{alert[1].title()}"', ""]
            in_alert = True
        elif in_alert and line.startswith(">"):
            out.append("    " + re.sub(r"^> ?", "", line))
        else:
            in_alert = False
            out.append(line)
    return "\n".join(out)


def convert(md: str, resolve: Resolve) -> str:
    return convert_alerts(indent_lists(rewrite_links(md, resolve)))


def demote_headings(md: str) -> str:
    """Drop the title, and move each other heading one level down."""
    out = []
    in_fence = False
    for line in re.sub(r"\A\s*# .*\n", "", md).split("\n"):
        if FENCE.match(line):
            in_fence = not in_fence
        out.append("#" + line if not in_fence and re.match(r"#{2,5} ", line) else line)
    return "\n".join(out)


def plain_text(md: str) -> str:
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", md)
    text = re.sub(r"\s+", " ", re.sub(r"[`*\\]", "", text))
    return re.sub(r" +([.,;:])", r"\1", text).strip()


def shorten(text: str, limit: int = 160) -> str:
    """Cut at the end of a sentence if there is one after 60 characters, or at a word."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = max(cut.rfind(". "), cut.rfind(": "))
    if end > 60:
        return cut[:end + 1].rstrip(":") + ("" if cut[end] == "." else ".")
    return cut[:limit - 4].rsplit(" ", 1)[0] + "..."
