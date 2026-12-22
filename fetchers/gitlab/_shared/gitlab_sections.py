"""Sections of a GitLab description, found by their heading. Only the configured sections are kept."""

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))

# The Markdown helpers are the ones gitlab_significant_change_notifications parses its template with.
from fedramp_scn import (  # noqa: E402
    BOLD_BRACKET_TOKEN_RE,
    CHECKBOX_LINE_RE,
    CHECKBOX_RE,
    HEADING_RE,
    HR_RE,
    PARENTHETICAL_RE,
    clean_body,
    is_placeholder,
    normalize,
    parse_section,
    strip_comments,
    ticked_labels,
)

# Words that mean "not filled in" for a classification, but are an answer for an analysis or a justification.
NONE_ANSWER = "none"
# A code fence: three or more backticks or tildes, indented by at most three spaces.
FENCE_RE = re.compile(r"^ {0,3}(?P<fence>`{3,}|~{3,})(?P<info>.*)$")
# clean_body drops a task-list line. This stands in for its "[" while clean_body runs, so the line is kept.
TASK_BOX = "\x00"


def in_code_block(lines: List[str]) -> List[bool]:
    """For each line, True when it is a fence line or between fences. A fence closes on a line of the same
    character, at least as long, with nothing after it. An unclosed fence runs to the end, as in GitLab."""
    flags: List[bool] = []
    fence: Optional[str] = None
    for line in lines:
        match = FENCE_RE.match(line)
        if fence is None:
            if match and not (match.group("fence")[0] == "`" and "`" in match.group("info")):
                fence = match.group("fence")
            flags.append(fence is not None)
            continue
        flags.append(True)
        if (match and match.group("fence")[0] == fence[0] and len(match.group("fence")) >= len(fence)
                and not match.group("info").strip()):
            fence = None
    return flags


def heading_lines(lines: List[str]) -> List[Tuple[int, Any]]:
    """(index, match) of each heading line outside a code block."""
    code = in_code_block(lines)
    return [(i, m) for i, m in ((i, HEADING_RE.match(line.strip())) for i, line in enumerate(lines))
            if m and not code[i]]


def clean_text(body: str, keep_tasks: bool = False) -> str:
    """clean_body on the prose. A code block is kept as written. With `keep_tasks`, task-list lines are kept too."""
    lines = body.splitlines()
    code = in_code_block(lines)
    out: List[str] = []
    prose: List[str] = []

    def flush() -> None:
        if not prose:
            return
        text = "\n".join(prose)
        if keep_tasks:
            text = "\n".join(CHECKBOX_LINE_RE.sub(lambda m: m.group(0).replace("[", TASK_BOX, 1), line)
                             for line in text.splitlines())
        cleaned = clean_body(text).replace(TASK_BOX, "[")
        # clean_body strips the blank lines at the ends; keep one where the prose meets a code block.
        out.extend(([""] if out and not prose[0].strip() else []) + ([cleaned] if cleaned else [])
                   + ([""] if not prose[-1].strip() else []))
        prose.clear()

    for line, is_code in zip(lines, code):
        if is_code:
            flush()
            out.append(line)
        else:
            prose.append(line)
    flush()
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()


def without_code(text: str) -> str:
    """The lines of `text` outside code blocks."""
    lines = text.splitlines()
    return "\n".join(line for line, is_code in zip(lines, in_code_block(lines)) if not is_code)


def plain_title(title: str) -> str:
    """A heading's title without notes such as "*(`impactAnalysis`)*" or "**[REQUIRED]**", normalized."""
    return normalize(PARENTHETICAL_RE.sub(" ", BOLD_BRACKET_TOKEN_RE.sub(" ", title)))


def heading_owner(title: str, configured: List[str]) -> Optional[str]:
    """The configured heading that a heading line belongs to. An exact match wins. Else the longest configured text
    that the title contains wins, so "Impact and Security Analysis" belongs to that heading, not to "Impact"."""
    exact = [c for c in configured if normalize(c) and normalize(c) == plain_title(title)]
    if exact:
        return exact[0]
    contained = [c for c in configured if normalize(c) and normalize(c) in normalize(title)]
    return max(contained, key=lambda c: len(normalize(c))) if contained else None


def find_heading(lines: List[str], text: str, configured: List[str]) -> Optional[int]:
    """The index of the heading line for `text`: the first whose title is `text`, else the first that contains it
    and does not belong to another configured heading. None when there is no such line."""
    if not normalize(text):
        return None
    headings = [(i, m.group("title")) for i, m in heading_lines(lines)]
    exact = next((i for i, title in headings if plain_title(title) == normalize(text)), None)
    if exact is not None:
        return exact
    return next((i for i, title in headings if heading_owner(title, configured) == text), None)


def section_body(lines: List[str], index: int) -> str:
    """The lines under the heading at `index`, up to the next heading of the same or a higher level, or a rule.
    A heading or a rule in a code block does not end the section."""
    level = len(HEADING_RE.match(lines[index].strip()).group("hashes"))
    code = in_code_block(lines)
    for j in range(index + 1, len(lines)):
        if code[j]:
            continue
        stripped = lines[j].strip()
        match = HEADING_RE.match(stripped)
        if (match and len(match.group("hashes")) <= level) or HR_RE.match(stripped):
            return "\n".join(lines[index + 1:j])
    return "\n".join(lines[index + 1:])


def read_description_section(
    description: str, heading: str, max_chars: int, others: List[str], none_is_answer: bool = False,
    task_lists: bool = False,
) -> Dict[str, Any]:
    """One configured section of the description: under its heading, else on a `**Heading:** value` line, else a
    checkbox with that label. A section ends where another configured one (`others`) starts inside it. With
    `none_is_answer`, "None" is an answer ("no impact"), not a placeholder. With `task_lists`, a task list is
    content: its lines stay in the text, and no checkbox stands in for a missing section."""
    if not heading:
        return {"configured": False}
    found_as: Optional[str] = None
    lines = description.splitlines()
    configured = [heading] + [o for o in others if o]
    index = find_heading(lines, heading, configured)
    body: Optional[str] = None
    if index is not None:
        found_as = "heading"
        body = section_body(lines, index)
        starts = {find_heading(lines, other, configured) for other in others if other} - {None}
        end = next((j for j in range(index + 1, index + 1 + len(body.splitlines())) if j in starts), None)
        if end is not None:
            body = "\n".join(lines[index + 1:end])
    else:
        inline = {normalize(k): v for k, v in parse_section(description)[1].items()}.get(normalize(heading))
        boxes = [
            line for line in description.splitlines()
            if CHECKBOX_RE.match(line) and normalize(heading) in normalize(line)
        ]
        if inline is not None:
            found_as, body = "inline", inline
        elif boxes and not task_lists:
            found_as, body = "checkbox", "\n".join(boxes)

    text = clean_text(body or "", keep_tasks=task_lists)
    # A sub-heading with nothing under it says nothing. A placeholder ("N/A", "TBD") is kept, but isn't an answer.
    # A task is content by its label, so an empty task ("- [ ]") is not.
    text_lines = text.splitlines()
    prose = "\n".join(
        CHECKBOX_LINE_RE.sub("", line) if not is_code else line
        for line, is_code in zip(text_lines, in_code_block(text_lines))
        if is_code or not HEADING_RE.match(line.strip())
    ).strip()
    if not prose:
        text = ""
    selected = [label[:max_chars] for label in ticked_labels(without_code(body or ""))]
    return {
        "configured": True,
        "found_as": found_as,
        "filled_in": bool(selected) or not is_placeholder(prose) or (none_is_answer and normalize(prose) == NONE_ANSWER),
        "selected": selected,
        "text": text[:max_chars] or None,
        "truncated": len(text) > max_chars,
    }


def read_sections(description: str, headings: List[str], max_chars: int) -> Dict[str, Dict[str, Any]]:
    """Each configured heading's section, keyed by the heading as configured. "None" is an answer here, and a task
    list is content. The rest of the description is not kept."""
    description = strip_comments(description or "")
    sections = {}
    for heading in headings:
        section = read_description_section(
            description, heading, max_chars, [h for h in headings if h != heading], none_is_answer=True,
            task_lists=True)
        sections[heading] = {"present": section["found_as"] is not None,
                             **{k: v for k, v in section.items() if k != "configured"}}
    return sections
