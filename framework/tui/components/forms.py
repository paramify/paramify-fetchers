"""Declarative form rows — a Textual reimplementation of the Bagels Fields/Field
idea, switching on a field descriptor's kind instead of copying Bagels source.

A field spec is a plain dict:
    {
        "key":         str,          # the config/secret/target key
        "label":       str,          # display label (defaults to key)
        "kind":        "text" | "int" | "bool" | "secret" | "password" | "select" | "patterns",
        "options":     [(label, value), ...]   # select only; blank is always allowed
        "value":       initial value (str/int/bool/None),
        "placeholder": str,          # e.g. a default or the suggested env var
        "required":    bool,
        "help":        str,          # one-line description
    }

`kind == "secret"` is a text input that collects an ENV VAR NAME (never a
secret value); the caller turns it into a ${env:VAR} reference via api.set_secret.

`kind == "password"` takes the credential itself, masked. The caller saves it to .env
(api.save_secret); it never goes in the manifest.

A spec with "must" can't be saved empty.

`kind == "patterns"` is a text area, one `pattern  # reason` per line (see
patterns.to_lines). Its spec adds "prefixes", "bare" and "globs" (the field's grammar)
and "note" (where the list comes from). get_value() is None while the text
holds the patterns it opened with, else the list as manifest items. With
"readonly" (a list read from a ${env:VAR} reference, whose patterns are in .env)
it shows its value and get_value() is always None.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Input, Label, Select, Switch, TextArea

from framework import patterns
from framework.secret_resolver import env_var_name
from framework.tui import palette

# Select.BLANK was renamed Select.NULL; 8.0 only knows the old name.
_NULL = getattr(Select, "NULL", getattr(Select, "BLANK", None))


def env_name_from_ref(ref: Optional[str]) -> str:
    """'${env:FOO}' -> 'FOO'. Returns the raw string for anything else, '' for None.

    Delegates to secret_resolver so the form prefills the same name the runner
    will look up. The loose startswith/endswith test this used to do accepted
    '${env:foo}', which the runner rejects.
    """
    if not ref:
        return ""
    return env_var_name(ref) or str(ref)


class PasteInput(Input):
    """An Input that keeps a pasted value whole. Textual's keeps only the first line, which would silently
    cut a private key; here the field shows how many lines it holds, and value_or_paste() returns them all."""

    _pasted: Optional[str] = None
    _stand_in = ""

    def _on_paste(self, event: events.Paste) -> None:
        text = event.text.replace("\r\n", "\n").replace("\r", "\n").strip()  # terminals send \r for a pasted line break
        if "\n" not in text:
            super()._on_paste(events.Paste(text))
        else:
            self._pasted = text
            self._stand_in = "x" * 24
            self.value = self._stand_in
            self.notify(f"Pasted {len(text.splitlines())} lines.")
        event.stop()
        event.prevent_default()

    def value_or_paste(self) -> str:
        return self._pasted if self._pasted is not None and self.value == self._stand_in else self.value


class FieldRow(Vertical):
    """A labelled input for one field spec. Read the typed value with get_value()."""

    def __init__(self, spec: dict, group: str = "") -> None:
        super().__init__(classes="field-row")
        self.spec = spec
        self.group = group

    def compose(self) -> ComposeResult:
        spec = self.spec
        kind = spec.get("kind", "text")
        head = spec.get("label") or spec["key"]
        req = f" [{palette.FAIL}]*[/]" if spec.get("required") else ""
        help_text = spec.get("help") or ""

        yield Label(f"{head}{req}", classes="field-label")
        if help_text:
            # On its own line: beside the label a long one was cut at the card's edge.
            yield Label(Text(" ".join(help_text.split())), classes="field-help")

        if kind == "patterns":
            if spec.get("note"):
                yield Label(spec["note"], classes="field-note")
            yield TextArea(spec.get("value") or "", placeholder=spec.get("placeholder", ""), soft_wrap=False,
                           show_line_numbers=False, read_only=bool(spec.get("readonly")), id="field-input",
                           classes="patterns-input")
        elif kind == "bool":
            yield Switch(value=bool(spec.get("value")), id="field-input")
        elif kind == "select":
            # Blank is a choice: it means "unset", and the caller drops the key.
            yield Select(
                [(label, val) for label, val in spec.get("options", [])],
                value=spec.get("value") or _NULL,
                prompt=spec.get("placeholder") or "inherit",
                allow_blank=True,
                id="field-input",
            )
        else:
            value = spec.get("value")
            yield PasteInput(
                password=kind == "password",
                value="" if value is None else str(value),
                placeholder=spec.get("placeholder", ""),
                type="integer" if kind == "int" else "text",
                id="field-input",
            )

    def problems(self) -> list:
        """What stops this row from being saved: a text value that misses the spec's
        `pattern` (its `pattern_help` says why), or a bad pattern list."""
        if self.spec.get("must") and self.get_value() in (None, ""):
            return ["needs a value"]
        if self.spec.get("pattern"):
            value = self.get_value()
            if value and not re.fullmatch(self.spec["pattern"], str(value)):
                return [self.spec.get("pattern_help") or "isn't valid"]
            return []
        if self.spec.get("kind") != "patterns" or self.spec.get("readonly"):
            return []
        items, shape = patterns.from_lines(self.query_one(TextArea).text)
        if shape or self.get_value() is None:
            # An untouched list writes nothing, so what it already holds is validate's to report, not the form's.
            return shape
        return patterns.check(items, self.spec.get("prefixes", ()), self.spec.get("bare", True),
                              self.spec.get("globs", True))

    def get_value(self) -> Any:
        kind = self.spec.get("kind", "text")
        if kind == "patterns":
            if self.spec.get("readonly"):
                return None
            items = patterns.from_lines(self.query_one(TextArea).text)[0]
            if items == patterns.from_lines(self.spec.get("value") or "")[0]:
                return None
            return [item.as_manifest() for item in items]
        if kind == "bool":
            return self.query_one(Switch).value
        if kind == "select":
            value = self.query_one(Select).value
            return None if value is _NULL or value == _NULL else value
        raw = self.query_one(PasteInput).value_or_paste().strip()
        if raw == "":
            return None
        if kind == "int":
            try:
                return int(raw)
            except ValueError:
                return None
        return raw
