"""Modal dialogs for the manifest editor.

Each follows the Bagels write-path idiom (reimplemented, not copied): a
ModalScreen that collects input and returns a result via dismiss(), which the
caller's push_screen callback maps onto framework.api mutators.

  FormModal        -> dict of {group: {key: value}}   (edit entry / add target / platform)
  PickerModal      -> str (the chosen option id) or None
  ConfirmModal     -> bool
  PreviewModal     -> None (read-only YAML view)
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from framework.tui.components.forms import FieldRow
from framework.tui.components.keys import (
    BUTTON_ROW_BINDINGS,
    FILTER_NAV_BINDINGS,
    ButtonRowNav,
    FilterListNav,
)


class FormModal(ButtonRowNav, ModalScreen[dict]):
    """Render grouped field specs; return {group: {key: typed value}} on save.

    Empty optional fields are omitted from the result (so we never write blanks);
    booleans are always included.
    """

    # Friendlier section headings; the dict key stays the result key.
    GROUP_LABELS = {
        "secrets": "secrets  ·  env var names, not the values",
        "credentials": "Sign in",
        "optional": "Optional",
    }

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("ctrl+s", "save", "Save"),
        *BUTTON_ROW_BINDINGS,
    ]

    def __init__(self, title: str, groups: Dict[str, List[dict]], subtitle: str = "",
                 save_label: str = "Save") -> None:
        super().__init__()
        self._title = title
        self._subtitle = subtitle
        self._groups = groups
        # "Next" where another step follows, so the form does not promise a save it does not make.
        self._save_label = save_label

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card"):
            yield Label(self._title, id="modal-title")
            if self._subtitle:
                yield Label(self._subtitle, id="modal-subtitle")
            with VerticalScroll(id="modal-body"):
                any_fields = False
                shown = [g for g, fields in self._groups.items() if fields]
                for gname, fields in self._groups.items():
                    if not fields:
                        continue
                    any_fields = True
                    # One section: the title already says what it is (secrets keep theirs: it says
                    # the fields take env var names).
                    if gname not in ("value", "values") and (len(shown) > 1 or gname == "secrets"):
                        yield Label(self.GROUP_LABELS.get(gname, gname), classes="group-label")
                    for spec in fields:
                        yield FieldRow(spec, group=gname)
                if not any_fields:
                    yield Static("Nothing to configure for this fetcher.", classes="dim")
            with Horizontal(id="modal-buttons"):
                yield Button(self._save_label, variant="primary", id="save")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        # .first() raises NoMatches on an empty query, so guard with the count —
        # a form can legitimately have no fields (nothing to configure).
        rows = self.query(FieldRow)
        if rows:
            rows.first().query_one("#field-input").focus()

    @on(Input.Submitted)
    def _next_field(self, event: Input.Submitted) -> None:
        """Enter goes to the next field, and saves from the last one. It passes over the "optional" group: a
        form is done once what it needs is in."""
        event.stop()
        rows = list(self.query(FieldRow))
        here = next((i for i, row in enumerate(rows) if event.input in row.query(Input)), len(rows) - 1)
        following = next((r for r in rows[here + 1:] if r.group != "optional" or rows[here].group == "optional"), None)
        if following is not None:
            following.query_one("#field-input").focus()
        else:
            self.action_save()

    @on(Button.Pressed, "#save")
    def action_save(self) -> None:
        for row in self.query(FieldRow):
            problems = row.problems()
            if problems:
                key = row.spec.get("label") or row.spec["key"]
                self.notify(f"{key}: {problems[0]}", severity="error")
                row.query_one("#field-input").focus()
                return
        result: Dict[str, dict] = {}
        for row in self.query(FieldRow):
            value = row.get_value()
            if value is None:
                continue
            result.setdefault(row.group, {})[row.spec["key"]] = value
        self.dismiss(result)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class PickerModal(FilterListNav, ModalScreen[str]):
    """A filterable single-choice list. Returns the chosen option id, or None."""

    BINDINGS = [Binding("escape", "cancel", "Cancel"), *FILTER_NAV_BINDINGS]
    FILTER_NAV = ("#picker-filter", "#picker-list")

    def __init__(self, title: str, options: List[Tuple[str, str]], subtitle: str = "",
                 notice: str = "") -> None:
        # options: list of (id, label). notice: why the list is short or empty
        # (no token, an API error), shown as a warning above it.
        super().__init__()
        self._title = title
        self._subtitle = subtitle
        self._options = options
        self._notice = notice

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card"):
            yield Label(self._title, id="modal-title")
            if self._subtitle:
                yield Label(self._subtitle, id="modal-subtitle")
            if self._notice:
                # Plain text: it can carry an API error body, and a "[" there is not markup.
                yield Static(Text(self._notice), id="picker-notice")
            yield Input(placeholder="filter…", id="picker-filter")
            yield OptionList(id="picker-list")

    def on_mount(self) -> None:
        self._populate("")
        if not (self._notice and len(self._options) <= 1):
            self.query_one("#picker-filter", Input).focus()
            return
        # A notice with one fallback choice: nothing to filter, so hide the box
        # and put enter on the choice.
        self.query_one("#picker-filter", Input).display = False
        ol = self.query_one("#picker-list", OptionList)
        ol.add_class("fallback")
        ol.highlighted = 0
        ol.focus()

    def _populate(self, flt: str) -> None:
        ol = self.query_one("#picker-list", OptionList)
        ol.clear_options()
        flt = flt.strip().lower()
        matches = [(oid, label) for oid, label in self._options if not flt or flt in label.lower()]
        if matches:
            ol.add_options([Option(label, id=oid) for oid, label in matches])
        else:
            ol.add_option(Option("no matches", disabled=True))

    @on(Input.Changed, "#picker-filter")
    def _filter(self, event: Input.Changed) -> None:
        self._populate(event.value)

    @on(OptionList.OptionSelected, "#picker-list")
    def _choose(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(event.option_id)

    @on(Input.Submitted, "#picker-filter")
    def _submit(self, event: Input.Submitted) -> None:
        """Enter in the filter picks the highlighted option — or the only one
        left. Without this, Enter in the box did nothing, and the cursor that
        up/down had just moved could only be taken by tabbing into the list."""
        ol = self.query_one("#picker-list", OptionList)
        index = ol.highlighted
        if index is None and ol.option_count == 1:
            index = 0
        if index is None:
            return
        option = ol.get_option_at_index(index)
        if not option.disabled:
            self.dismiss(option.id)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ConfirmModal(ButtonRowNav, ModalScreen[bool]):
    """A yes/no confirmation. Returns True on confirm, False otherwise."""

    # Yes is composed first, so the default AUTO_FOCUS ("*") put enter on the
    # destructive answer — this dialog gates deleting a manifest file, removing
    # an entry, and uploading to Paramify. Focus No: enter and escape both mean
    # no, y means yes.
    AUTO_FOCUS = "#no"

    BINDINGS = [
        Binding("escape", "no", "No"),
        Binding("n", "no", "No"),
        Binding("y", "yes", "Yes"),
        *BUTTON_ROW_BINDINGS,
    ]

    def __init__(self, message: str) -> None:
        super().__init__()
        self._message = message

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card", classes="confirm"):
            # Plain text: a message carries file names and API bodies, and a "[" in
            # one must show as itself, not be read as Rich markup.
            yield Label(Text(self._message), id="modal-title")
            with Horizontal(id="modal-buttons"):
                yield Button("Yes", variant="error", id="yes")
                yield Button("No", variant="primary", id="no")

    @on(Button.Pressed, "#yes")
    def action_yes(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#no")
    def action_no(self) -> None:
        self.dismiss(False)


class ReportModal(ButtonRowNav, ModalScreen[bool]):
    """Exactly what will be sent, and one question (from the error card, branch
    feat/tui-error-card). Lands on Back: sending to an AI service is opt-in."""

    AUTO_FOCUS = "#report-no"

    BINDINGS = [
        Binding("escape", "no", "Back"),
        Binding("n", "no", "Back"),
        Binding("y", "yes", "Yes"),
        *BUTTON_ROW_BINDINGS,
    ]

    def __init__(self, report: str, title: str, subtitle: str, question: str, yes_label: str) -> None:
        super().__init__()
        self._report, self._title, self._subtitle = report, title, subtitle
        self._question, self._yes_label = question, yes_label

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card", classes="wide"):
            yield Label(self._title, id="modal-title")
            yield Label(self._subtitle, id="modal-subtitle")
            with VerticalScroll(id="modal-body"):
                yield Static(self._report, id="preview-text", markup=False)
            yield Label(Text(self._question), id="report-question")
            with Horizontal(id="modal-buttons"):
                yield Button(f"{self._yes_label} (y)", variant="primary", id="report-yes")
                yield Button("Back (n)", id="report-no")

    @on(Button.Pressed, "#report-yes")
    def action_yes(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#report-no")
    def action_no(self) -> None:
        self.dismiss(False)


class PreviewModal(ModalScreen[None]):
    """Read-only scrollable view of the manifest YAML."""

    BINDINGS = [Binding("escape,q,p", "close", "Close")]

    def __init__(self, text: str, title: str = "manifest preview", close_keys: str = "escape,q,p") -> None:
        super().__init__()
        if close_keys != "escape,q,p":
            self._bindings = self._bindings.copy()
            self._bindings.bind(close_keys, "close", "Close")
        self._text = text
        self._title = title

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card", classes="wide"):
            yield Label(self._title, id="modal-title")
            with VerticalScroll(id="modal-body"):
                # markup off: YAML / evidence JSON contains '[' which would
                # otherwise be parsed as console-markup tags.
                yield Static(self._text, id="preview-text", markup=False)

    def action_close(self) -> None:
        self.dismiss(None)

    def on_click(self, event: events.Click) -> None:
        # Clicking outside the card returns to the page (in addition to esc/q/p).
        if not self.query_one("#modal-card").region.contains(event.screen_x, event.screen_y):
            self.dismiss(None)
