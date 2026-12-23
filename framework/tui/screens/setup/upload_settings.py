"""Where output goes and how it is uploaded: for the whole manifest, and for one fetcher where it differs.
A mixin, used with ManifestEditing."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from textual import work

from framework import api
from framework.tui.modals import FormModal, PickerModal
from framework.tui.words import FREQUENCY_CHOICES, frequency

# The owner picker's "remove the owner" choice; no username can be empty.
_NO_OWNER = "\0none"

APPROVALS = ("MANUAL", "SUBMISSION_WITH_PASSING_VALIDATORS", "SUBMISSION")
NO_REQUESTS = ("direct", "evidence", "refuse")
PIPELINE_NO_REQUESTS = ("evidence", "refuse")  # a pipeline file never goes direct
DELIVERIES = ("auto", "direct")


class UploadSettings:
    def _commit_output_dir(self, value: str) -> None:
        if self._manifest is None or value == (self._run().get("output_dir") or ""):
            return  # blur fires on every focus change; only a real change commits
        api.set_output_dir(self._manifest, value)
        self._autosave()
        self.notify("Output dir updated.")
        self.rebuild()

    def _stack_label(self) -> str:
        block = self._run().get("paramify") or {}
        return str(block.get("stack_name") or block.get("stack") or "—")

    def action_pick_stack(self) -> None:
        """Choose the Paramify stack uploads go to.

        With a token the choice is a list read from the workspace (id and name
        stored). Without one there is nothing to list, so the value is typed and
        stored as the stack alone.
        """
        m = self._manifest
        if m is None:
            return
        # upload_readiness loads `.env` first, as list_stacks does: a token kept
        # only there must not drop the picker to typed, unchecked text.
        if api.upload_readiness(self.app.root_path)["token_present"]:
            self._pick_stack_online(m)
        else:
            self._type_stack(m)

    @work(thread=True, exclusive=True, group="stacks")
    def _pick_stack_online(self, m: dict) -> None:
        try:
            stacks = api.list_stacks(self.app.root_path)
        except Exception as exc:
            self.app.call_from_thread(self.notify, f"Couldn't list stacks: {exc}", severity="error")
            return
        self.app.call_from_thread(self._show_stack_picker, m, stacks)

    def _show_stack_picker(self, m: dict, stacks: List[dict]) -> None:
        names = {s["id"]: s["name"] for s in stacks}

        def done(choice: Optional[str]) -> None:
            if choice is None:
                return
            api.set_stack(m, choice, names.get(choice))
            self._autosave()
            self.notify("Stack updated.")
            self.rebuild()

        self.app.push_screen(
            PickerModal("Paramify stack", [(s["id"], f"{s['name']}  ({s['id']})") for s in stacks]),
            done,
        )

    def _type_stack(self, m: dict) -> None:
        current = (self._run().get("paramify") or {}).get("stack") or ""
        spec = {"key": "stack", "label": "stack", "kind": "text", "value": current,
                "placeholder": "stack id or name", "required": False,
                "help": "Without an API token it's saved as you type it."}

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            value = (result.get("stack") or {}).get("stack")
            if value and value != current:
                api.set_stack(m, value)
                self._autosave()
                self.notify("Stack updated.")
                self.rebuild()

        self.app.push_screen(
            FormModal("Paramify stack", {"stack": [spec]},
                      subtitle="Set a token to pick from the workspace's stacks."),
            done,
        )

    def action_pick_owner(self) -> None:
        """Choose whose channel uploads use when a stack has one channel per owner.

        With a token the choice is a list of the owners of the workspace's
        channels. Without one the username is typed and stored as given.
        """
        m = self._manifest
        if m is None:
            return
        if api.upload_readiness(self.app.root_path)["token_present"]:
            self._pick_owner_online(m)
        else:
            self._type_owner(m)

    @work(thread=True, exclusive=True, group="owners")
    def _pick_owner_online(self, m: dict) -> None:
        try:
            owners = api.list_channel_owners(self.app.root_path)
        except Exception as exc:
            self.app.call_from_thread(self.notify, f"Couldn't list channel owners: {exc}", severity="error")
            return
        self.app.call_from_thread(self._show_owner_picker, m, owners)

    def _set_owner(self, m: dict, owner: Optional[str]) -> None:
        api.set_owner(m, owner)
        self._autosave()
        self.notify("Owner updated." if owner else "Owner removed.")
        self.rebuild()

    def _show_owner_picker(self, m: dict, owners: List[dict]) -> None:
        def done(choice: Optional[str]) -> None:
            if choice is not None:
                self._set_owner(m, None if choice == _NO_OWNER else choice)

        options = [(o["owner"], f"{o['owner']}  ({o['sets']} evidence set{'s' if o['sets'] != 1 else ''})")
                   for o in owners]
        if (self._run().get("paramify") or {}).get("owner"):
            options.append((_NO_OWNER, "(no owner)"))
        self.app.push_screen(
            PickerModal("Paramify channel owner", options,
                        subtitle="Used only where a stack has one channel per owner."),
            done,
        )

    def _type_owner(self, m: dict) -> None:
        current = (self._run().get("paramify") or {}).get("owner") or ""
        spec = {"key": "owner", "label": "owner", "kind": "text", "value": current,
                "placeholder": "Paramify username", "required": False,
                "help": "Without an API token it's saved as you type it. Leave it blank to remove it."}

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            value = ((result.get("owner") or {}).get("owner") or "").strip()
            if value != current:
                self._set_owner(m, value or None)

        self.app.push_screen(
            FormModal("Paramify channel owner", {"owner": [spec]},
                      subtitle="Set a token to pick from the workspace's channel owners."),
            done,
        )

    def action_pick_schedule(self) -> None:
        """Choose how often the manifest runs. A time of day (run.schedule.at) is
        for scheduling, not frequency, so it isn't asked here; one already in the
        manifest is kept.

        Every evidence set's frequency follows it, unless an entry (e) or
        upload.yaml sets one. The next upload changes the sets that exist.
        """
        m = self._manifest
        if m is None:
            return
        current = self._run().get("schedule") or {}
        # Only a value the select offers can be shown (an older NOT_SET can't); unchanged, it stays.
        shown = current.get("every") if current.get("every") in dict(FREQUENCY_CHOICES) else None
        specs = [
            {"key": "every", "label": "every", "kind": "select", "value": shown,
             "options": [(words, value) for value, words in FREQUENCY_CHOICES], "placeholder": "no schedule",
             "required": False, "help": ""},
        ]

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            values = result.get("frequency") or {}
            every = values.get("every") or None
            if every == shown:
                return
            api.set_schedule(m, every, current.get("at") if every else None)
            self._autosave()
            self.notify(f"Evidence sets now expect a new artifact {frequency(every)}." if every
                        else "Frequency removed. Evidence sets keep each fetcher's own.")
            self.rebuild()

        self.app.push_screen(
            FormModal("How often does this manifest run?", {"frequency": specs},
                      subtitle="Evidence sets expect a new artifact this often."),
            done,
        )

    # -- one fetcher's own -------------------------------------------------- #

    def _paramify_specs(self, d: dict, entry: dict) -> tuple:
        """(form specs, keys shown, values they opened with) for the entry's upload overrides."""
        pf = entry.get("paramify") or {}
        pipeline = bool(d.get("pipeline"))
        no_requests = PIPELINE_NO_REQUESTS if pipeline else NO_REQUESTS
        paramify_specs = [
            {"key": "stack", "label": "stack", "kind": "text", "value": pf.get("stack"),
             "placeholder": "inherit", "required": False, "help": "Stack id or name. Blank uses the manifest's."},
            {"key": "owner", "label": "owner", "kind": "text", "value": pf.get("owner"),
             "placeholder": "inherit", "required": False,
             "help": "Paramify username, for a stack with one channel per owner. Blank uses the manifest's."},
            {"key": "approval", "label": "approval", "kind": "select", "value": pf.get("approval") if pf.get("approval") in APPROVALS else None,
             "options": [(v, v) for v in APPROVALS], "required": False,
             "help": ("MANUAL waits for someone to approve the batch."
                      if pipeline else "Blank uses the manifest's.")},
            {"key": "no_request", "label": "no_request", "kind": "select",
             "value": pf.get("no_request") if pf.get("no_request") in no_requests else None,
             "options": [(v, v) for v in no_requests], "required": False,
             "help": ("If the set has no artifact request: evidence (or blank) still sends a batch, refuse stops."
                      if pipeline else "Blank uses the manifest's.")},
            {"key": "delivery", "label": "delivery", "kind": "select", "value": pf.get("delivery") if pf.get("delivery") in DELIVERIES else None,
             "options": [(v, v) for v in DELIVERIES], "required": False, "help": "Blank uses the manifest's."},
            {"key": "frequency", "label": "frequency", "kind": "select",
             "value": pf.get("frequency") if pf.get("frequency") in dict(FREQUENCY_CHOICES) else None,
             "options": [(words, value) for value, words in FREQUENCY_CHOICES], "required": False,
             "help": self._schedule_words()},
        ]
        if pipeline:
            # A pipeline file always goes in a batch, so `delivery` does not apply (and
            # no_request offers no `direct`). The save leaves a key the form hides alone.
            paramify_specs = [s for s in paramify_specs if s["key"] != "delivery"]
        shown = [s["key"] for s in paramify_specs]
        opened = {s["key"]: s["value"] for s in paramify_specs}
        return paramify_specs, shown, opened

    def edit_upload(self) -> None:
        """The upload settings of the selected entry, which override the manifest's."""
        entry = self._keyed_entry(self._selected_entry_key())
        specs, shown, opened = self._paramify_specs(self._descriptors()[self._selected], entry)

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            self._set_entry_paramify(entry, result.get("paramify") or {}, shown, opened)
            self._autosave()
            self.rebuild()

        self.app.push_screen(FormModal("Upload settings", {"paramify": specs}, subtitle=f"For {self._selected} only."),
                             done)

    def _schedule_words(self) -> str:
        every = (self._run().get("schedule") or {}).get("every")
        return f"Blank follows the schedule ({frequency(every)})." if every else "Blank uses the fetcher's default."

    def _set_entry_paramify(self, entry: dict, values: dict, shown: Sequence[str],
                            opened: Optional[Dict[str, Any]] = None) -> None:
        """Write the entry's `paramify` block from the form; a blank field removes its key.

        Only the keys the form `shown` are touched: one it hid keeps its value.
        A field still at the value it `opened` with is left alone too, so a value
        the form can't show (an older frequency NOT_SET) isn't removed unasked.
        """
        block = dict(entry.get("paramify") or {})
        for key in shown:
            if opened is not None and key in opened and (values.get(key) or None) == (opened[key] or None):
                continue
            if values.get(key):
                block[key] = values[key]
            else:
                block.pop(key, None)
        if block.get("stack") != (entry.get("paramify") or {}).get("stack"):
            block.pop("stack_name", None)  # a name belongs to the id it was stored with
        if block:
            entry["paramify"] = block
        else:
            entry.pop("paramify", None)
