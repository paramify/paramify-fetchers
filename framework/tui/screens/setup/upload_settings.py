"""The settings of the whole manifest: where output goes, and how it is uploaded. A mixin, used with
ManifestEditing."""

from __future__ import annotations

from typing import List, Optional

from textual import work

from framework import api
from framework.tui.modals import FormModal, PickerModal
from framework.tui.words import FREQUENCY_CHOICES, frequency

# The owner picker's "remove the owner" choice; no username can be empty.
_NO_OWNER = "\0none"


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
