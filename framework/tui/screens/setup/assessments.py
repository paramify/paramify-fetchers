"""Choosing the Paramify assessment a scan report goes to. A mixin, used with ManifestEditing."""

from __future__ import annotations

from typing import List, Optional

from textual import work

from framework import api
from framework.issue_reports import CLOSE_AFTER_RUN, CLOSE_NEVER
from framework.tui.modals import PickerModal


class AssessmentPicker:
    def action_pick_assessment(self) -> None:
        """Point the selected issue-report entry at a Paramify assessment.

        The TUI equivalent of `paramify assessments select`, and the same reason
        the program picker exists: the manifest needs an assessment UUID, and
        nobody should be typing one. Filtered to the assessment type the fetcher
        declares, so a CSPM report is never offered a vulnerability assessment.

        This is the one manifest action that needs the network, so a workspace
        that cannot be reached reports why instead of opening an empty picker.
        """
        use, m = self._selected, self._manifest
        if not use or m is None:
            return
        assessment_type = (self._descriptors()[use].get("issue_report") or {}).get("assessment_type")
        self.notify("Loading assessments…")
        # The entry as it is now: the user may move on while the list loads.
        self._assessments_worker(use, assessment_type, self._selected_entry_key(), m)

    @work(thread=True, exclusive=True, group="assessments")
    def _assessments_worker(self, use: str, assessment_type: Optional[str], key: Optional[str], m: dict) -> None:
        # Off the UI thread: listing assessments is a network call, and a slow or
        # unreachable workspace froze the whole app while it ran.
        try:
            assessments = api.list_assessments(assessment_type)
        except (RuntimeError, ValueError) as exc:
            self.app.call_from_thread(
                self.notify, f"Couldn't list assessments: {exc}", severity="error", timeout=12
            )
            return
        self.app.call_from_thread(self._show_assessment_picker, use, assessment_type, assessments, key, m)

    def _show_assessment_picker(
        self, use: str, assessment_type: Optional[str], assessments: List[dict], key: Optional[str], m: dict
    ) -> None:
        if m is not self._manifest or key not in dict(self._keyed()):
            return  # another manifest is open now, or the entry is gone
        if not assessments:
            scope = f" of type {assessment_type}" if assessment_type else ""
            self.notify(f"No assessments{scope} in this workspace.", severity="warning")
            return

        by_id = {a["id"]: a for a in assessments}
        options = []
        for a in assessments:
            bits = [b for b in (a.get("frequency"), a.get("mechanism_name")) if b]
            note = f"  ({', '.join(bits)})" if bits else ""
            options.append((a["id"], f"{api.assessment_display_name(a)}{note}"))

        def done(chosen_id: Optional[str]) -> None:
            if chosen_id is None:
                return
            chosen = by_id[chosen_id]
            api.set_assessment(m, use, chosen, entry_key=key)
            self._autosave()
            self.rebuild()
            # Asked right after the assessment because it is a fact about how
            # that assessment's cycles are filled, and the uploader will not
            # guess it. Escape keeps the assessment and leaves the policy as it was.
            self._pick_close_cycle(use, api.assessment_display_name(chosen), key)

        self.app.push_screen(
            PickerModal(
                f"Assessment for {use}",
                options,
                subtitle=f"{assessment_type or 'any type'} — the scan report is sent to this assessment's pipeline",
            ),
            done,
        )

    def _pick_close_cycle(self, use: str, assessment_label: str, key: Optional[str]) -> None:
        m = self._manifest
        if m is None:
            return
        options = [
            (CLOSE_AFTER_RUN, "After each run: one report per cycle"),
            (CLOSE_NEVER, "By hand: several reports per cycle (C under Scan reports on the Paramify tab)"),
        ]

        def done(policy: Optional[str]) -> None:
            if policy is None:
                self.notify(f"{use} → {assessment_label}")
                return
            api.set_close_cycle(m, use, policy, key)
            self._autosave()
            self.rebuild()
            how = "closes after each run" if policy == CLOSE_AFTER_RUN else "closes by hand"
            self.notify(f"{use} → {assessment_label}; its cycle {how}.")

        self.app.push_screen(
            PickerModal(
                f"How is {assessment_label}'s cycle closed?",
                options,
                subtitle="Closing a cycle auto-closes every open issue it never saw.",
            ),
            done,
        )
