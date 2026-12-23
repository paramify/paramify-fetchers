"""Reading and saving the open manifest: what every page that edits it shares.

A mixin for a widget that keeps `_selected` (a fetcher name), `_selected_key` (its entry key, `x#1`) and
`_key_use` ({entry key: fetcher name}), and has rebuild(). Every edit goes through framework.api, then
_autosave() and rebuild().
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

import yaml

from framework import api
from framework.contract import ManifestEntry
from framework.runner.manifest_loader import entry_keys
from framework.tui.modals import ConfirmModal, PreviewModal


class ManifestEditing:
    @property
    def _manifest(self) -> Optional[dict]:
        return getattr(self.app, "manifest", None)

    def _run(self) -> dict:
        return (self._manifest or {}).get("run") or {}

    def _entries(self) -> List[dict]:
        return self._run().get("fetchers") or []

    def _entry(self, use: str) -> dict:
        return next((e for e in self._entries() if e.get("use") == use), {})

    def _selected_entry_key(self) -> Optional[str]:
        """The selected row's entry key (`x`, `x#1`), so a write reaches that entry, not the first."""
        use = self._selected
        if use is None:
            return None
        return self._selected_key if self._key_use.get(self._selected_key or "") == use else use

    def _keyed_entry(self, key: Optional[str]) -> dict:
        return next((e for k, e in self._keyed() if k == key), {})

    def _descriptors(self) -> Dict[str, dict]:
        cat = getattr(self.app, "catalog_data", None)
        out: Dict[str, dict] = {}
        if cat:
            for c in cat["categories"]:
                for f in c["fetchers"]:
                    out[f["name"]] = f
        return out

    def _keyed(self) -> List[tuple]:
        entries = self._entries()
        return list(zip(entry_keys([ManifestEntry(use=str(e.get("use", "?"))) for e in entries]), entries))

    def _autosave(self) -> None:
        """Write the manifest through after a mutation.

        Edits used to live in memory until 's', so quitting — or a crash, or
        simply not knowing the key — discarded them with nothing on screen to say
        the file and the view had diverged. Saving on every mutation removes the
        divergence instead of trying to surface it.

        A save that cannot happen keeps the change in memory and says so: a
        manifest the schema refuses or a path that will not take a write is worth
        reporting, but not worth throwing away the edit that triggered it. 's'
        retries once the cause is fixed.
        """
        m = self._manifest
        if m is None:
            return
        try:
            api.dump_manifest(m, self.app.manifest_path, self.app.root_path)
        except Exception as exc:  # noqa: BLE001 — every failure keeps the edit
            self.notify(
                f"Change not saved: {exc}. Fix it, then press s.",
                severity="error",
                timeout=12,
            )

    def action_save(self) -> None:
        m = self._manifest
        if m is None:
            return
        try:
            api.dump_manifest(m, self.app.manifest_path, self.app.root_path)
        except ValueError as exc:
            self.notify(f"Couldn't save: {exc}", severity="error", timeout=12)
            return
        except Exception as exc:
            self.notify(f"Save failed: {exc}", severity="error", timeout=12)
            return
        self.notify(f"Saved {self.app.manifest_path}.")

    def action_preview(self) -> None:
        if self._manifest is None:
            return
        text = yaml.safe_dump(self._manifest, sort_keys=False, default_flow_style=False)
        self.app.push_screen(PreviewModal(text, title=str(self.app.manifest_path)))

    def action_preset_sheet(self) -> None:
        use = self._selected
        if not use or self._manifest is None:
            return
        if not (self._descriptors().get(use) or {}).get("pipeline"):
            self.notify(f"{use} isn't a pipeline fetcher.")
            return
        run = self._manifest.get("run") or {}
        out = run.get("output_dir")
        try:
            sheet = api.preset_sheet(self.app.root_path, use, Path(out) if out else None)
        except (KeyError, ValueError) as exc:
            self.notify(str(exc), severity="warning")
            return
        self.app.push_screen(PreviewModal(api.render_preset_sheet(sheet), title=f"preset: {use}",
                                          close_keys="escape,q,P"))

    def action_remove_entry(self) -> None:
        use, m = self._selected, self._manifest
        if not use or m is None:
            return
        # Only the selected entry; another entry of the same fetcher stays.
        key = self._selected_entry_key()

        def done(ok: bool) -> None:
            if ok:
                api.remove_entry(m, use, entry_key=key)
                self._selected = None
                self._autosave()
                self.rebuild()
                self.notify(f"Removed {use}.")

        self.app.push_screen(ConfirmModal(f"Remove '{use}' from the manifest?"), done)
