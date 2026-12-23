"""The forms for one entry of the manifest: its config, credentials, upload overrides and targets.

A mixin, used with ManifestEditing.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from framework import api, patterns
from framework.tui.components.forms import env_name_from_ref
from framework.tui.modals import ConfirmModal, FormModal, TargetsModal
from framework.tui.words import FREQUENCY_CHOICES, frequency

APPROVALS = ("MANUAL", "SUBMISSION_WITH_PASSING_VALIDATORS", "SUBMISSION")
NO_REQUESTS = ("direct", "evidence", "refuse")
PIPELINE_NO_REQUESTS = ("evidence", "refuse")  # a pipeline file never goes direct
DELIVERIES = ("auto", "direct")


def _cell(value) -> str:
    """One target field as table text. An unset field reads as a dash rather than
    an empty cell, so a missing required value is visible at a glance."""
    if value is None or value == "":
        return "—"
    return str(value)


def _target_summary(target: dict) -> str:
    """A target on one line, for confirmations. Secrets are named, never valued —
    the manifest holds ${env:VAR} references, and printing them invites the habit
    of putting the credential itself there."""
    vals = {k: v for k, v in (target or {}).items() if k != "secrets"}
    return "  ".join(f"{k}={v}" for k, v in vals.items()) or "(empty)"


class EntryForm:
    @staticmethod
    def _config_spec(field: dict, current) -> dict:
        t = field.get("type")
        kind = "bool" if t == "boolean" else "int" if t == "integer" else "text"
        default = field.get("default")
        if kind == "bool":
            value = current if current is not None else bool(default)
        else:
            value = current
        return {
            "key": field["name"],
            "label": field["name"],
            "kind": kind,
            "value": value,
            "placeholder": "" if default is None else f"default: {default}",
            "required": field.get("required", False),
            "help": field.get("description") or "",
        }

    @staticmethod
    def _patterns_spec(field: dict, cfg: dict, m: dict, category: Optional[str]) -> dict:
        """A pattern list opens on the entry's own list, or on the category's, which it inherits until edited. A list
        read from a ${env:VAR} reference, its own or the one it inherits, shows read-only: its patterns are in .env."""
        name = field["name"]
        where = f"platforms.{category}"
        inherited = api.category_patterns(m, category, name)
        n = len(inherited)
        held = f"{n} pattern{'' if n == 1 else 's'}"
        own_ref = name in cfg and patterns.is_reference(cfg[name])
        ref = cfg[name] if own_ref else None if name in cfg else api.category_value(m, category, name)
        readonly = patterns.is_reference(ref)
        if readonly:
            var = patterns.reference(ref)
            value = ref.strip()
            note = (f"{'this entry reads' if own_ref else f'inherits {where}, which reads'} ${{env:{var}}}: read-only "
                    f"here; edit {var} in .env, comma-separated")
        elif name in cfg:
            value = patterns.to_lines(cfg[name])
            note = "this entry's own list"
            if inherited:
                note = f"{note}; replaces {where}'s {held}" if value else f"empty here: {where}'s {held} don't apply"
        elif inherited:
            value = patterns.to_lines([it.as_manifest() for it in inherited])
            note = f"inherits {where} ({held}) until edited here"
        else:
            value, note = "", ""
        return {
            "key": name,
            "label": name,
            "kind": "patterns",
            "value": value,
            "placeholder": "one per line: pattern  # reason",
            "required": field.get("required", False),
            "help": api.grammar_text(field.get("prefixes") or (), field.get("bare", True), field.get("globs", True)),
            "prefixes": tuple(field.get("prefixes") or ()),
            "bare": field.get("bare", True),
            "globs": field.get("globs", True),
            "note": note,
            "readonly": readonly,
        }

    def action_edit_entry(self) -> None:
        use, m = self._selected, self._manifest
        if not use or m is None:
            return
        d = self._descriptors().get(use)
        if d is None:
            self.notify("Unknown fetcher, so it can't be edited.", severity="warning")
            return
        # Every write below targets this exact entry, not the first with this fetcher.
        ekey = self._selected_entry_key()
        entry = next((e for k, e in self._keyed() if k == ekey), None) or self._entry(use)
        cfg = entry.get("config") or {}
        secs = entry.get("secrets") or {}
        category = d.get("category")
        config_specs = [self._patterns_spec(c, cfg, m, category) if c.get("type") == patterns.TYPE
                        else self._config_spec(c, cfg.get(c["name"])) for c in d.get("config", [])]
        lists = {c["name"] for c in d.get("config", []) if c.get("type") == patterns.TYPE}
        secret_specs = [
            {
                "key": s["name"], "label": s["name"], "kind": "secret",
                # Prefill with the current reference if set, else the fetcher's
                # suggested env var name (the documented default).
                "value": env_name_from_ref(secs.get(s["name"])) or (s.get("env") or ""),
                "placeholder": s.get("env") or "", "required": True, "help": "",
            }
            for s in d.get("secrets", []) if not s.get("per_target")
        ]
        paramify_specs, shown, opened = self._paramify_specs(d, entry)
        groups = {"config": config_specs, "secrets": secret_specs, "paramify": paramify_specs}

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            for k, v in (result.get("config") or {}).items():
                if k in lists:
                    api.set_pattern_list(m, use, k, patterns.parse(v)[0], category, entry_key=ekey)
                else:
                    api.set_fetcher_config(m, use, k, v, entry_key=ekey)
            for name, env in (result.get("secrets") or {}).items():
                api.set_secret(m, use, name, env, entry_key=ekey)
            self._set_entry_paramify(entry, result.get("paramify") or {}, shown, opened)
            self._autosave()
            self.rebuild()
            self.notify(f"Updated {use}.")

        # Entry level only. 104 of the 138 fanout fetchers declare no entry
        # config, so for those this form is nothing but secrets — indistinguishable
        # from the target editor failing to open unless it says where targets live.
        # Short enough to survive the card width — a subtitle that clips takes the
        # targets pointer with it, which is the half that answers "why is this
        # form only secrets?". The ENV-VAR rule is also on the secrets group label.
        # The env-var rule is said once, on the secrets group's label.
        subtitle = "Targets are edited with t." if d.get("supports_targets") else ""
        self.app.push_screen(
            FormModal(f"Edit {use}", groups, subtitle=subtitle),
            done,
        )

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

    def action_edit_targets(self) -> None:
        """Open the fanout targets of the selected fetcher as an editable table.

        A fanout fetcher runs once per target, so the targets are the run plan.
        The page only ever showed their count, and there was no way to change one
        — a typo meant removing the target and retyping every field.
        """
        use, m = self._selected, self._manifest
        if not use or m is None:
            return
        d = self._descriptors().get(use)
        if not d or not d.get("supports_targets"):
            self.notify("This fetcher does not support targets.", severity="warning")
            return
        key = self._selected_entry_key()  # the selected entry, not the first with this fetcher

        fields = [t["name"] for t in d.get("target_schema", [])]
        per_target_secrets = [s for s in d.get("secrets", []) if s.get("per_target")]

        def rows() -> List[List[str]]:
            out = []
            for t in (self._keyed_entry(key).get("targets") or []):
                row = [_cell(t.get(f)) for f in fields]
                if per_target_secrets:
                    wired = len(t.get("secrets") or {})
                    row.append(f"{wired}/{len(per_target_secrets)}" if wired else "—")
                out.append(row)
            return out

        columns = [*fields] + (["secrets"] if per_target_secrets else [])
        self.app.push_screen(
            TargetsModal(
                f"Targets — {use}",
                columns,
                rows,
                on_add=self.action_add_target,
                on_edit=lambda i: self._edit_target(use, i, key),
                on_remove=lambda i: self._remove_target_at(use, i, key),
                subtitle="the fetcher runs once per target",
            )
        )

    def _edit_target(self, use: str, index: int, key: Optional[str] = None) -> None:
        m = self._manifest
        d = self._descriptors().get(use) or {}
        targets = self._keyed_entry(key or use).get("targets") or []
        if m is None or not 0 <= index < len(targets):
            return
        current = targets[index]
        current_secrets = current.get("secrets") or {}
        value_specs = [
            self._config_spec(t, current.get(t["name"])) for t in d.get("target_schema", [])
        ]
        secret_specs = [
            {
                "key": s["name"], "label": s["name"], "kind": "secret",
                "value": env_name_from_ref(current_secrets.get(s["name"])) or (s.get("env") or ""),
                "placeholder": s.get("env") or "", "required": True, "help": "",
            }
            for s in d.get("secrets", []) if s.get("per_target")
        ]

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            api.set_target(
                m, use, index,
                result.get("values") or {},
                secret_env=(result.get("secrets") or None),
                entry_key=key,
            )
            self._autosave()
            self.rebuild()
            self.notify(f"Updated target {index} of {use}.")

        self.app.push_screen(
            FormModal(
                f"Edit target {index} — {use}",
                {"values": value_specs, "secrets": secret_specs},
                subtitle="its fields, and any secrets just for this target",
            ),
            done,
        )

    def _remove_target_at(self, use: str, index: int, key: Optional[str] = None) -> None:
        m = self._manifest
        if m is None:
            return
        summary = _target_summary((self._keyed_entry(key or use).get("targets") or [])[index])

        def done(ok: bool) -> None:
            if ok:
                api.remove_target(m, use, index, entry_key=key)
                self._autosave()
                self.rebuild()
                self.notify(f"Removed target {index} from {use}.")

        self.app.push_screen(ConfirmModal(f"Remove target {index} ({summary}) from '{use}'?"), done)

    def action_add_target(self) -> None:
        use, m = self._selected, self._manifest
        if not use or m is None:
            return
        d = self._descriptors().get(use)
        if not d or not d.get("supports_targets"):
            self.notify("This fetcher does not support targets.", severity="warning")
            return
        value_specs = [self._config_spec(t, None) for t in d.get("target_schema", [])]
        secret_specs = [
            {
                "key": s["name"], "label": s["name"], "kind": "secret", "value": "",
                "placeholder": s.get("env") or "", "required": True, "help": "",
            }
            for s in d.get("secrets", []) if s.get("per_target")
        ]
        groups = {"values": value_specs, "secrets": secret_specs}

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            values = result.get("values") or {}
            api.add_target(m, use, values, secret_env=(result.get("secrets") or None),
                           entry_key=self._selected_entry_key())
            self._autosave()
            self.rebuild()
            # api.validate() does not check required target fields, so warn here:
            # an empty/invalid required field would otherwise be dropped silently.
            missing = [
                t["name"]
                for t in d.get("target_schema", [])
                if t.get("required") and t.get("default") is None and t["name"] not in values
            ]
            if missing:
                self.notify(
                    f"Target added. Still required: {', '.join(missing)}.",
                    severity="warning",
                )
            else:
                self.notify(f"Added target to {use}.")

        self.app.push_screen(
            FormModal(f"Add target to {use}", groups, subtitle="its fields, and any secrets just for this target"),
            done,
        )
