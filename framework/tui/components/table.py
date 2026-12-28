"""The DataTable every page uses: Textual's, showing str cells as plain text and
redrawn once its columns are sized.

Textual parses a str cell or heading as console markup. Cells hold names, values
and error text from manifests, workspaces and fetchers, where a "[" is just a
"[", so each str goes in as a Text. A cell that wants styling passes a Text.

Textual widens an auto-width column on idle, after a row posted from a worker
may already have been painted at the old width. Its cell cache is keyed on a
counter that the widening does not bump, so that row kept the old width — the
scripts plan's fetcher column read "demo_he" for "demo_hello" — until a hover
or a resize happened to invalidate it. Dropping the render caches once the
widths are known costs one repaint per batch of new rows.
"""

from __future__ import annotations

from typing import Any, Iterable

from rich.text import Text
from textual.widgets import DataTable as _DataTable
from textual.widgets.data_table import ColumnKey, RowKey


def _literal(value: Any) -> Any:
    # Rows are one line high: like Textual, size the column to a str's first line, not its longest.
    return Text(value.partition("\n")[0]) if isinstance(value, str) else value


class DataTable(_DataTable):
    # add_columns, add_rows and update_cell_at go through these three.
    def add_column(self, label: Any, **kwargs: Any) -> ColumnKey:
        return super().add_column(_literal(label), **kwargs)

    def add_row(self, *cells: Any, **kwargs: Any) -> RowKey:
        return super().add_row(*map(_literal, cells), **kwargs)

    def update_cell(self, row_key: RowKey | str, column_key: ColumnKey | str, value: Any, **kwargs: Any) -> None:
        super().update_cell(row_key, column_key, _literal(value), **kwargs)

    # Private textual hook: tests/test_tui_table.py fails if a textual release renames it.
    def _update_dimensions(self, new_rows: Iterable[RowKey]) -> None:
        super()._update_dimensions(new_rows)
        self.notify_style_update()
