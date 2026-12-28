#!/usr/bin/env python3
"""Generate the README's two coverage charts from the repo's git history.

* `coverage-over-time.svg` — fetcher and service counts over time.
* `validators-over-time.svg` — validator counts, and the services that have at
  least one validator, over time.

Every number is live data: each merged fetcher or validator moves them, so a
hand-drawn chart is stale the day after it is drawn. We generate them from the
repo's own git history instead (the same "generate the rot-prone parts" pattern
as tools/gen_ksi_coverage.py). .github/workflows/coverage-chart.yml re-runs this
when a fetcher or validator lands and commits the SVGs to the `charts` branch,
which the README loads them from. They are not committed to `main`: its ruleset
needs a CI check that a bot push cannot have.

Walks first-parent history — `main` when the clone has it, else whatever is
checked out — and, at each commit, counts:

* **fetchers** — directories matching exactly `fetchers/<category>/<name>/fetcher.yaml`
  (`logos` and any `_`-prefixed path component excluded);
* **validators** — files matching exactly `validators/<category>/<key>.yaml`
  (`common` and any `_`-prefixed category excluded: `_cases` holds proof cases,
  `_template` the template, and `common` the shared collection check);
* **services** — for each chart, the distinct categories holding at least one of
  those. Adding Oracle Cloud bumps this by one; adding another AWS fetcher
  does not.

`demo` is sample data rather than a supported service, so it is excluded from
the fetcher counts — that keeps the chart in step with the README's
supported-services logos, which omit it too. `--include-demo` counts it.

    python tools/generate_chart.py                 # writes into build/charts/
    python tools/generate_chart.py --out-dir DIR

Stdlib only, on purpose: this runs in CI on every fetcher merge, and the SVG is
emitted by hand with string templating rather than pulling a plotting stack into
a workflow that otherwise installs nothing.

Two files are written, light and dark, because GitHub serves README images
through its camo proxy, which strips the context an in-SVG
`@media (prefers-color-scheme: dark)` block needs — a dark-inked chart would
simply vanish on the dark theme. Every fill and stroke is set explicitly and the
dark file carries its own background, so neither depends on a viewer default.
The README picks between them with a <picture> element, the same way the service
logos do.
"""

from __future__ import annotations

import argparse
import datetime as dt
import math
import subprocess
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = REPO_ROOT / "build" / "charts"

# Two selected themes rather than one flipped automatically: the dark steps are
# chosen for the dark surface, and every colour below is written into the file.
# Each surface is GitHub's own page background for that theme, so the chart sits
# in the README rather than floating in a box. One accent: fetchers wear the
# Paramify brand blue, services plain ink.
LIGHT = {
    "surface": "#ffffff",
    "ink": "#1f2328",
    "secondary": "#59636e",
    "muted": "#8c959f",
    "grid": "#eef0f2",
    "axis": "#d1d9e0",
    "fetchers": "#2270ff",
    "services": "#1f2328",
}
DARK = {
    "surface": "#0d1117",
    "ink": "#f0f6fc",
    "secondary": "#9198a1",
    "muted": "#6e7681",
    "grid": "#1b2129",
    "axis": "#30363d",
    "fetchers": "#4d8bff",
    "services": "#c9d1d9",
}

FONT = "system-ui,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif"
Series = list[tuple[dt.date, int]]


# --- history ---------------------------------------------------------------


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(REPO_ROOT), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ).stdout


def ref() -> str:
    """`main` when it exists (CI checks it out), else whatever is checked out."""
    try:
        git("rev-parse", "--verify", "--quiet", "main^{commit}")
        return "main"
    except subprocess.CalledProcessError:
        return "HEAD"


def fetcher_category(path: str) -> str | None:
    """The category of `fetchers/<category>/<name>/fetcher.yaml`, else None."""
    parts = path.split("/")
    if len(parts) != 4 or parts[0] != "fetchers" or parts[3] != "fetcher.yaml":
        return None
    if parts[1] == "logos" or any(p.startswith("_") for p in parts):
        return None
    return parts[1]


def validator_category(path: str) -> str | None:
    """The category of `validators/<category>/<key>.yaml`, else None."""
    parts = path.split("/")
    if len(parts) != 3 or parts[0] != "validators" or not parts[2].endswith(".yaml"):
        return None
    if parts[1] == "common" or parts[1].startswith("_"):
        return None
    return parts[1]


History = list[tuple[dt.date, Counter[str], Counter[str]]]


def walk_history(branch: str) -> History:
    """(commit date, fetchers per category, validators per category) per
    first-parent commit, oldest first."""
    raw = git("rev-list", "--first-parent", "--format=%cI", branch).splitlines()
    commits = [
        (raw[i].split()[1], dt.date.fromisoformat(raw[i + 1][:10]))
        for i in range(0, len(raw) - 1, 2)
        if raw[i].startswith("commit ")
    ]
    commits.reverse()

    history: History = []
    for sha, day in commits:
        paths = git("ls-tree", "-r", "--name-only", sha, "--", "fetchers/", "validators/").splitlines()
        history.append(
            (
                day,
                Counter(c for c in map(fetcher_category, paths) if c),
                Counter(c for c in map(validator_category, paths) if c),
            )
        )
    return history


def as_of(branch: str, fallback: dt.date, tree: str) -> dt.date:
    """Right edge of the x axis: the last commit that touched the counted tree.

    Deliberately not "today" and not "the last commit": pinning it to the
    counted tree keeps the output a pure function of the data, so re-running the
    generator after an unrelated commit produces a byte-identical file and the
    workflow has nothing to commit. `git log` prints nothing if no commit ever
    touched the tree, hence the fallback.
    """
    stamp = git("log", "-1", "--first-parent", "--format=%cI", branch, "--", tree).strip()
    return dt.date.fromisoformat(stamp[:10]) if stamp else fallback


def trim_leading_zeros(points: Series) -> Series:
    """Drop the points before the first non-zero count, so a chart starts on the
    day its subject first appeared rather than on the repo's first commit."""
    for i, (_, count) in enumerate(points):
        if count:
            return points[i:]
    return []


def change_points(series: Series) -> Series:
    """Collapse a per-commit series to the days the count actually moves."""
    by_day: dict[dt.date, int] = {}
    for day, count in series:
        by_day[day] = count
    points: Series = []
    for day in sorted(by_day):
        if not points or points[-1][1] != by_day[day]:
            points.append((day, by_day[day]))
    return points


# --- svg --------------------------------------------------------------------


def num(value: float) -> str:
    return f"{value:.2f}".rstrip("0").rstrip(".")


def text_el(
    x: float,
    y: float,
    s: str,
    *,
    fill: str,
    size: float = 11,
    weight: int = 400,
    anchor: str = "start",
    spacing: str | None = None,
) -> str:
    tracking = f' letter-spacing="{spacing}"' if spacing else ""
    return (
        f'<text x="{num(x)}" y="{num(y)}" font-family="{FONT}" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{tracking}>{s}</text>'
    )


def headline_el(x: float, y: float, theme: dict[str, str], totals: list[tuple[int, str, str]]) -> str:
    """The current totals as big numerals, each keyed by a dot in its line's colour.

    One <text> with tspans, so each group flows after the last at whatever width
    the viewer's system font gives the numerals — nothing here guesses glyph widths.
    """
    parts = []
    for i, (value, unit, color) in enumerate(totals):
        gap = ' dx="36"' if i else ""
        parts.append(
            f'<tspan{gap} font-size="44" font-weight="600" fill="{theme["ink"]}" '
            f'letter-spacing="-0.02em">{value}</tspan>'
            f'<tspan dx="10" font-size="11" fill="{color}">●</tspan>'
            f'<tspan dx="5" font-size="13" fill="{theme["secondary"]}">{unit}</tspan>'
        )
    return f'<text x="{num(x)}" y="{num(y)}" font-family="{FONT}">{"".join(parts)}</text>'


def nice_axis(peak: int) -> tuple[int, int]:
    """(axis max, tick step) on clean numbers, at most four intervals."""
    for step in (1, 2, 5, 10, 20, 25, 50, 100, 200, 500):
        top = int(math.ceil(peak / step) * step)
        if top / step <= 4:
            return max(top, step), step
    return peak, peak


def month_ticks(first: dt.date, last: dt.date, max_ticks: int = 8) -> list[dt.date]:
    months: list[dt.date] = []
    year, month = (first.year, first.month) if first.day == 1 else (
        (first.year + 1, 1) if first.month == 12 else (first.year, first.month + 1)
    )
    while dt.date(year, month, 1) <= last:
        months.append(dt.date(year, month, 1))
        year, month = (year + 1, 1) if month == 12 else (year, month + 1)
    return months[:: max(1, math.ceil(len(months) / max_ticks))]


def step_path(
    points: Series,
    x: Callable[[dt.date], float],
    y: Callable[[float], float],
    x_end: float,
) -> str:
    """Stairs, not a smoothed line: the count holds flat between merges."""
    d = [f"M{num(x(points[0][0]))},{num(y(points[0][1]))}"]
    previous = points[0][1]
    for day, count in points[1:]:
        d.append(f"L{num(x(day))},{num(y(previous))}")
        d.append(f"L{num(x(day))},{num(y(count))}")
        previous = count
    d.append(f"L{num(x_end)},{num(y(previous))}")
    return " ".join(d)


def panel(
    out: list[str],
    theme: dict[str, str],
    *,
    box: tuple[float, float, float, float],
    x: Callable[[dt.date], float],
    last: dt.date,
    points: Series,
    color: str,
    shade: bool,
) -> None:
    """One plot area: dashed gridlines, y ticks in the gutter, the step line, an end dot."""
    left, top, right, bottom = box
    axis_max, step = nice_axis(max(count for _, count in points))

    def y(count: float) -> float:
        return bottom - count / axis_max * (bottom - top)

    for value in range(0, axis_max + 1, step):
        gy = y(value)
        dash = "" if value == 0 else ' stroke-dasharray="2 3"'
        stroke = theme["axis"] if value == 0 else theme["grid"]
        out.append(
            f'<line x1="{num(left)}" y1="{num(gy)}" x2="{num(right)}" y2="{num(gy)}" '
            f'stroke="{stroke}" stroke-width="1"{dash}/>'
        )
        out.append(text_el(left - 8, gy + 4, str(value), fill=theme["muted"], size=10, anchor="end"))

    line = step_path(points, x, y, x(last))
    if shade:
        out.append(
            f'<path d="{line} L{num(x(last))},{num(y(0))} L{num(x(points[0][0]))},{num(y(0))} Z" '
            f'fill="{color}" fill-opacity="0.07" stroke="none"/>'
        )
    out.append(
        f'<path d="{line}" fill="none" stroke="{color}" stroke-width="2" '
        f'stroke-linejoin="round" stroke-linecap="round"/>'
    )
    out.append(f'<circle cx="{num(x(last))}" cy="{num(y(points[-1][1]))}" r="3.5" fill="{color}"/>')


@dataclass(frozen=True)
class ChartLabels:
    """The words that differ between the two charts."""

    title: str  # small heading above the totals
    unit: str  # plural noun for the top panel, e.g. "fetchers"
    file: str  # output name without extension; the dark file adds "-dark"
    tree: str  # the tree whose last change pins the right edge
    services: bool = True  # draw the services panel and total


FETCHER_LABELS = ChartLabels("COVERAGE OVER TIME", "fetchers", "coverage-over-time", "fetchers/")
VALIDATOR_LABELS = ChartLabels(
    "VALIDATOR COVERAGE OVER TIME",
    "validators",
    "validators-over-time",
    "validators/",
    services=False,
)


def render(
    theme: dict[str, str],
    counts: Series,
    services: Series | None,
    last: dt.date,
    labels: ChartLabels = FETCHER_LABELS,
) -> str:
    """The current totals as a headline, then stacked panels sharing one time axis.

    Small multiples rather than one plot with two y scales: 181 against 14 on a
    single pair of axes would invent a relationship between them that the data
    does not have. Month hairlines run through both panels, and the month labels
    sit once, under the lower one. With no `services` series the chart has one
    taller panel and shows only the count.
    """
    width, height = 880, (432 if services else 324)
    left, right = 48, width - 24
    first = counts[0][0]
    span = max(1, (last - first).days)
    unit = labels.unit
    if services:
        alt = (
            f"{unit[:-1].capitalize()} and service counts over time. {unit.capitalize()} rise "
            f"from {counts[0][1]} to {counts[-1][1]}, and services from {services[0][1]} to "
            f"{services[-1][1]}, between {first:%B %Y} and {last:%B %Y}."
        )
    else:
        alt = (
            f"{unit[:-1].capitalize()} count over time. {unit.capitalize()} rise from "
            f"{counts[0][1]} to {counts[-1][1]} between {first:%B %Y} and {last:%B %Y}."
        )

    def x(day: dt.date) -> float:
        return left + (day - first).days / span * (right - left)

    gained = f"since {first:%B %Y} · +{counts[-1][1] - counts[0][1]} {unit}"
    totals = [(counts[-1][1], unit, theme["fetchers"])]
    if services:
        gained += f", +{services[-1][1] - services[0][1]} services"
        totals.append((services[-1][1], "services", theme["services"]))
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{alt}">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="{theme["surface"]}"/>',
        text_el(24, 22, labels.title, fill=theme["muted"], weight=600, spacing="0.08em"),
        headline_el(24, 72, theme, totals),
        text_el(right, 72, gained, fill=theme["muted"], size=12, anchor="end"),
    ]

    if services:
        panels = [
            (counts, theme["fetchers"], 108, 236, True),
            (services, theme["services"], 268, 384, False),
        ]
    else:
        panels = [(counts, theme["fetchers"], 108, 276, True)]
    top, bottom = panels[0][2], panels[-1][3]
    ticks = month_ticks(first, last)
    for tick in ticks:
        tx = x(tick)
        out.append(
            f'<line x1="{num(tx)}" y1="{top}" x2="{num(tx)}" y2="{bottom}" '
            f'stroke="{theme["grid"]}" stroke-width="1"/>'
        )
        if tx + 40 <= right:
            label = f"{tick:%b %Y}" if tick.month == 1 or tick == ticks[0] else f"{tick:%b}"
            out.append(text_el(tx + 4, bottom + 20, label, fill=theme["muted"]))

    for points, color, panel_top, panel_bottom, shade in panels:
        panel(
            out,
            theme,
            box=(left, panel_top, right, panel_bottom),
            x=x,
            last=last,
            points=points,
            color=color,
            shade=shade,
        )
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + "\n".join(out) + "\n</svg>\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--include-demo",
        action="store_true",
        help="count the demo category in the fetcher totals (excluded by default)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="where to write the SVGs (default: build/charts)",
    )
    args = parser.parse_args()

    branch = ref()
    history = walk_history(branch)
    if not history:
        print("no first-parent history to walk — nothing written.")
        return 1

    skip: set[str] = set() if args.include_demo else {"demo"}
    charts = []
    for labels, column, drop in ((FETCHER_LABELS, 1, skip), (VALIDATOR_LABELS, 2, set())):
        per_commit = [
            (row[0], Counter({c: n for c, n in row[column].items() if c not in drop}))
            for row in history
        ]
        counts = trim_leading_zeros(
            change_points([(day, sum(cats.values())) for day, cats in per_commit])
        )
        if not counts:
            print(f"no {labels.unit} in the history — {labels.file} not written.")
            continue
        services = None
        if labels.services:
            # A category counts only while it holds one item, so services and
            # counts turn non-zero on the same commit and both start there.
            services = trim_leading_zeros(
                change_points([(day, len(+cats)) for day, cats in per_commit])
            )
        charts.append((labels, counts, services, as_of(branch, history[-1][0], labels.tree)))

    args.out_dir.mkdir(parents=True, exist_ok=True)
    for labels, counts, services, last in charts:
        for theme, suffix in ((LIGHT, ""), (DARK, "-dark")):
            path = args.out_dir / f"{labels.file}{suffix}.svg"
            path.write_text(render(theme, counts, services, last, labels), encoding="utf-8")
        print(
            f"{labels.file}.svg + {labels.file}-dark.svg written to {args.out_dir}: "
            f"{counts[-1][1]} {labels.unit}{f', {services[-1][1]} services' if services else ''} "
            f"as of {last.isoformat()} "
            f"({len(history)} commits walked)."
        )
    return 0 if charts else 1


if __name__ == "__main__":
    raise SystemExit(main())
