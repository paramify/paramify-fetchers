# Validator chart Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a validator-over-time chart beside the fetcher chart, and publish both charts to a `charts` branch so they stay current.

**Architecture:** `tools/generate_chart.py` walks first-parent history once and builds two series pairs. One renderer draws both charts. The workflow writes the SVGs to an unprotected `charts` branch. The README loads them from `raw.githubusercontent.com`.

**Tech Stack:** Python 3.11+ stdlib only, GitHub Actions, pytest.

**Spec:** `docs/superpowers/specs/2026-12-21-validator-chart-design.md`

## Global Constraints

- The generator stays stdlib-only. The workflow has no install step.
- A validator is exactly `validators/<service>/<key>.yaml`, where `<service>` does not start with `_` and is not `common`.
- Chart file names: `coverage-over-time.svg`, `coverage-over-time-dark.svg`, `validators-over-time.svg`, `validators-over-time-dark.svg`.
- Raw URL base: `https://raw.githubusercontent.com/paramify/paramify-fetchers/charts/`.
- Nothing in the workflow pushes to `main`.

## Review Focus

- A commit with no validators yet (before 2026-09-03): the validator series starts at the first commit with a count above 0, not at 0.
- `validators/_cases/<key>.yaml`, `validators/_template/x.yaml` and `validators/common/collection_succeeded.yaml` are not counted.
- Nested files such as `validators/aws/sub/x.yaml`, and `.yml` or non-YAML files, are not counted.
- Run twice with no new commits: byte-identical output, so the workflow commits nothing.
- First workflow run when the `charts` branch does not exist: the workflow creates it.

---

### Task 1: Generator draws the validator chart

**Files:**
- Modify: `tools/generate_chart.py`
- Modify: `.gitignore` (add `build/charts/`)
- Create: `tests/test_generate_chart.py`

**Interfaces:**
- Produces: `validator_category(path: str) -> str | None`; the CLI option `--out-dir PATH` (default `build/charts`); the four files named in Global Constraints.

- [ ] **Step 1: Write the failing tests.** Load the module with `importlib.util.spec_from_file_location` from `tools/generate_chart.py`.

```python
def test_validator_category_counts_service_yaml(gc):
    assert gc.validator_category("validators/aws/alb_encryption_in_transit.yaml") == "aws"

@pytest.mark.parametrize("path", [
    "validators/_cases/aws_x.yaml", "validators/_template/x.yaml",
    "validators/common/collection_succeeded.yaml", "validators/aws/sub/x.yaml",
    "validators/aws/x.yml", "validators/aws/README.md", "validators/x.yaml",
])
def test_validator_category_skips(gc, path):
    assert gc.validator_category(path) is None

def test_fetcher_category_unchanged(gc):
    assert gc.fetcher_category("fetchers/aws/iam_roles/fetcher.yaml") == "aws"
    assert gc.fetcher_category("fetchers/_lib/x/fetcher.yaml") is None

def test_trim_leading_zeros(gc):
    d = datetime.date
    pts = [(d(2026, 6, 1), 0), (d(2026, 9, 3), 2), (d(2026, 9, 4), 12)]
    assert gc.trim_leading_zeros(pts) == pts[1:]

def test_render_is_deterministic(gc):
    # Two identical render() calls on a tiny series give identical strings,
    # and the validator labels appear in the output.
```

- [ ] **Step 2: Run them and see them fail.** `pytest tests/test_generate_chart.py -q`. Expected: AttributeError for `validator_category`.

- [ ] **Step 3: Implement the generator changes.**
  - `validator_category(path)`: same shape as `fetcher_category`.
  - `walk_history` runs `git ls-tree -r --name-only <sha> -- fetchers/ validators/` once per commit and returns `(day, fetchers Counter, validators Counter)`.
  - `as_of(branch, fallback, tree)` takes the tree path (`fetchers/` or `validators/`).
  - `trim_leading_zeros(points: Series) -> Series` drops the points before the first count above 0.
  - `render()` takes a `labels` argument: the title, the two units, the alt-text nouns, and the "since … · +N" text. Fetcher output must stay identical except for these arguments. Validators use `"VALIDATOR COVERAGE OVER TIME"`, the units `validators` and `services`, and the same theme colours (`fetchers` key for the top line).
  - `main()` writes all four files into `--out-dir` and prints one summary line per chart.

- [ ] **Step 4: Run the tests and a real run.** `pytest tests/test_generate_chart.py -q` passes. `python tools/generate_chart.py` writes four files to `build/charts/`. A second run gives `shasum` output identical to the first. Open the validator SVG and check that the headline reads the current validator and service counts.

- [ ] **Step 5: Lint and commit.** `ruff check tools/generate_chart.py tests/test_generate_chart.py`, then commit.

### Task 2: Workflow publishes to the charts branch

**Files:**
- Modify: `.github/workflows/coverage-chart.yml`

- [ ] **Step 1: Change the triggers.** `paths`: `fetchers/**/fetcher.yaml`, `validators/**`, `tools/generate_chart.py`, `.github/workflows/coverage-chart.yml`. Keep `workflow_dispatch`, the concurrency group and the permissions.
- [ ] **Step 2: Change the steps.** Generate with `--out-dir "$RUNNER_TEMP/charts"`. Then:
  - If `origin/charts` exists, run `git worktree add` on it. If not, create an orphan `charts` worktree with a short `README.md` that says the branch is written by the workflow.
  - Copy the four SVGs into the worktree.
  - Commit only if `git status --porcelain` is not empty.
  - Run `git push origin charts`.
- [ ] **Step 3: Check the workflow.** Run `actionlint` if it is installed. Otherwise, check the YAML with `python -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" .github/workflows/coverage-chart.yml`. Dry-run the shell part locally against a scratch bare remote, so that both the "branch missing" and "branch exists, no change" paths run.
- [ ] **Step 4: Commit.**

### Task 3: README and cleanup

**Files:**
- Modify: `README.md`
- Modify: `.gitattributes` (remove the two `docs/coverage-over-time*` lines)
- Delete: `docs/coverage-over-time.svg`, `docs/coverage-over-time-dark.svg`

- [ ] **Step 1: Edit the README.** Replace the `BEGIN/END:fetcher-chart` block with two centred `<picture>` elements: the fetcher chart, then the validator chart. Both use the raw URL base. Remove the `python tools/generate_chart.py` line and the two marker comments. Write the alt text in plain English, for example "Validator coverage over time: validator and service counts, generated from this repo's git history".
- [ ] **Step 2: Check nothing else links to the deleted files.** `git grep -n "coverage-over-time"`. The only results should be the README raw URLs, the generator and the workflow.
- [ ] **Step 3: Update the stale references.** Update the generator docstring and the workflow comments that describe "commits the result" to `main`.
- [ ] **Step 4: Commit.**
