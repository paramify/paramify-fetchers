# Validator chart and a charts branch

Short design. Approved 2026-12-21.

## Intent

The README shows how fetcher coverage grows over time, but not validators.
Add a validator chart that matches the fetcher chart, so a reader sees both.

The fetcher chart is stuck at 2026-12-07. The `coverage-chart.yml` workflow
pushes the new SVGs to `main`, and the `protect-main` ruleset rejects the push
(required status check `ci-ok`). A second chart made the same way stays stuck
too, so this change also changes where the charts go.

## Goals

- A validator chart in the same style as the fetcher chart: the validator
  total as the headline, then one step panel of the validator count. Light and
  dark files. (Changed 2026-12-21 after review of the first draft: no services
  panel or services total for now.)
- Both charts stay current with no person in the loop.
- Remove the README line about `python tools/generate_chart.py`.

## Non-goals

- The Supported services layout. That is a separate change.
- New chart styles. The validator chart reuses the fetcher chart's renderer.

## Approaches

1. **Charts branch (picked).** The workflow pushes the SVGs to an unprotected
   `charts` branch. The README loads them from `raw.githubusercontent.com`.
   No commit goes to `main`, so the ruleset does not apply.
2. **Bot pull request.** Keeps the files on `main`. A pull request opened with
   `GITHUB_TOKEN` does not trigger CI, so `ci-ok` never reports and the pull
   request cannot merge. It needs a personal token or a GitHub App.
3. **Ruleset bypass.** Lets a bot push to `main` without CI, which defeats the
   rule.

## Design

- `tools/generate_chart.py` walks first-parent history once. At each commit it
  counts fetchers (as before) and validators: files that match exactly
  `validators/<service>/<key>.yaml`, where `<service>` does not start with `_`
  and is not `common`. Services with validators are the distinct `<service>`
  directories.
- The validator chart starts at the first commit that has a validator. Its
  right edge is the last commit that touched `validators/`, so the output is a
  pure function of the history.
- New option `--out-dir`. The default is `build/charts/` (ignored by git), so a
  local run does not change tracked files.
- Output names: `coverage-over-time[-dark].svg` (unchanged) and
  `validators-over-time[-dark].svg`.
- The workflow runs on a push to `main` that changes a `fetcher.yaml`, a file
  under `validators/`, the generator, or the workflow. It writes the charts
  into the `charts` branch and commits only when a file changed. If the branch
  does not exist, it creates an orphan branch.
- The README points both `<picture>` elements at
  `https://raw.githubusercontent.com/paramify/paramify-fetchers/charts/<file>`.
- Remove `docs/coverage-over-time*.svg` from `main` and their
  `.gitattributes` lines.

## Left to the builder

- Exact headline text and the alt text for the validator chart.
- Unit tests for the path classifiers.
