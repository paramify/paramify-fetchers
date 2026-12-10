# Contributing

Thank you for your help. Most contributions start in one of three places:

- **Ask for a platform or fetcher.** Post in
  [Fetcher requests](https://github.com/paramify/paramify-fetchers/discussions/categories/fetcher-requests),
  or upvote a request that is already there. Upvotes decide what we build next.
- **Report a bug.** [Open an issue](https://github.com/paramify/paramify-fetchers/issues/new/choose).
  For a security problem, use the process in [`SECURITY.md`](SECURITY.md) instead.
- **Send a fix or a new fetcher** as a pull request. The rest of this page is
  about pull requests.

## Set up

```bash
git clone https://github.com/paramify/paramify-fetchers.git
cd paramify-fetchers
python3 -m venv .venv && source .venv/bin/activate   # Python 3.11 or later
pip install -e '.[dev,tui]'
```

If `python3` is older than 3.11, use a versioned command such as `python3.12`, or let uv
supply Python: `uv venv --seed --python 3.12 && uv pip install -e '.[dev,tui]'`. The
README's [Install](README.md#install) section covers the common errors under
Troubleshooting.

To work on Azure or GCP fetchers, add `azure` or `gcp` to the extras.

## Before you open a pull request

Run the same checks that CI runs:

```bash
ruff check framework/
mypy framework/
pytest -q
```

The `pytest` run includes the contract tests. These tests compare every
`fetcher.yaml` and category file with the schema. CI also runs
[gitleaks](https://github.com/gitleaks/gitleaks) on the history, so a committed
secret makes the build fail.

### TUI and CLI regression checks

CI's `tui` job runs the terminal UI's tests on the lowest and latest textual 8.
They include SVG snapshots of every screen, which need the `snapshots` extra.
CI compares the snapshots on the latest textual only, because a textual minor
release can render differently. The extra holds pytest below 9, so give it its
own venv:

```bash
pip install -e '.[dev,tui,snapshots]'
pytest tests/test_tui_*.py tests/test_manifest_autosave.py tests/test_target_editor.py
```

After you change the UI on purpose, refresh the snapshots and review the new
SVGs in `tests/__snapshots__/` before you commit them:

```bash
pytest tests/test_tui_snapshots.py --snapshot-update
```

A mismatch writes `snapshot_report.html`, which shows the old and new screen
side by side. In CI, download it from the job's `snapshot-report-*` artifact.

The smoke job compares `paramify run`, `validate`, `upload --dry-run`,
`manifest set-stack` and `set-owner` on `examples/demo.yaml` with
`tests/goldens/cli/`. After an intended output
change, run `python tools/cli_goldens.py --update`.

### Test shards

On a pull request, CI runs the `test` job on Python 3.11 and 3.14 only. Each
Python runs as three shards. On `main`, the job runs on all five Pythons and
does not use shards. The `tui` job always runs each textual row as three
shards. The shards of a job get about the same total run time. The run times
come from the files in `tests/shard_durations/`: `test.json` for the `test`
job and `tui-1.json` to `tui-3.json` for the `tui` job. Each file has the time
of each test module and of each test that is much slower than the rest of its
module.

On `main`, the 3.14 `test` job and the latest `tui` shards record new run times
and upload them as `durations-*` artifacts. When the shard times are very
different, refresh the files from the latest run on `main`:

```bash
gh run download <run-id> -p 'durations-*' -D /tmp/durations
rm tests/shard_durations/*.json
cp /tmp/durations/*/*.json tests/shard_durations/
```

To run one shard locally, for example the second of three, use the same
options as the `test` job in `.github/workflows/ci.yml`:

```bash
pytest -n auto --ignore-glob='tests/test_tui_*.py' \
  --ignore=tests/test_manifest_autosave.py --ignore=tests/test_target_editor.py \
  --shard 2/3 --shard-durations tests/shard_durations
```

## Adding a fetcher

- To write a fetcher from scratch, read
  [`docs/authoring_fetcher_guide.md`](docs/authoring_fetcher_guide.md).
  [`docs/fetcher_contract_guide.md`](docs/fetcher_contract_guide.md) checks a
  fetcher against the contract that every fetcher must meet.
- For a platform that has no fetchers yet, start from
  [`docs/platform_onboarding_guide.md`](docs/platform_onboarding_guide.md).
- Some tools already produce findings, for example a vulnerability scan or a
  CSPM export. For these tools, write an issue-report fetcher:
  [`docs/issue_report_fetchers_guide.md`](docs/issue_report_fetchers_guide.md).
- If you use Claude Code, the `create-fetcher` and `onboard-platform` skills in
  [`.claude/skills/`](.claude/skills/) do the same steps with you.

## Ground rules

- **Fetchers are read-only.** A fetcher reads from the platform and writes
  evidence to disk. It never changes the system that it reads from. It never
  calls Paramify, because uploads are the job of the uploader.
- **No real data in the repo.** Tests, fixtures, examples and pull request
  descriptions use synthetic data. Never commit credentials, real evidence,
  account IDs or tenant names.
- **Keep each change small.** A pull request with one fetcher or one fix is the
  easiest to review.
- **Update the changelog.** If a user can see the change, add a line under
  `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md). Changes to the public
  contract obey [`docs/versioning_guide.md`](docs/versioning_guide.md). The
  public contract is the `fetcher.yaml`, manifest and envelope schemas, and the
  `paramify` CLI.

## License

The project uses the [GNU General Public License v3.0](LICENSE). When you
contribute, you agree to license your contribution under the same license.
