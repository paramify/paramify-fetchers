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
[install guide](docs/install_guide.md#troubleshooting) covers the common errors.

To work on Azure or GCP fetchers, add `azure` or `gcp` to the extras.

## Before you open a pull request

Run the same checks that CI runs:

```bash
ruff check framework/
mypy framework/ tools/quality.py
python tools/quality.py check
pytest -q
```

Install the `tui` extra before you run mypy. Without textual, mypy cannot check
most of the terminal UI.

`tools/quality.py` keeps the framework from getting harder to change. New code
has limits for function complexity, class size and file size, and must not catch
`Exception`. Older code that is over a limit has its number in
`tools/quality_baseline.json` and must not go past it. When you improve that
code, run `python tools/quality.py update`. To show the effect of a refactor in
a pull request, paste the output of `python tools/quality.py compare origin/main`.

Keep a pull request under about 400 changed lines of Python in `framework/`
and `uploaders/`. `python tools/quality.py review origin/main` counts them, names
the files that need a line-by-line review, and lists the code that it did not
look at, for example fetchers. A refactor
that moves code can be larger: say in the description how you know that nothing
changed. Do not put a refactor and a feature in the same pull request.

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

When you refactor or fix a Datadog or Azure fetcher, show what the change does
to its evidence with `tools/evidence_diff.py`. It runs the fetcher at a base ref and in
your working tree against the same fake API, scenario by scenario, and prints
each change to the evidence, the exit code and the status file:

```bash
python tools/evidence_diff.py --base origin/main datadog/agent_hosts
```

A refactor should print `same evidence, same exit` for every run; a fix should
print only the changes it means to make. `NOT COUNTED` means a run didn't really
run (it crashed, took over 120 seconds, made a request the fake doesn't serve, or
the fetcher name is at neither ref), so it proves nothing. The tool exits 0 only
when every run is counted and unchanged. The Datadog and Azure fakes each list
their scenarios; `--scenario <name>` runs only the ones you name. The Azure fake
needs the `azure` extra (`pip install -e '.[azure]'`) and refuses to run without
it. Azure's `sandbox` scenario reads a real subscription; never paste its output
into a PR, since it can name real resources.

### Test shards and Python versions

On a pull request, CI runs the `test` job on Python 3.14 as three shards and
on Python 3.11 as two shards. On `main`, the job runs on all five Pythons, as
two shards each. The shards get about the same total run time. The run times
come from `tests/shard_durations.json`, which has the time of each test module
and of each test that takes 1 second or more.

Some test modules have the `shell_only` marker. These modules test bash
fetchers and jq filters, and they run no product Python. Only Python 3.14 runs
them, because a different Python version cannot change their result. The other
Python versions use `-m 'not shell_only'`. `tests/test_shell_only_marker.py`
makes sure that a marked module does not import or run framework, fetcher or
tool code. Do not add the marker to a module that imports product Python.

The two 3.14 shards on `main` record new run times. They upload them as the
`test-durations-*` artifacts. When the shard times are very different, refresh
the file from the latest run on `main`:

```bash
gh run download <run-id> -p 'test-durations-*' -D /tmp/durations
python tools/merge_shard_durations.py /tmp/durations/*/*.json > tests/shard_durations.json
```

A pull request that changes only Markdown files does not run these jobs. It runs
the tests that read the pages and the secrets scan (`.github/workflows/ci-docs.yml`).
The list of tests is `DOCS_TESTS` in `tools/ci_plan.py`. If your test reads a
Markdown file in the repository, add its file to that list. To run the list locally:

```bash
python tools/ci_plan.py --docs-tests | xargs pytest -q -n auto
```

To run one shard locally, for example the second of two, use the same
options as the `test` job in `.github/workflows/ci.yml`:

```bash
pytest -n auto --ignore-glob='tests/test_tui_*.py' \
  --ignore=tests/test_manifest_autosave.py --ignore=tests/test_target_editor.py \
  --shard 2/2 --shard-durations tests/shard_durations.json
```

## Adding a fetcher

- To write a fetcher from scratch, read
  [`docs/authoring_fetcher_guide.md`](docs/authoring_fetcher_guide.md).
  [`docs/fetcher_contract_guide.md`](docs/fetcher_contract_guide.md) checks a
  fetcher against the contract that every fetcher must meet.
- For a platform that has no fetchers yet, start from
  [`docs/platform_onboarding_guide.md`](docs/platform_onboarding_guide.md).
  Each platform also needs a page that shows a customer how to set it up:
  [`docs/platform_page_guide.md`](docs/platform_page_guide.md).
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
- **Write the changelog line in the pull request.** If a user can see the
  change, write one sentence under `## Changelog` in the description, for example
  `Fixed: Uploads retry after a timeout.` If not, write `None`. The release
  builds [`CHANGELOG.md`](CHANGELOG.md) from these lines, so do not edit that
  file. Changes to the public
  contract obey [`docs/versioning_guide.md`](docs/versioning_guide.md). The
  public contract is the `fetcher.yaml`, manifest and envelope schemas, and the
  `paramify` CLI.

## License

The project uses the [GNU General Public License v3.0](LICENSE). When you
contribute, you agree to license your contribution under the same license.
