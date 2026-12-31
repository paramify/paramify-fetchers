<!--
Thank you for the pull request. Fill in each section. Delete a section that does not apply.
Use synthetic data only: no credentials, real evidence, account IDs or tenant names.
-->

## What and why

<!--
What changes, and the problem that it solves. Name each fetcher with its new version,
for example `aws_shield_dos_protection` 0.3.0. Link the issue, discussion or Linear ticket.
-->

## Changelog

<!--
One sentence for the people who use the tool: what they get, or what they must do.
Start with Breaking, Added, Changed, Deprecated, Removed, Fixed or Security. For example:
    Added: Four Harbor fetchers record image scans, robot accounts, projects and audit logs.
Use one line for each change. Write "None" if users cannot see the change.
The release builds CHANGELOG.md from these lines, so do not edit that file.
-->

## Changes to the evidence

<!--
Show the keys that this PR adds, changes or removes, with a short synthetic sample.
Tell readers if a key moves or changes type, or if a value can now be `null`.
Write "None" if the evidence does not change.
-->

## Breaking changes

<!--
Write "None", or tell users what to do before they upgrade. A change is breaking if it:
- needs a new permission, role or scope
- moves, renames or removes an evidence key, a setting or a CLI option
- changes a default value
Each breaking change also needs a "Breaking:" line under Changelog above, and a
`breaking` row in releases/unreleased.yaml.
-->

## How I tested it

<!--
Give the commands that you ran and their results. For example:
- `pytest -q`, `ruff check framework/`, `mypy framework/`
- `tools/evidence_diff.py --base origin/main <category>/<fetcher>` (Datadog and Azure)
- a live run against a test account: the exit code and the status (do not paste real output)
- `tools/cli_goldens.py --update` or `--snapshot-update`, if the CLI or TUI output changed on purpose
Tell reviewers what you did not test, and why.
-->

## Notes for reviewers

<!--
Where to start, which part is the most difficult, and what you are not sure about.
If this PR depends on another PR, give its number and the merge order.
-->

## Checklist

- [ ] The fetcher only reads. It does not change the platform and it does not call Paramify.
- [ ] The tests, fixtures and this description use synthetic data only.
- [ ] The fetcher version in `fetcher.yaml` is higher, if the evidence or the settings changed.
- [ ] The Changelog section above has one sentence for each change that users can see, or "None".
- [ ] The fetcher README and the docs agree with the change.
- [ ] The KSI mapping is correct, if the PR adds a fetcher or changes what the evidence shows.
