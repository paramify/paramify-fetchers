# Tick what applies

**Goal:** Adding AWS ticks the fetchers that have something to read in the account, not all 100, and says why for the rest.

**How:** A fetcher.yaml may name the discovery types it reads (`applies_to`). `api.check_tool` runs the tool's
discovery fetcher into a temporary folder and compares. No `applies_to` means the fetcher reads the account itself
(IAM, CloudTrail, whether GuardDuty is on): it always applies, since "off" is a finding, not "nothing here".

| Result | When | Ticked |
|---|---|---|
| in use | any of its types was found | yes |
| couldn't check | none found, and one was denied or failed | yes, marked |
| nothing here | every type was read, all empty or not enabled | no, still listed |
| always | no `applies_to` | yes |

Not ticked for the user, whatever the result: scan reports, inventories and fetchers with a required setting. They
need an answer first, so ticking them would stop the run.

## Tasks

- [x] `applies_to` in the schema, contract, loader, descriptor and the AWS fetchers; test: every name is a type the
  category's discovery lists. Add client VPN and transit gateway to AWS discovery.
- [x] `framework/in_use.py`: `verdicts(documents, fetchers)`, no I/O. `api.check_tool`; CLI `paramify applies`.
- [x] Set up: "Check what you use in AWS" at the top of "What to collect". Asks for a login when the tool has none
  yet. A tool with nothing ticked gets the ones that apply ticked; otherwise a line offers to add them. Never unticks.
- [x] Docs, tests, screenshots at 130x38 and 90x24.

## Review focus

- Expired login: says so and how to fix it, ticks nothing.
- Denied in one region, empty in the others: "couldn't check", not "nothing here".
- The user ticks, leaves the page or opens another manifest while the check runs.
- Two profiles: used in either means in use.
