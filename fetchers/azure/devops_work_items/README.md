# Azure DevOps work items

`azure_devops_work_items` reads an organization's change and security work
items: their state history, approval, linked TFVC changesets and, with
`code_review_states` set, their moves through a code review state. The settings
are described in [`fetcher.yaml`](fetcher.yaml).

The evidence set's instructions give one short line per summary field. This page
holds the detail behind those lines.

## Approval

Each change item's approval is judged by its **route**:
- `approval_source`, for open items and items finished on or after
  `approval_field_from`;
- `approval_before_field`, for items finished before it. An item's finish is
  its closed date, else its resolved date, else when it entered its current
  state.

A route counts these approvals:
- `states_and_comments`: a move into an `approval_states` state, or a comment
  matching `approval_pattern`, as `approval_mentions` reads it;
- `field`: a filled `approval_field`;
- `both`: either, whichever came first.

The **approval in effect** is the earliest approval the route counts that
hasn't been withdrawn since:
- A state or comment approval is withdrawn by a move back to a state before the
  approval states, in the type's workflow order, or by a move to a state, or
  with a reason, naming Rejected.
- A field approval is withdrawn by clearing the field. A change of person
  restarts it, from the last update that set it to the person it names now.

The field shows whom it names, not who filled it in. Anyone with edit rights can
type a name into it, so the approval records who made the update (`set_by`), and
`change_items_approval_field_set_by_someone_else` lists the items where that
wasn't the named person. That list is empty when no approval in effect comes
from the field.

Items that `approval_before_field: exclude` leaves out
(`change_items_left_out_of_approval`) have no approval read and are in no
approval figure, `emergency_items_approval_late` included.

## Finished items and the approved percentage

- A finished item is in a Completed state. A Removed (cancelled) item isn't
  finished.
- `finished_change_items_needing_approval` leaves out open items, which may still
  be waiting on their approval, and **refused** items, whose state or reason
  names Rejected or whose state is named Removed.
- An item whose approval was withdrawn and not given again counts in the
  percentage's denominator only.
- `finished_change_items_without_approval` covers every change type and includes
  refused items, so it doesn't line up with the percentage, which counts only
  `approval_types` and leaves refused items out.

## Linked changesets

With `changeset_inclusions` empty, every linked changeset is in scope, and one
that can't be read fails the run.

With it set:
- A linked changeset is in scope if a file it changed, or renamed from, is under
  an included path.
- One that changed nothing there is listed under `results.excluded` as
  `not_included`.
- One the identity can't read is listed as `not_readable`, with a detail saying
  why. It may be in a sub-folder the identity can't read.
- If a changeset is refused, every included path is read again after the
  changeset reads (`results.changeset_inclusion_recheck`). A path that no longer
  reads fails the run, and no evidence is written.

Three lists compare an item's in-scope linked changesets with its approval:
`change_items_changed_before_approval`, `emergency_items_approved_after_change`
and `change_items_approved_by_change_author`. They cover only the items
`change_items_linked_changes_checked` counts: approved items whose in-scope
linked changes are all TFVC changesets that were read, with a known approval
time.
- An item linked to a Git commit or pull request isn't covered, since those
  aren't read.
- An item whose linked changesets were all left out of scope has nothing to
  check and isn't counted.
- A `not_readable` changeset isn't covered either. Its items are listed in
  `change_items_with_unreadable_changesets` (`unreadable_linked_changesets` on
  the item).
- Each of the three lists is null if any approved item with in-scope linked
  changes isn't covered.

## Code review

`code_review_states` names the states that count as code review, such as
"Code Review". Empty, as by default, judges nothing: no item gets a
`code_review` record, and the code review fields read null.

A **judged item** is one of `code_review_types` (every type when it's empty)
linked to an in-scope changeset. Each records:
- `entered`: whether it ever entered a review state. The creation revision
  counts, so an item created in a review state entered it.
- `in_review`: whether it's in one now. That isn't a failure.
- `exits`: each move out of a review state into a state that isn't one. Each
  records who made it, when, `forward`, `by_change_author` and
  `by_service_account`.

### Forward moves

A move out of review is a review only if it goes **forward**: to a state later
in the item type's workflow order than the state it left. A move back is no
one's review, whoever makes it. So an author who sends their own item back to
Active is not its reviewer, and the person who later moves it on is.

The order is the one the fetcher uses for approvals: by state category
(Proposed, InProgress, Resolved, Completed, Removed), then, within a category,
in the order Azure DevOps lists the type's states. Two states in the same
category, such as "Code Review" and "Testing", are ordered only
by that list. Check `forward` on the first run's moves to confirm that the order
matches the workflow.

If either state has no place in the order (a state the type no longer defines,
or one of no known category), the move's direction is unknown. Such a move is
read fail-closed: it never counts as a review or in `code_review_items_moved_out`,
and it lists the item in `code_review_items_reviewer_unknown`.

### The reviewer

Whoever makes a forward move is the item's reviewer. The reviewer is compared
with the author and checker-in of **every** changeset the item links, on any
branch, including ones outside `changeset_inclusions`. With `code_review_states`
set, a `not_included` changeset keeps its `author` and `checked_in_by` under
`results.excluded`, so the evidence shows the match. People are matched by
login.

Each judged item lands in at most one list:
- `code_review_items_reviewed_by_change_author`: at least one forward move was
  made by a changeset author.
- `code_review_items_reviewer_unknown`: otherwise, a forward move's reviewer
  can't be judged because the mover has no login (such as
  Microsoft.TeamFoundation.System) or a linked changeset's authors couldn't be
  read; or a move out of review has an unknown direction.

Both lists are null only when `code_review_history_collected` isn't true. One
unknown item no longer makes the author list unknown for every other item.

### Not reviewed

`code_review_items_not_reviewed` lists each judged item that isn't in a review
state now and was never moved forward out of one:
- it never entered a review state;
- it entered one but was only ever sent back, and then moved on some other way;
- or its only moves out of review have an unknown direction. These are read
  fail-closed: as unknown, not as a review, so the item is listed here and in
  `code_review_items_reviewer_unknown`.

An item in review now isn't listed, whatever its history.

### Service accounts

`code_review_items_moved_by_service_account` lists items moved forward out of
review by an identity that isn't a person. It's evidence only: no validator
reads it, and the item is still judged by its mover like any other. The kind
comes from the subject descriptor Azure DevOps gives the mover in the item's
update (`revisedBy.descriptor`):

| Prefix | Identity | Service account |
| -- | -- | -- |
| `svc.` | Build service (the organization's or a project's) | yes |
| `s2s.`, `acs.` | The system, such as Microsoft.TeamFoundation.System | yes |
| `aadsp.` | Entra service principal or managed identity | yes |
| `aad.`, `msa.`, `bnd.`, `imp.` | A person | no |

Display names aren't used, since anyone can be named "Build Service". An update
without a descriptor, or with one of another kind, leaves the move's
`by_service_account` null, and the list is null if any forward move's is.

### Validators

Three registry validators read these lists, each with one precondition so that
an empty population can't pass:
- `azure_devops_changes_went_through_code_review`:
  `code_review_items_not_reviewed` is empty: every item is in review now or was
  moved forward out of review.
- `azure_devops_code_review_not_by_change_author`:
  `code_review_items_reviewed_by_change_author` is empty.
- `azure_devops_code_review_reviewer_known`:
  `code_review_items_reviewer_unknown` is empty.

## Security work

An item is security work if it has a configured tag, is of a `security_types`
type, or is under a `security_area_paths` or `security_iteration_paths` path. An
open item with no state change for more than `security_stale_days` days is
stale, counted from its creation if it never moved.

## States a type no longer defines

After a process change, an item can be in a state its type doesn't define now.
It's listed in `work_item_states_undefined`, its state category is unknown, and
it counts as neither open nor finished.
