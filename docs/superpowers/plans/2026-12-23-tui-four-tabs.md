# Results and Paramify tabs

**Goal:** Four tabs, one way of moving about, and no letter key that has to be learned.

- **Results** (3): a strip with Evidence and Validators.
- **Paramify** (4): its strip (By fetcher, By capability) gains Scan reports, which was the Pipelines tab.
- `[` and `]` change the view on both. One mixin, `components/views.py`, replaces Paramify's own copy.
- Evidence is the grouped list Set up and Run use: runs on the left by age, files on the right by tool.
- On Paramify, enter opens the list of actions. Every letter key still works and is listed under `?`.

The pages' own work (sync plans, uploads, validator tests, pipeline jobs) doesn't change.

## Tasks

- [x] `components/views.py`; Paramify on it; Scan reports as its third view.
- [x] `screens/results.py`; Evidence rewritten on `RowList`; `words.ago` moved from the welcome screen.
- [x] Workspace with four tabs; links and texts that name a tab.
- [x] Tests, snapshots, screenshots at 90x24.
