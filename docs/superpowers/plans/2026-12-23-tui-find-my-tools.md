# Find my tools: plan

**Goal:** With a Paramify API key, "Add a tool" opens with the client's own tools already ticked.

**Spec:** `docs/superpowers/specs/2026-12-23-tui-setup-by-tool-design.md` (project 2)

## Decisions

- The names a tool goes by are in its category file (`known_as`, `not_known_as` in `fetchers/_categories/<name>.yaml`). A category without `known_as` goes by its `display_name`; `known_as: []` never matches.
- A name matches as a whole word or phrase, without case. One component can match two tools: "Amazon EKS" is AWS and Kubernetes on EKS.
- One read: `GET /elements`, components only. Processes, plans, policies, agreements and the client's own system are not tools.
- The key is saved to `.env` as `PARAMIFY_UPLOAD_API_TOKEN`, the one uploads need later. The lookup is read-only.
- When a key is already there, the lookup starts when the list opens. The list works while it runs and when it fails.
- A result ticks tools once. It never ticks again something the user unticked.

## Tasks

- [x] `framework/workspace_tools.py`: `match(names, categories) -> Matches(found, unmatched)`; `known_as` in the schema, contract, loader and catalog. Test with real component names.
- [x] `api.find_tools(root, base_url=None)`; `paramify tools [--json]`.
- [x] `AddToolModal`: the lookup, the key form, found tools first with the component names, "No fetchers yet".
- [x] Match the stage sandbox's component names (read with pfy). The full lookup with a live token is not tried yet.
