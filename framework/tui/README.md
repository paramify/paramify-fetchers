# The terminal UI

Rules for a change in this directory. They keep each part small enough to read
and to test on its own.

| Part | What it does | What it must not do |
|---|---|---|
| `app.py` | Holds the shared state (repo root, open manifest) and changes screens | Draw a page |
| `screens/` | One page or screen per file: layout, keys, workers | Hold rules about manifests, runs or uploads |
| `modals.py` | Dialogs that ask for something and return the answer | Save anything |
| `render.py` | Turns data into styled text. Plain functions, no widgets | Read files, call the network |
| `components/` | Widgets and mixins that more than one page uses | Know about one page |

1. The TUI gets its data from `framework.api`, the same as the CLI. A rule that
   the CLI also needs goes there.
2. Put a decision in a plain function that takes data and returns data. Then a
   test can call it without starting the app.
3. A page that reads `self.app` starts from `UsesFetcherApp`, so mypy knows what
   the app has.
4. Slow work goes in a `@work(thread=True)` worker. It sends its result back in
   a message.
5. Name the exceptions you expect. `except Exception` hides real mistakes, and
   `tools/quality.py` counts it.
6. A refactor pull request moves code and changes no snapshot. A feature goes in
   its own pull request.

## What needs a careful review

A person reads each change to uploads, manifest writes, credentials and running
fetchers. For wording and layout, the snapshot difference is enough.
`python tools/quality.py review origin/main` lists the files to read in a branch.
