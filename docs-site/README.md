# The documentation site

This folder builds the documentation site from the Markdown and the `fetcher.yaml` files of the repo. You do not write pages here. To change a page, change its file in the repo.

## Build it on your computer

```bash
pip install -e . -r docs-site/requirements.txt
python docs-site/build.py
python -m http.server -d docs-site/site
```

Then open <http://localhost:8000>. The build fails if a link or an anchor does not resolve.

## Change what is on the site

| To | Change |
|---|---|
| Keep a page, a folder or a platform off the site | `exclude.txt` |
| Change the menu | [`docs/README.md`](../docs/README.md). The menu is made from its sections |
| Change the home page | `home.md.tmpl`. The logos come from the table in [`README.md`](../README.md) |
| Change the page of each fetcher | `fetcher_pages.py` |
| Change the "What changed" page and the page of each release | `release_pages.py` |
| Change the colors and fonts | `assets/site.css` |
| Change the features and extensions | `mkdocs.base.yml` |

A new page in `docs/` goes on the site when it merges. The build lists the pages that are on the site but not in the menu.

A fetcher page shows a full example of the evidence only when its `sample.json` has `"reviewed": true`. See [Evidence samples](../docs/evidence_samples.md).

## How it works

1. `build.py` copies the pages to `content/`. It points each link at the site, or at GitHub for a file that is not on the site.
2. `convert.py` changes the Markdown where GitHub and the site generator differ.
3. [Zensical](https://zensical.org) makes the site from `content/`. Its version is fixed in `requirements.txt`, because it is new and changes quickly. When you update it, compare the files in `overrides/partials/` with its own.
4. `check.py` checks each link, anchor and description.

[`docs-site.yml`](../.github/workflows/docs-site.yml) builds the site for each pull request that changes this folder, and publishes it from `main`.

The fonts are under the [SIL Open Font License](assets/fonts/LICENSE.txt).
