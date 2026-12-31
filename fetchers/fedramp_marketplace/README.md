# Collect compliance evidence from the FedRAMP Marketplace

These fetchers read the public data of the FedRAMP Marketplace. They show if the cloud services that you depend on still have their FedRAMP certification. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to the FedRAMP Marketplace.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the package IDs](#test-the-package-ids) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the key](#change-the-key)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Are the vendors on my list still certified? | `fedramp_marketplace_vendor_certification_status` | `EVD-FEDRAMP-VENDOR-CERTIFICATION` | SCR-MIT, SCR-MON |
| Are the FedRAMP systems in our Paramify workspace still certified? | `fedramp_marketplace_workspace_vendor_certification_status` | `EVD-FEDRAMP-WORKSPACE-VENDOR-CERTIFICATION` | SCR-MIT, SCR-MON |
| Which products match a name? | `fedramp_marketplace_service_filter` | `EVD-FEDRAMP-SERVICE-FILTER` | SCR-MIT, SCR-MON |

> **Caution:** `fedramp_marketplace_service_filter` does not work at this time. Each run stops with `Marketplace.feed() missing 1 required positional argument`. Use one of the other two.

For each vendor, the evidence gives the certification state, class, impact level, last status change, and a link to the marketplace page. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **Choose where the list of vendors comes from:**
  - **Your own list.** Best for a first run. You need the package ID of each vendor, but no key.
  - **Your Paramify workspace.** Best if your vendors are already in Paramify as FedRAMP systems. You need a Paramify API key.
- **Network access** from the computer that runs the fetchers to `raw.githubusercontent.com`, port 443. FedRAMP publishes its data there. For the workspace fetcher, also to `app.paramify.com`.

## Create access

**For your own list,** you need no account or key. The data is public.

**For your Paramify workspace,** make an API key:

1. In Paramify, open **Settings** → **API Keys** and create a key. If you are not a Paramify administrator, send this section to the person who is.
2. Give it only the permission **View Elements**. The fetcher reads the list of elements, and does not change anything.
3. Copy the key immediately, because Paramify does not show it again. Share it through a password manager, not by email or chat.
4. Save it as `PARAMIFY_API_TOKEN` in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

## Test the package IDs

Find each vendor in the [FedRAMP Marketplace](https://www.fedramp.gov/marketplace/products/) and open its page. The package ID is the last part of the address. For example, it is `FR2131856836` in `fedramp.gov/marketplace/products/FR2131856836/`. Make sure that the page is for the product and the impact level that you use. One company can have many.

These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `is not 'Vendor Name=PACKAGE_ID'` | The list has a typing error. Write a name, `=`, then the ID. |
| `HTTP 401: the Paramify API token was rejected` | The Paramify key is wrong or was deleted. |
| `HTTP 403: the token cannot read elements` | The key does not have the permission View Elements. |
| `The workspace has no elements of subtype` | Your workspace has no FedRAMP systems. Use your own list. |
| `raw.githubusercontent.com` with `failed` | The computer cannot get to GitHub. Ask your network team to allow it. |

A vendor that is not certified does not fail the run. Read `certification_state` in the evidence, or use the validators, to find it.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `fedramp`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. For your own list, press `e`. In **vendors**, enter a name and an ID for each vendor, with commas between them: `Okta=FR2131856836, AWS GovCloud=F1603047866`. Press `ctrl+s` to save.
5. Press `2`, then `ctrl+r` to run.

**With commands**

Your own list:

```bash
paramify manifest new public     # skip this if you have the manifest
paramify manifest add fedramp_marketplace_vendor_certification_status -f public
paramify manifest set-config fedramp_marketplace_vendor_certification_status vendors="Okta=FR2131856836, AWS GovCloud=F1603047866" -f public
paramify run manifests/public.yaml
```

Your Paramify workspace:

```bash
paramify manifest add fedramp_marketplace_workspace_vendor_certification_status -f public
paramify manifest set-secret fedramp_marketplace_workspace_vendor_certification_status api_token PARAMIFY_API_TOKEN -f public
paramify run manifests/public.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **Names in the workspace.** The workspace fetcher finds each system by its name. The best name has the package ID in it, for example `Paramify Cloud (FR2428769635XL)`. A company name alone, such as `Salesforce`, does not match. You can also set **package_id_overrides**: `Element Name=PACKAGE_ID`.
- **Which elements it reads.** The default is FedRAMP systems only. To include other services, set **element_subtypes** to `COM_FEDRAMP_SYSTEM, COM_SAAS`.
- **Certification validators.** There is a strict one (certified only) and one that also accepts In Process and Ready. A new fetcher uses both. Keep only one. See [Choose the validators](../../docs/run_manifest_guide.md#choose-the-validators-each-fetcher-tracks).
- **Not in the data.** FedRAMP does not publish corrective action plans, so the evidence cannot show them.

For the meaning of each state, and how names are matched, see [the details](DETAILS.md).

## Change the key

Only the workspace fetcher has a key. Make a new key in Paramify with the same permission, change `PARAMIFY_API_TOKEN`, and run the fetcher. Then delete the old key.
