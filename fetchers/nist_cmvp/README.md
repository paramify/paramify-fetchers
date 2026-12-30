# Collect compliance evidence from NIST CMVP

This fetcher reads the public certificate pages of the NIST Cryptographic Module Validation Program (CMVP). It shows if the encryption modules that you use have a current FIPS 140 validation. It only reads.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to NIST CMVP.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test a certificate](#test-a-certificate) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Is each encryption module that we use FIPS validated today? | `nist_cmvp_module_validation_status` | `EVD-NIST-CMVP-MODULE-VALIDATION` | SVC-SIN, SVC-VRI |

For each certificate, the evidence gives the module name, vendor, standard, status and sunset date (the date when the validation ends).

For every setting, see the [full list](REFERENCE.md).

## Before you start

- **The certificate numbers** of the modules that you use. Ask your engineers which modules those are, then find each number in the [CMVP search](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search).
- **Network access** from the computer that runs the fetcher to `csrc.nist.gov`, port 443.

The number is for one version of one module. Make sure that it is the version that you run.

## Create access

You do not need an account, a key or an administrator. The pages are public.

## Test a certificate

Open the page of the certificate in a browser, with your own number at the end:

`https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4816`

If you see the correct module name, the number is correct. These are the results that the evidence can show for a certificate:

| `reason` in the evidence | Meaning |
|---|---|
| `null` | The certificate is validated today. |
| `historical` | NIST moved it to the historical list. NIST moved all FIPS 140-2 certificates there on September 22, 2026. Federal agencies can continue to use these modules in existing systems only. |
| `revoked` | NIST revoked it. |
| `sunset_passed` | The status is Active, but the sunset date is in the past. |
| `not_found` | NIST has no page for this number. Look for a typing error. |
| `status_unknown` | The status or the standard is not one that the fetcher knows. |

A certificate that is not validated does not fail the run. Read the evidence, or use a validator, to find it. These messages do fail the run:

| Message | Cause and fix |
|---|---|
| `is not a certificate number or 'Label=NUMBER'` | The list has a typing error. See the next section for the format. |
| `could not be checked` | NIST did not answer, or the page did not have the expected text. The message gives the certificate. Run again later. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `nist`, press `enter`, and select the fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `e`. In **certificates**, enter the numbers with commas between them. You can put a name before a number, for example `AWS-LC=4816, OpenSSL=4985`. Press `ctrl+s` to save.
5. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new public     # skip this if you have the manifest
paramify manifest add nist_cmvp_module_validation_status -f public
paramify manifest set-config nist_cmvp_module_validation_status certificates="AWS-LC=4816, OpenSSL=4985" -f public
paramify run manifests/public.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- The evidence covers only the certificates that you list. It does not show that the list is complete.
- It does not show that a system uses the module, or uses it in its approved mode. Read the `caveat` in the evidence.
- When you upgrade a module, check if the new version has a different certificate number.

NIST explains the change to FIPS 140-3 in [FIPS 140-3 Transition Effort](https://csrc.nist.gov/projects/fips-140-3-transition-effort).

For how the fetcher decides, and for the counts that validators read, see [the details](DETAILS.md).
