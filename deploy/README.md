# Deploying the fetchers in a container (beta)

A hand-rolled Docker bundle for running the fetchers on a schedule and uploading
the evidence to Paramify. It's deliberately simple so you can poke at it and see
how the pieces fit — it's also the template the future `paramify package` command
would generate.

> All commands below are run from the **repo root**.

This README is both the reference and the hands-on guide: sections 1–4 are the
reference; [**Walk through it end-to-end on your laptop**](#walk-through-it-end-to-end-on-your-laptop-docker-desktop--a-test-aws-secret)
is a guided run against a test AWS Secrets Manager secret.

## What's in here

| File | What it is |
|---|---|
| `Dockerfile` | The image: Python + the tool + the system binaries fetchers need (`jq`, `aws`, `kubectl`, `git`, `curl`, `checkov`) |
| `Dockerfile.wolfi` | The same image on Chainguard Wolfi, with far fewer known CVEs (see [Two images](#two-images-debian-and-wolfi)) |
| `docker-compose.yml` | Two services: `collector` (run-and-exit) and `scheduler` (cron) |
| `entrypoint.sh` | Runs whatever command you pass; `scheduler` mode starts cron |
| `crontab` | The schedule — maps a time to a manifest path |
| `run-and-upload.sh` | Chains `paramify run <manifest>` → upload to Paramify; `--with-issues` sends scan reports too |
| `.env.example` | Template for the secrets you inject at run time |

### Where manifests come from
For an image that you build, there's one source: the repo-root `manifests/` — the same folder `paramify tui`
builds into. **They're baked into the image at build time** (`docker compose build`
copies your working tree), so build and test your manifests *before* you build the
image; rebuild to pick up changes. Name them however makes sense for your schedule.

`manifests/` is gitignored (your manifests are yours, not committed), so a fresh
clone has none — the repo ships ready-to-run samples in `examples/` (also baked in)
that every command below uses, so the bundle works before you've built your own.

## Use the published image

You do not have to build an image. When Paramify publishes a release, a workflow
builds one from the release's tag and pushes it to the GitHub Container Registry:
`ghcr.io/paramify/paramify-fetchers`. A release from before this workflow can have
no image.

The published image is `Dockerfile.wolfi` with the packages for every fetcher, for
`linux/amd64` and `linux/arm64`. It has only the public code. It has no manifest, no
settings and no secrets, so you supply those when you run it. If you have your own
fetchers, [build your own image](#2-build).

> **Paramify builds each image one time, for its release.** Paramify does not promise
> to patch an image by a given date or to build it again when a new vulnerability
> comes out. Scan the image with your own tool before you use it. To get newer
> packages, move to a newer release or build the image yourself.

The image contains software with other licenses. See
[Third-party notices](../THIRD_PARTY_NOTICES.md) for the licenses and the source code offer.

### Pull it and pin the digest

The tag is the version without the `v`. While every release is a beta, there is no
`latest` tag, so name the version.

```bash
docker pull ghcr.io/paramify/paramify-fetchers:<version>       # for example 0.13.0-beta
docker buildx imagetools inspect ghcr.io/paramify/paramify-fetchers:<version>
```

The second command prints the `Digest` of the image. In a schedule or in production,
use the digest and not the tag. A digest always names the same bytes:

```bash
IMAGE=ghcr.io/paramify/paramify-fetchers@sha256:<digest>
```

### Make sure that Paramify built it

The workflow signs a record of where and how it built the image. This command needs
the [GitHub CLI](https://cli.github.com/), signed in. It fails if a different
repository or workflow built the image:

```bash
gh attestation verify "oci://$IMAGE" --repo paramify/paramify-fetchers \
    --signer-workflow paramify/paramify-fetchers/.github/workflows/release-image.yml
```

Each platform's image also has a signed list of its packages (an SBOM, in
CycloneDX format). To read it, use the digest that `imagetools inspect` shows for your platform:

```bash
gh attestation verify oci://ghcr.io/paramify/paramify-fetchers@sha256:<platform-digest> \
    --repo paramify/paramify-fetchers --predicate-type https://cyclonedx.org/bom \
    --format json --jq '.[0].verificationResult.statement.predicate' > sbom.cdx.json
```

### Run it with your own manifest

Put your manifests in a `manifests` folder and your secrets in an `.env` file. Mount
the folder when you run the image:

```bash
mkdir -p evidence            # on a Linux host, also: sudo chown 65532:65532 evidence

# collect
docker run --rm --env-file .env \
    -v "$PWD/manifests:/app/manifests:ro" -v "$PWD/evidence:/app/evidence" \
    "$IMAGE" paramify run manifests/<name>.yaml

# collect, then upload to Paramify
docker run --rm --env-file .env \
    -v "$PWD/manifests:/app/manifests:ro" -v "$PWD/evidence:/app/evidence" \
    "$IMAGE" ./deploy/run-and-upload.sh manifests/<name>.yaml
```

- `docker run` does not remove quotes from the values in an `.env` file. Write
  `NAME=value`, not `NAME="value"`.
- To load the secrets from AWS Secrets Manager, see
  [Where secrets come from](#where-secrets-come-from-source-agnostic).
- To run on a schedule, start the same container from your platform's scheduler. As an
  alternative, mount your own crontab with `-v "$PWD/crontab:/app/deploy/crontab:ro"`
  and use the command `scheduler`.

## 1. Configure secrets

```bash
cp deploy/.env.example deploy/.env
# edit deploy/.env — at minimum PARAMIFY_UPLOAD_API_TOKEN
```

Secrets are injected at run time and **never baked into the image**. To see the
exact env vars a manifest needs, ask the tool (see step 3).

### Where secrets come from (source-agnostic)
The tool only reads env vars — it never talks to a secret store. "Pull from X"
means "get the values into the container's environment before `paramify run`."
Three options, in order of preference:

1. **AWS Secrets Manager via this bundle (built in).** Store one SM secret as a
   JSON object of `VAR -> value`, then set `PARAMIFY_SECRETS_ID` (a secret ID/ARN,
   or comma-separated list) + `AWS_REGION`. The entrypoint fetches it at startup
   (using the `aws` + `jq` already in the image) and exports each key. Auth uses
   the container's **AWS role** — IRSA on EKS, the task role on ECS, the instance
   role on EC2 — *never* static keys. Example secret value:
   ```json
   {"PARAMIFY_UPLOAD_API_TOKEN":"…","OKTA_API_TOKEN":"…","GITLAB_TOKEN_1":"…"}
   ```
   ```bash
   PARAMIFY_SECRETS_ID=paramify/fetchers/beta
   AWS_REGION=us-east-1
   ```
   Each key must be a plain variable name (letters, digits and `_`), and each
   value a string, number, boolean or null. The container stops at startup if a
   key isn't one, or if it changes how programs run (`PATH`, `LD_*`, `BASH_ENV`,
   `PYTHONPATH` and the like); set those on the container instead.

   The role needs `secretsmanager:GetSecretValue` on that secret. (The same role
   also serves as the AWS *fetchers'* identity — they don't use SM, they use the
   role directly via `auth.passthrough_env`.)

2. **Orchestrator-native injection.** Skip the entrypoint fetch and let your
   platform map secrets → env vars directly (most schedulers and orchestrators can
   inject a secret store into a task's environment). No app change.

3. **Plain values in `deploy/.env`** — fine for local dev; not for production.

> Caveats for the long-running `scheduler`: SM is read once at container start, so
> rotated secrets need a restart; and on the Debian image the cron env-snapshot
> writes secrets to a file inside the container (in `/tmp`, readable only by the
> container's user). Both are reasons to
> prefer option 2 for production. The Wolfi image writes no snapshot (see
> [Two images](#two-images-debian-and-wolfi)).

## 2. Build

```bash
PARAMIFY_CODE_STAMP="$(python3 -I framework/code_stamp.py)" \
  docker compose -f deploy/docker-compose.yml build
```

The first line stamps the image with the code it holds. The image has no `.git`,
so the build passes in your clone's stamp: its newest commit on
github.com/paramify/paramify-fetchers, the count of local commits on top, and
whether `fetchers/`, `comparators/` or `framework/` have changes you haven't
committed. Every envelope the image writes carries it (`code_commit` in the
[envelope guide](../docs/envelope_guide.md)). The host needs `python3`, but not
the project's virtualenv.

Without that line, the image uses the stamp that `install.sh` or `paramify update`
last stored in your clone, if the code hasn't changed since. If there is no stamp or
the code has changed, the image still works, and each run says `code stamp unknown`
and why. The build logs a warning too, but the default terminal view hides it; CI logs
and `--progress=plain` show it, unless the step is cached. Rebuild after each pull or commit, so the image runs
your code (and says so). Don't put `PARAMIFY_CODE_STAMP` in `deploy/.env`: compose
would use it for every build and every run, and it would go stale.

PowerShell can't run the two-line command above; use WSL or Git Bash. A plain
`docker compose … build` still works in PowerShell: the image uses the stored stamp
described above, or an unknown one.

First build pulls `aws-cli`, `kubectl`, and (by default) `checkov`, so it takes a
few minutes. For a faster local image without the checkov scanners:

```bash
PARAMIFY_CODE_STAMP="$(python3 -I framework/code_stamp.py)" \
  docker compose -f deploy/docker-compose.yml build --build-arg INSTALL_EXTRAS=tui
```

### Two images: Debian and Wolfi

There are two Dockerfiles. They install the same tools, and you use them with
the same commands:

| | `Dockerfile` | `Dockerfile.wolfi` |
|---|---|---|
| Base | `python:3.14-slim` (Debian) | Chainguard `wolfi-base` |
| Known CVEs | Many | Far fewer |
| Runs as | root | `nonroot` (UID 65532) |
| Scheduler | Debian `cron`, with an env snapshot in `/tmp` | `supercronic`, which passes the env to each job |
| `pip` and package manager | In the image | Not in the image (two-stage build) |
| Status | The default | Planned to replace `Dockerfile` |

To build the Wolfi image, set `PARAMIFY_DOCKERFILE` before you build:

```bash
PARAMIFY_DOCKERFILE=Dockerfile.wolfi PARAMIFY_CODE_STAMP="$(python3 -I framework/code_stamp.py)" \
  docker compose -f deploy/docker-compose.yml build
```

You can also put `PARAMIFY_DOCKERFILE=Dockerfile.wolfi` in `deploy/.env`. Both
images get the tag `paramify-fetchers:beta`, so the last build is the one that
runs. The Wolfi image is planned to become the only image, and then
`Dockerfile` will be removed.

`Dockerfile.wolfi` has two stages. The first stage uses `pip` to install
the Python packages. The second stage, the image that runs, gets only the
installed packages. It does not contain `pip` or `apk`, so you cannot install a
package in a running container. To add a tool, add its package to
`Dockerfile.wolfi` and build the image again.

The Wolfi image can write only to `/app/evidence` and `/app/manifests`. When you
mount a host folder on `/app/evidence`, that folder keeps its host owner:

- **Docker Desktop (macOS, Windows):** no action. Docker Desktop lets the
  container write to the folder.
- **Linux host:** give the folder to UID 65532 before the first run:
  `sudo chown -R 65532:65532 ./evidence`. If the folder is not writable, the
  entrypoint prints a warning when the container starts.

supercronic does not start a job again while the last run of that job is still
running. Debian's cron starts it again.

## 3. Play with it

```bash
# prove the image works (no secrets needed)
docker compose -f deploy/docker-compose.yml run --rm collector paramify list

# see what a manifest requires (it reports missing secrets/config)
docker compose -f deploy/docker-compose.yml run --rm collector \
    paramify run examples/minimal_run.yaml

# collect + upload one manifest
docker compose -f deploy/docker-compose.yml run --rm collector \
    ./deploy/run-and-upload.sh examples/minimal_run.yaml

# explore runs/evidence with your own TUI, inside the container
docker compose -f deploy/docker-compose.yml run --rm collector paramify tui

# drop into a shell
docker compose -f deploy/docker-compose.yml run --rm collector bash
```

Collected evidence appears on your host in **`./evidence/run-<timestamp>/`** (the
volume mount), so you can inspect it without entering the container.

## 4. Run it on a schedule

```bash
docker compose -f deploy/docker-compose.yml up -d scheduler     # cron, per deploy/crontab
docker compose -f deploy/docker-compose.yml logs -f scheduler   # watch runs
docker compose -f deploy/docker-compose.yml exec scheduler bash # get inside it
```

Edit `deploy/crontab` to change the schedule (each line maps a time to a manifest
path). The active example runs a shipped `examples/` sample; point a line at your
own `manifests/<name>.yaml` once you've built it and rebuilt the image (manifests
are baked in — see [Where manifests come from](#where-manifests-come-from)).
Times are **UTC** (the container clock).

The scheduler log shows the full collect output of each run. It shows each
result and the reason for each failure. It also shows each entry that did not
run, each setup error and each note, for example a dropped credential:

```text
==> collect: manifests/nightly.yaml
  SKIP  okta_ghost (not discovered)
  RUN   aws_x
        runner error: aws_x: required config 'url' has no value
  RUN   okta_y
        [FAIL] exit=1 duration=0.2s
        token rejected (HTTP 401)
WARN: collect exited 1 (a fetcher reported failures); uploading whatever was produced
```

### Send scan reports too

`run-and-upload.sh` sends evidence and inventory. Add `--with-issues` to send the
run's [scan reports](../docs/pipelines_guide.md) as well:

```text
0  4  *  *  1   cd /app && ./deploy/run-and-upload.sh --with-issues manifests/pipelines.yaml >/proc/1/fd/1 2>/proc/1/fd/2
```

- **Check `close_cycle` first.** With `after_run`, each scheduled run closes the
  assessment's cycle, which auto-closes every open issue that the cycle never saw.
  A run where a scan failed, was skipped or wrote no report doesn't close it ([the rules](../uploaders/paramify_issues/README.md#the-close-and-why-it-is-not-automatic)).
- **Give scans their own manifest and schedule**, to match the scanner
  ([why](../docs/pipelines_guide.md#1-give-scan-fetchers-their-own-manifest)).
  When one manifest has both, the inventory is sent before the scan reports. The
  script doesn't wait for Paramify to finish processing the inventory.
- **The API key needs four more permissions:** View Pipelines, Queue Pipeline
  Processing, View Pipeline Jobs, and Retry and Cancel Pipeline Jobs
  ([create a key](../uploaders/paramify_evidence/README.md#paramify-api-key)).
- **The script waits for each job**, for up to 15 minutes. A job that fails, is
  blocked or is still running makes the script exit non-zero, and the log names the
  job ([jobs](../uploaders/paramify_issues/README.md#jobs)).

Without the option, a run that has scan reports logs a `WARN` that they were not sent.

## Walk through it end-to-end on your laptop (Docker Desktop + a test AWS secret)

A guided run: build the image, pull secrets from **AWS Secrets Manager**, run a
fetcher, see evidence on disk, and (optionally) upload to Paramify — all locally.
To save typing: `alias pf='docker compose -f deploy/docker-compose.yml'`.

**Prerequisites:** Docker Desktop running; `aws` CLI v2 on the host, logged into
the **test** account (`aws sso login` or a configured profile — confirm with
`aws sts get-caller-identity`); your identity has `secretsmanager:GetSecretValue`
on the test secret; the secret stores a flat **JSON object** of `VAR -> value`
(use the var names the manifest you'll run references), e.g.
`{ "PARAMIFY_UPLOAD_API_TOKEN": "…", "OKTA_API_TOKEN": "…", "OKTA_ORG_URL": "…" }`.

```bash
# 1. Host-side sanity check — prove you can read the secret. If this prints your
#    JSON, the container can read it too.
aws secretsmanager get-secret-value \
  --secret-id <your-secret-name-or-arn> \
  --region <region> --query SecretString --output text

# 2. Configure deploy/.env: which secret to load, the region, and TEMPORARY AWS
#    creds (no instance role locally — re-run the last line when they expire).
cp deploy/.env.example deploy/.env
cat >> deploy/.env <<'EOF'
PARAMIFY_SECRETS_ID=<your-secret-name-or-arn>
AWS_REGION=<region>
EOF
aws configure export-credentials --format env-no-export >> deploy/.env
# deploy/.env is gitignored and never enters the image — injected at run time only.

# 3. Build, with the code stamp (see "2. Build").
PARAMIFY_CODE_STAMP="$(python3 -I framework/code_stamp.py)" pf build

# 4. Verify secret hydration BEFORE running anything real (prints presence, not the value).
pf run --rm collector bash -lc '[ -n "$PARAMIFY_UPLOAD_API_TOKEN" ] && echo "secret loaded ✅" || echo "MISSING ❌"'

# 5. Run a collection and look at the evidence (appears on your host).
pf run --rm collector paramify list
pf run --rm collector paramify run examples/minimal_run.yaml
ls -R evidence/

# 6. (Optional) Full chain — collect AND upload. Hits real Paramify; uses
#    PARAMIFY_UPLOAD_API_TOKEN from the secret (PARAMIFY_API_BASE_URL defaults to production).
pf run --rm collector ./deploy/run-and-upload.sh examples/minimal_run.yaml

# 7. Confirm no secrets are baked into the image (prints nothing = good).
docker run --rm paramify-fetchers:beta sh -c 'find / -name ".env" 2>/dev/null' || true
```

Point the manifest at a fetcher whose creds are in your test
secret. A fetcher that reaches a real tool and **fails with 401/DNS** still proves
the secret plumbing works — exit 0 with empty data would be the bug. If upload
ingestion rejects the file, try `artifact_payload: payload` in an uploader config
(see `examples/upload.yaml`), which uploads the bare payload instead of the
enveloped file.

## How to interact with a running container

You don't SSH in — use Docker:

| Want to… | Command |
|---|---|
| Get a shell | `docker compose -f deploy/docker-compose.yml exec scheduler bash` |
| Run something once | `... run --rm collector paramify run examples/minimal_run.yaml` |
| See output | `... logs -f scheduler` |
| Open the TUI inside | `... run --rm collector paramify tui` |
| Get evidence out | it's already on the host in `./evidence/` (or `docker cp`) |

## Gotchas this bundle handles for you

- **System binaries** — `pip` only installs Python deps; the `Dockerfile` adds
  `jq`/`aws`/`kubectl`/`git`/`checkov` that the fetchers shell out to.
- **cron strips the environment** — on the Debian image, `entrypoint.sh`
  snapshots it and `crontab` restores it per-job via `BASH_ENV`. On the Wolfi
  image, supercronic keeps it. Both send job output to `docker logs`.
- **Ephemeral filesystem** — evidence is written to a mounted volume, and
  `run-and-upload.sh` ships it to Paramify so nothing is lost when the run ends.
- **cwd matters** — jobs `cd /app` so the tool can find its root.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `Cannot connect to the Docker daemon` | Start Docker Desktop |
| `[entrypoint] ERROR: cannot read secret …` | AWS creds expired → re-run the `aws configure export-credentials` line; or wrong `AWS_REGION` |
| `AccessDenied … GetSecretValue` | Your identity lacks `secretsmanager:GetSecretValue` on that secret |
| `secret … must be a flat JSON object` | The secret isn't `{"VAR":"value", …}` — fix its shape. Lists and nested objects are not accepted as values |
| `… is not a valid variable name` / `… changes how programs run` | A key in the secret can't be used as an environment variable. Rename or remove the key that the message names |
| Fetcher exits with "missing secret" | A `${env:VAR}` in the manifest has no matching key in the secret — align the names |
| Evidence not on host | Run from the repo root so `./evidence` maps correctly |
| `code stamp unknown: …` | The image was built without a stamp, with one made for other code, or on a host that couldn't stamp, or your clone has no stamp; the note says which. To see why, run `python3 -I framework/code_stamp.py` on the host. If it reports no stamp file, the folder isn't a git clone (for example a downloaded zip), so clone the repo and build from the clone. Then rebuild with the command in [2. Build](#2-build) |
| `unzip` / `bad CRC` during image build (aws-cli step) | Corrupted download of the ~50MB AWS CLI zip — common on fresh Docker Desktop installs. Retry the build; if it persists, `docker builder prune -f` then rebuild. The Dockerfile retries and tests the zip before installing. |

## Running this in production

- **Pin the source.** This image `COPY`s your working tree, so what you build is
  whatever is checked out. Build from a tagged commit for an image you can
  reproduce later.
- **In-container cron is single-host.** It's fine for one machine; at scale,
  schedule the container with your platform's own scheduler (a managed cron / task
  scheduler) so each run is an isolated, ephemeral task.
