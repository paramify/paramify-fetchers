# Beta deployment image for the paramify fetchers.
#
# It bundles the tool, its Python deps, AND the system binaries the fetchers
# shell out to (pip does NOT install those):
#   jq (41 fetchers), aws-cli (33), kubectl (3 k8s), git (checkov clone), curl, checkov.
#
# Build (from the REPO ROOT, not deploy/), with the code stamp (see the end of this file):
#   docker build -f deploy/Dockerfile -t paramify-fetchers:beta \
#     --build-arg PARAMIFY_CODE_STAMP="$(python3 -I framework/code_stamp.py)" .
# or just use docker compose (see deploy/docker-compose.yml).
FROM python:3.14-slim@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f

# ---------------------------------------------------------------------------
# System binaries
# ---------------------------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
        bash git curl jq unzip ca-certificates tini cron \
 && rm -rf /var/lib/apt/lists/*

# aws-cli v2 — not on pip; use the official installer (arch-aware).
# Retry + unzip -t: flaky Docker Desktop networking can corrupt the ~50MB zip
# (unzip then fails with "bad CRC" even though curl exits 0).
RUN set -eux; \
    case "$(uname -m)" in \
      x86_64)  url="https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" ;; \
      aarch64) url="https://awscli.amazonaws.com/awscli-exe-linux-aarch64.zip" ;; \
      *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    for attempt in 1 2 3 4 5; do \
      curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 "$url" -o /tmp/awscliv2.zip \
        && unzip -t /tmp/awscliv2.zip >/dev/null \
        && break; \
      rm -f /tmp/awscliv2.zip; \
      if [ "$attempt" -eq 5 ]; then echo "awscli zip download or integrity check failed" >&2; exit 1; fi; \
      sleep 2; \
    done; \
    unzip -q /tmp/awscliv2.zip -d /tmp; \
    /tmp/aws/install; \
    rm -rf /tmp/aws /tmp/awscliv2.zip

# kubectl — pinned to the current stable channel (arch-aware).
RUN set -eux; \
    case "$(uname -m)" in x86_64) k="amd64" ;; aarch64) k="arm64" ;; esac; \
    ver="$(curl -fsSL https://dl.k8s.io/release/stable.txt)"; \
    curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${ver}/bin/linux/${k}/kubectl"; \
    chmod +x /usr/local/bin/kubectl

# NOTE: one fetcher references `terraform`. Checkov *scans* terraform source
# statically and does not need the binary; uncomment only if a fetcher actually
# invokes terraform.
# RUN curl -fsSLo /tmp/tf.zip https://releases.hashicorp.com/terraform/1.9.8/terraform_1.9.8_linux_amd64.zip \
#  && unzip -q /tmp/tf.zip -d /usr/local/bin && rm /tmp/tf.zip

# ---------------------------------------------------------------------------
# The tool + Python deps
# ---------------------------------------------------------------------------
WORKDIR /app
COPY . .

# tui extra → `paramify tui` works inside the container; checkov extra → the
# checkov scanner fetchers; aws extra → boto3 for the Inspector ECR fetchers;
# kubernetes extra → the Kubernetes API client for the kubernetes and istio
# fetchers. Toggle for faster local builds:
#   docker build --build-arg INSTALL_EXTRAS=tui ...
ARG INSTALL_EXTRAS=tui,checkov,aws,kubernetes
RUN pip install --no-cache-dir -e ".[${INSTALL_EXTRAS}]"

# The kubernetes and istio fetchers import the client only when they run, so a
# missing package would not show until a run. Fail the build instead.
RUN case ",${INSTALL_EXTRAS}," in \
      *,kubernetes,*) python -c "import kubernetes, cryptography" ;; \
    esac

# The checkov fetchers run the `checkov` CLI, so checkov gets its own virtualenv
# with only its executable on PATH. It pins exact versions of libraries the
# other fetchers also use (boto3), which would otherwise hold them back.
RUN case ",${INSTALL_EXTRAS}," in \
      *,checkov,*) \
        python -m venv /opt/checkov \
        && /opt/checkov/bin/pip install --no-cache-dir checkov \
        && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov ;; \
    esac

# Tells `paramify update` it is running in this image. The image is a copy of
# the clone with no .git (see .dockerignore), so there is nothing to update in
# here: update the clone on the host, then rebuild the image.
ENV PARAMIFY_CONTAINER=1

# Collected evidence lands here; mount a volume to persist it to the host.
ENV EVIDENCE_DIR=/app/evidence
VOLUME ["/app/evidence"]

COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /app/deploy/run-and-upload.sh || true

# The code stamp: which commit the evidence says ran (framework/code_stamp.py).
# The image has no .git, so the build passes the host clone's stamp in. Without
# it, runs read the stamp stored in the clone (framework/_code_stamp.json, copied
# in above). If there is none, or it was made for other code, the RUN warns and
# every run says it's unknown.
# Last, so a new stamp doesn't rebuild the layers above.
ARG PARAMIFY_CODE_STAMP=""
ENV PARAMIFY_CODE_STAMP="${PARAMIFY_CODE_STAMP}"
RUN python -I -B framework/code_stamp.py

# tini = clean PID-1 signal handling (matters for the cron scheduler mode).
# Exec-form resolves `tini` via PATH, so it works wherever the package installs it.
ENTRYPOINT ["tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["paramify", "list"]
