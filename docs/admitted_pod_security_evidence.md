# Admitted Kubernetes Pod security evidence

A signed collector launcher writes this report after it reads the approved Job
template and the Pod admitted for that Job. It records the owning Job and Pod
identities, the running image, and both security projections. The projections
include the service account, host namespaces, container security contexts,
and volume mounts. The report covers one Pod from one observed run.

The [synthetic report](admitted_pod_security_evidence.sample.json) was generated
by the same report producer using its test inputs. The cluster, image, run,
and workload identifiers in the sample are fictional.

## Version 1 format

- The JSON envelope has `schema_version: "1.0"`. On a successful collection
  `metadata.exit_code` is the integer `0`. The shared `collection_succeeded`
  validator uses this field.
- `payload.summary.pod_security_comparison` occurs exactly once. The producer
  writes exactly three fields in order, `format`, `approved_sha256`, and
  `admitted_sha256`. The format is `admitted_pod_security_v1`. Both hashes use
  64 lowercase hexadecimal characters. Use the producer's JSON serialization,
  with no space before field colons in the comparison and no space before
  its commas. Pretty-printed and compact producer output both work. Review and
  version changes to the comparison layout before using a different serializer.
- Each hash is SHA-256 over the producer's canonical JSON projection, encoded
  as UTF-8 with sorted keys and compact separators. The producer normalizes
  absent Kubernetes host-namespace flags and mount `readOnly` flags to false
  where applicable. It retains the approved and admitted projections on the
  payload so reviewers can inspect them.

The configuration validator counts every literal `pod_security_comparison` key,
including a duplicate whose value is null or malformed. It requires one
well-formed version 1 comparison and compares the two fingerprints as exact
text. The producer is responsible for report provenance, canonicalization, and
binding the Pod to its approved Job. The collection-health check is evaluated
separately.
