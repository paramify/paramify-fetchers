# Collect compliance evidence from Elastic

These fetchers read the settings of Elasticsearch and Kibana. The evidence shows how long logs are kept, whether log sources still send, which detection rules run, and who can read the logs. They only read, and they cannot read the content of a log.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Elastic.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the key](#test-the-key) · [Add it and run it](#add-it-and-run-it) · [Settings](#settings) · [Change the key](#change-the-key) · [Limits](#limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| How long are logs kept, and do snapshots succeed? | `elastic_index_retention` | `EVD-ELASTIC-INDEX-RETENTION` | MLA-OSM |
| Are the log sources still sending? | `elastic_log_source_freshness` | `EVD-ELASTIC-LOG-SOURCE-FRESHNESS` | MLA-OSM, MLA-LET |
| What does Kibana alert on, do the rules run, and what do they notify? | `elastic_detection_rules` | `EVD-ELASTIC-DETECTION-RULES` | MLA-OSM, MLA-RVL |
| Who can read or delete the logs? | `elastic_role_index_access` | `EVD-ELASTIC-ROLE-INDEX-ACCESS` | MLA-ALA |

## Before you start

- **An Elastic administrator** to create the access. This is often not you, so the next section is written for that person.
- **Network access** from the computer that runs the fetchers to Elasticsearch, usually port 9200, and to Kibana, usually port 5601.
- **Elasticsearch and Kibana 9.6.** This is the version that we tested. Other versions can work, but the names of the Kibana privileges are different.

## Create access

> **For the Elastic administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API key that can only read settings. The key cannot search or read a log, and it cannot change a setting, a rule or a user. Two things that Kibana allows: each valid key can start the setup steps of the Security app, and `feature_stackAlerts.read` can read the alerts of stack rules. The same key works for Elasticsearch and Kibana.

### 1. Find the names of the Kibana privileges

The names have a version number that changes between releases. In Kibana, open **Dev Tools → Console** and run:

```
GET /_security/privilege/kibana-.kibana
```

Search the answer for these names. In 9.6 they are:

| Name in 9.6 | Purpose |
|---|---|
| `feature_securitySolutionRulesV4.read` | Read detection rules. Use the highest `V` number that you see. An older version that has no such name keeps the rules in the Security feature: use `feature_siem.read`, or the highest `feature_siemV…read`. |
| `feature_stackAlerts.read` | Read other alerting rules |

**Optional: `feature_actions.read`.** With it, the evidence also lists the connectors, those that lost their credential, and rules whose connector is gone. Without it, those fields are null and the run still succeeds.

> **Warning.** In Kibana, `feature_actions.read` also lets its holder **run** a connector (`POST /api/actions/connector/{id}/_execute`). A person who gets the key could send messages, or write to another system, through your connectors. The fetchers send only GET requests and never do this. Add the privilege only if you accept this risk.

### 2. Create the API key

In the same console, run this request. Change the first Kibana name if yours is different.

```
POST /_security/api_key
{
  "name": "paramify-evidence",
  "expiration": "90d",
  "role_descriptors": {
    "paramify_evidence": {
      "cluster": ["monitor", "read_ilm", "read_slm", "read_security"],
      "indices": [
        { "names": ["*"], "privileges": ["monitor", "view_index_metadata"] }
      ],
      "applications": [
        {
          "application": "kibana-.kibana",
          "privileges": [
            "feature_securitySolutionRulesV4.read",
            "feature_stackAlerts.read"
          ],
          "resources": ["*"]
        }
      ]
    }
  }
}
```

| Privilege | Purpose |
|---|---|
| `monitor` (cluster) | Version, license, and the names of all indices, to prove that no list is cut short |
| `read_ilm`, `read_slm` | Lifecycle policies and snapshot policies |
| `read_security` | Users, roles, role mappings and API keys. Only `elastic_role_index_access` needs it |
| `monitor`, `view_index_metadata` on `*` | Settings and statistics of each index. They do not include the documents |
| `resources: ["*"]` | All Kibana spaces |

A key can never do more than the person who creates it. Create it as an administrator who has all these privileges.

### 3. Send back three things

- **The key.** This is the value of `encoded` in the answer. Elasticsearch shows it one time only. Share it through your password manager, not by email or chat.
- **The two URLs**, of Elasticsearch and of Kibana.
- **The ids of the Kibana spaces** that have rules, and the date when the key expires.

A user name and password also work. Give the user a role with the same privileges, and set `ELASTIC_USERNAME` and `ELASTIC_PASSWORD` and no API key.

## Test the key

```bash
export ELASTIC_API_KEY=<the key>
curl -H "Authorization: ApiKey $ELASTIC_API_KEY" "https://elasticsearch.example.com:9200/_ilm/status"
curl -H "Authorization: ApiKey $ELASTIC_API_KEY" "https://kibana.example.com:5601/api/spaces/space"
```

The first answer shows `operation_mode`. The second one lists the Kibana spaces.

| Result | Cause and fix |
|---|---|
| `unable to authenticate` | The key is wrong or expired, or it is not the `encoded` value. |
| `is unauthorized for API key` | A cluster privilege is missing. The message names it. |
| `Forbidden` from Kibana | The key has no Kibana privilege, or a name from step 1 is wrong. Elasticsearch accepts a wrong name without a message. |
| A certificate error | The certificate is from a private CA. Set `ca_bundle` on the target. |
| No connection | A firewall blocks the port, or the URL is wrong. |

## Add it and run it

Each fetcher needs a target. Three fetchers use the Elasticsearch URL (`base_url`), and `elastic_detection_rules` uses the Kibana URL (`kibana_url`).

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `elastic`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter a short **name**, for example `prod`, and the URL. Keep `ELASTIC_API_KEY` for **api_key**. This is the name of the variable, not the key.
5. Select **Save**, then press `esc`.
6. Press `E`, then `enter`, to add `ELASTIC_API_KEY` to `.env`. Close the TUI and [enter the value](../../docs/getting_started.md#5-enter-the-credentials).
7. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new elastic     # skip this if you have the manifest
paramify manifest add elastic_index_retention -f elastic
paramify manifest add-target elastic_index_retention name=prod \
  base_url=https://elasticsearch.example.com:9200 --secret api_key=ELASTIC_API_KEY -f elastic
paramify env -m manifests/elastic.yaml --write     # then enter the value in .env
paramify run manifests/elastic.yaml
```

To run all four fetchers, copy [`examples/elastic_run.yaml`](../../examples/elastic_run.yaml) to the `manifests` folder and change the URLs.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings

| Setting | Fetcher | What to know |
|---|---|---|
| `required_days` | `elastic_index_retention` | The number of days in your retention policy. Without it, the evidence shows the retention and does not judge it. |
| `max_silence_minutes` | `elastic_log_source_freshness` | How long a source can be quiet. Without it, the evidence shows the newest event times and does not judge them. |
| `expected_spaces` | `elastic_detection_rules` | The Kibana spaces that must be read. **Set it.** Kibana does not show a space that the key cannot open, so without this setting a missing space gives no error, and the validators that speak for every rule fail. |
| `log_patterns` | `elastic_role_index_access` | The names of the data streams and indices that hold logs. The default is the names that Elastic Agent, Beats and Logstash use. |

`paramify describe <fetcher>` shows every setting.

## Change the key

You cannot get the value of a key again. Before it expires, create a new key with [step 2](#2-create-the-api-key), put the new value in `.env` or in your secret manager, and [test it](#test-the-key). Then delete the old key.

## Limits

- **Tested** on one Elasticsearch and Kibana 9.6.0 node with the free Basic license. **Not tested:** other versions, clusters with more nodes, paid licenses, and Elastic Cloud.
- **Paid features are not tested.** The Basic license has no audit logging, no SAML or LDAP sign-in, no limits by document or field, and no email or webhook connectors. The fetchers have fields for them, tested only with sample data.
- **Elastic Cloud Serverless is not tested.** It has no index lifecycle or snapshot policies, so those fields are null and `metadata.not_available` says why. `elastic_role_index_access` fails there, because the users are in Elastic Cloud.
- **OpenSearch is not supported.**
- **Users from SAML, LDAP or another realm do not show in the user list.** Elasticsearch has no list of them. The role mappings show what they get. A role mapping or role in a file on the server does not show at all.
- **Service account tokens do not show.** The fetchers do not read them, and they do not expire. Kibana and Fleet Server often use them. To see those of one service account, use `GET /_security/service/<namespace>/<service>/credential`.
- **A key can call itself managed.** Kibana marks the API keys of its rules as managed, but any person who creates a key can set the same mark. Marked keys are in their own lists, which start with `marked_api_keys`. Check that each one belongs to a Kibana rule or task.
- **`shortest_delete_after_days` shows the policy, not a deletion.** When `ilm_operation_mode` is not `RUNNING`, ILM starts no deletion. ILM also leaves alone each index in `ilm_skipped`.
- **A policy without rollover counts from the creation of the index.** An event that is written on the last day is deleted with the oldest one. Such data streams and indices are in `required_days_counted_from_creation`, also when the policy has enough days.
- **A failure store has its own retention.** Events that Elasticsearch could not index go there. The lists show it as `<data stream>::failures`.
- **A data stream is the smallest source that shows.** If one of ten hosts in a stream goes silent, the stream still looks fresh. A source that never sent an event has no stream. Indices outside a data stream are only counted.
- **An event that Elasticsearch rejects makes its stream look fresh.** The statistics count the failure store of a stream too, and Elasticsearch gives no way to leave it out. `elastic_index_retention` lists each stream that has rejected events, as `<data stream>::failures`.
- **An event dated in the future hides the real newest event.** The evidence lists such a stream in `future_dated` and does not call it fresh or silent. The validator for silent sources fails on it, and on a stream without events.
- **Kibana shows only the rules of the areas that the key can read.** The run fails if detection rules or stack rules are hidden. It cannot find out if rules of another area, such as Observability or Machine Learning, are hidden. `rule_areas_read` lists the areas that it read.
- **A snoozed rule does not show.** The Kibana API that lists the rules reports a mute, but not a snooze. The actions of a snoozed rule do not run until the snooze ends.
- **Errors of data stream lifecycles do not show.** `with_ilm_errors` is about index lifecycle management only.
- **The evidence does not show that a person reviewed an alert,** or that a notification arrived.
