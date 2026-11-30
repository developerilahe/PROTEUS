# PROTEUS → Wazuh

The optional backend integration exports evidence-backed findings after scan
results commit, and operational events when a worker fails. It reuses existing
verification, threat assessments and temporal comparisons. No discovery or
scoring algorithms change. No frontend or Wazuh API credentials are involved.

## Enable the exporter

Install the backend dependencies from `deploy/requirements.txt`. Configure the
backend worker environment and restart it:

```dotenv
PROTEUS_SIEM_ENABLED=true
PROTEUS_SIEM_LOG_DIRECTORY=/var/log/proteus
```

The default is disabled; the default directory is `data/siem`, relative to the
worker's working directory. On Windows use an absolute directory such as
`C:/ProgramData/PROTEUS/siem` and give the backend service account write access.
No Wazuh installation is needed for local event export.

Events are UTF-8 JSON Lines at
`<log-directory>/<organization-uuid>/events.jsonl`. Use a persistent local
volume when running in containers. Run a Wazuh agent on the host with read
access to that volume; the paths in its configuration must refer to the host's
mount. All backend workers exporting the same scans must share the same local
directory. Independent hosts require separate agent identities and downstream
deduplication by `data.event_id`.

Protect the log directory with service-account ACLs (Windows) or restrictive
ownership and permissions (Linux). Tenant UUIDs determine subdirectories; the
organization comes from the authorized worker context. PROTEUS APIs do not
serve SIEM files. A shared Wazuh deployment must separately enforce index and
dashboard access for each organization's SOC users; filtering a dashboard is
not access control.

## Event contract and classification

`integrations/wazuh/events.py` defines the validated, versioned `SecurityEvent`
schema. Print its machine-readable JSON Schema with:

```sh
python -m integrations.wazuh schema
```

All events carry a deterministic UUID, UTC timestamp, source `proteus`, event
type, scan UUID, organization UUID, evidence status, description and Wazuh
alert level. Finding events add protected/candidate domains, existing risk and
confidence scores when available, and references into the persisted scan.
References have the form `scan:<uuid>#/findings/<index>/inspection/forms`.
An authorized analyst can resolve them using the existing scan results API.
Operational failures omit unavailable finding metadata and exception text.

| Rule ID | Level | Meaning |
| --- | --- | --- |
| 110100 | 0 | Version 1 PROTEUS JSON parent; no alert |
| 110101 | 3 | Current lookalike observation; maliciousness unconfirmed |
| 110102 | 5 | Observed lookalike with existing modern WATCH/HIGH/CRITICAL assessment |
| 110103 | 8 | Candidate website references the protected brand; possible impersonation |
| 110104 | 10 | Candidate website contains credential-entry inputs; theft unconfirmed |
| 110105 | 5 | Verified infrastructure change, without an abuse verdict |
| 110106 | 4 | Operational scan failure |

Rules belong to the dedicated `proteus` group. Reserve these custom IDs on
your manager and check for collisions before installation.

Only online scans with eligible, positive, current, non-contradictory evidence
emit finding events. Generated candidates, unknown/legacy verification,
historical-only observations, negative observations and fixtures are excluded.
A DNS answer alone yields an informational observation even when a legacy
heuristic score is high. Scores are copied, never recalculated.

An inspected page must belong to the candidate, be verified active, and finish
on that same hostname before its brand mentions or credential forms can raise
the event level. Redirects onto a legitimate brand login page do not implicate
the candidate with that page's form. Brand references are an investigation
indicator, not proof of impersonation. Credential forms are an indicator, not
proof of phishing. The strongest website/observation event is emitted once per
candidate per scan; a qualifying infrastructure change can add a second event.

Changes must refer to the candidate's entity, include distinct before/after
observation IDs, be available, and have outcome ADDED, CHANGED or
REMOVED_AUTHORITATIVE on a DNS, RDAP or TLS infrastructure field. Unchanged,
stale, conflicted, unavailable and incomparable outcomes do not alert.
Scan-wide historical summaries are filtered by entity before attribution.

Raw form content, field names, URLs and queries, page text, screenshots,
provider responses, passwords, tokens, arbitrary signal descriptions and
exception messages are not exported. Event descriptions are fixed templates.

## Reliability and replay

The application calls the integration after `persist_results` successfully
commits. Generation and file writes run in a worker thread. Wazuh being offline
does not affect scanning; the exporter uses only the local filesystem.
Export errors produce a bounded warning and do not change scan outcome.

Event identities include organization, scan, normalized candidate and type.
The writer uses a process lock and a cross-process file lock, appends rather
than overwrites, flushes/fsyncs each line, and checks existing event IDs before
writing. A partial final line is recovered on the next write. Lock acquisition
across processes times out after one second. Local filesystems are supported;
NFS/distributed locking is not supported.

This is best-effort local delivery, not a transactional database outbox. A
crash between scan commit and export, a full disk, or a locked/unwritable file
can leave events unexported. Retain scan results and replay them after repair.
There is no automatic replay scheduler in this scope. To replay, obtain the
full `ScanResults` JSON using the authorized
`GET /api/scan/<scan-id>/results` endpoint, then run as a trusted operator:

```sh
python -m integrations.wazuh replay scan-results.json \
  --organization-id <organization-uuid> --log-directory /var/log/proteus
```

The CLI is an administrative filesystem tool, not a tenant API: verify that
the provided organization owns that scan. It does not authenticate arbitrary
JSON files. Repeating replay against the same journal adds no duplicates.
Preserve `events.jsonl` and archives named `*.jsonl` in that tenant directory
for restart-safe deduplication. Coordinate rotation with stopped writers;
rename to e.g. `events.2026-11-30.jsonl`, restart writers/agent, and do not use
copy-truncate. Only the active `events.jsonl` is collected by the agent.
Removing archives removes their deduplication history. The implementation
reads retained journals on each batch; size retention for expected scan volume
and monitor disk usage. Keep separate tenant directories when archiving.

## Wazuh agent and manager setup

Wazuh's [built-in JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html)
parses these logs without a custom decoder. Merge
`integrations/wazuh/agent.conf.example` inside the agent's `ossec_config` in
`/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <location>/var/log/proteus/*/events.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

For Windows, use a matching absolute path, for example
`C:/ProgramData/PROTEUS/siem/*/events.jsonl`, in the agent's `ossec.conf`.
See the official [localfile configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
for file monitoring options. Ensure the agent is enrolled and connected.

On the manager, copy `integrations/wazuh/rules/proteus_rules.xml` to
`/var/ossec/etc/rules/proteus_rules.xml`. Follow the official
[custom rules workflow](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
for permissions and validation. Validate before restarting:

```sh
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

Restart `wazuh-agent` on the monitored endpoint after changing its configuration.
Keep the manager's alert logging threshold at or below 3 to retain informational
observations. Forward `alerts.json` through your existing Wazuh indexer pipeline.

## Validation and demonstration

The current development machine has no Wazuh agent/manager/dashboard. Live
collection, `wazuh-logtest`, dashboard visibility and a live scan alert have
been explicitly deferred by the project owner. The offline rule tests validate
XML and field/severity mappings; they do not execute Wazuh's rules engine.

Automated tests:

```sh
python -m pytest tests/test_wazuh_integration.py -q
```

They cover actual PROTEUS verification and temporal comparison contracts,
unknown/fixture evidence, severity, redirects, schema rejection, privacy,
idempotency, concurrent writers, recovery, failures and tenant separation.

When Wazuh is available, complete these steps:

1. Generate a **synthetic operational sample**, without running a scan:
   `python -m integrations.wazuh sample > sample.jsonl`.
2. On the manager, run `sudo /var/ossec/bin/wazuh-logtest`, paste the single JSON
   line and confirm JSON decoding and rule **110106**, level **4**. This confirms
   rule parsing only; it does not insert a dashboard alert.
3. After the agent starts tailing, append that line to the monitored
   `00000000-0000-0000-0000-000000000001/events.jsonl` on a lab endpoint. This
   tenant UUID is reserved for the synthetic sample. Confirm receipt in the
   manager's `/var/ossec/logs/alerts/alerts.json` and the dashboard.
4. Run a real PROTEUS scan through the authenticated app with online enrichment
   enabled. Inspect websites only where authorized. A DNS-only finding should
   produce 110101, not a phishing verdict. A real inspected credential form on
   the candidate should produce 110104. An offline scan produces no findings
   events. Do not label the automated controlled-evidence tests a live scan.
5. Match the JSONL event's scan, organization, candidate and event ID with the
   Wazuh alert. Paste that real event into `wazuh-logtest` and check the expected
   rule/level. Save the logtest output and a dashboard capture as demonstration
   evidence, with sensitive operational data removed.
6. In dashboard threat hunting/Discover, use `rule.groups: proteus`, then narrow
   with `data.organization_id`, `data.scan_id`, `data.event_type`, `data.candidate`
   and `data.event_id`. Check the time range includes the ingestion time.

If no alert appears, first inspect the local JSONL line and agent file access,
then agent connectivity and `ossec.log`, manager rule validation and alert
threshold, then Filebeat/indexer ingestion and dashboard time filters. A valid
logtest result alone does not prove collection or dashboard visibility.

## Implementation verification (2026-11-30)

The final targeted regression run passed **220 tests**, including all **50 new
SIEM tests** and the existing local Chromium inspection tests. **24 tests**
requiring an explicitly configured disposable PostgreSQL database were skipped.
Python compilation and `git diff --check` also passed.

One existing test was deselected:
`tests/test_die09c_temporal.py::test_committed_artifact_is_immutable_and_matches_fresh_execution`.
It hashes raw temporal source bytes, so this Windows CRLF checkout differs
from the committed LF checksum. Read-only comparison confirmed that both the
`main` branch sources and LF-normalized working files have the frozen expected
implementation hash
`317f8f83a254803b4f526ee8a593c73235863ad776280e92f7d05fe3e02d4c4e`.
No temporal source or frozen benchmark artifact was changed.

The regression selection covered engine behavior, evidence contracts,
assessment/classification, discovery verification, temporal changes, durable
history/recovery, app lifecycle, synthetic containment, inspection forms/images
and the SIEM integration. This was a targeted run, not the entire repository's
benchmark, browser and database suites. Tests used controlled DNS/persistence
seams or local fixtures; none is claimed as the deferred live Wazuh demo.
