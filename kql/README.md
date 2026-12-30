# Five KQL hunting queries

These are KQL equivalents of the five Sigma behaviours, not five additional unique
attack detections. They target **Microsoft Defender XDR `DeviceProcessEvents`**.
Use in Defender Advanced Hunting, or a Sentinel workspace where that exact table
and its fields are available. They are not queries for SecurityEvent or raw Sysmon XML.

| Query | ATT&CK | Matching logic | Main benign trigger |
|---|---|---|---|
| [powershell_encoded.kql](powershell_encoded.kql) | T1059.001 | PowerShell/pwsh and selected encoded-command switches | Endpoint-management scripts |
| [certutil_download.kql](certutil_download.kql) | T1105 | Certutil, URL-cache option, HTTP-like string | PKI certificate retrieval |
| [scheduled_task_create.kql](scheduled_task_create.kql) | T1053.005 | Schtasks create and task action | Installation/backup jobs |
| [shadow_copy_delete.kql](shadow_copy_delete.kql) | T1490 | Vssadmin delete shadows | Approved retention cleanup |
| [comsvcs_minidump.kql](comsvcs_minidump.kql) | T1003.001 | Rundll32, comsvcs.dll and minidump | Non-LSASS application diagnostics |

Every query has ATT&CK, false-positive and coverage-limit comments. See the shared
[triage and tuning guide](../docs/triage-and-tuning.md) before suppressing matches.
No automatic response actions are included. A comsvcs match does not prove LSASS
access, and a process start does not prove a successful transfer/task/deletion.

## Run a hunt

1. Open a tenant with the required Defender for Endpoint telemetry and permissions.
2. Paste one `.kql` hunting query. Default lookback is one day; adjust the editor
   time range and `lookback` consistently. Confirm `ProcessCreated` in the tenant schema.
3. Inspect matches, correlate parent/child, network, file and process-access events,
   and verify legitimate activity before changing severity or filtering.
4. Keep Timestamp, DeviceId and ReportId if adapting to a Defender custom detection;
   cadence, supported lookback, entities, permissions and deduplication still need
   platform-specific configuration. These files are hunts, not deployed custom rules.

## Field choices

Sigma Image suffixes map to `FileName` case-insensitive equality (`=~` / `in~`).
This is intentional: it avoids assuming whether a connector's FolderPath includes
an executable name. FolderPath is retained as investigation context. Full-path
filtering and Windows device scoping need source-specific validation. A valid
Windows path is assumed in local fixture mapping; this is not universal equivalence
for malformed paths or arbitrary source products.

CommandLine maps to `ProcessCommandLine`. `contains` preserves case-insensitive
substring behaviour, including literal spaces; `has` would have different token
semantics. No broad account/path allowlist is applied. Null/missing command lines
cannot satisfy these nonempty fragments. Paths, whitespace variants, renamed
binaries and API-based equivalents remain known coverage gaps.

## Synthetic KQL tests (ready to run, not tenant-executed)

[`tests/`](tests/) contains one standalone `.test.kql` script per detection. Each
includes all 30 labelled fixtures as a `datatable`; paste the **entire** script into
a KQL-capable editor. Expect 30 result rows and Passed=true for every row. KnownBenign
marks legitimate-context fixtures; matching benign cases are deliberately retained.
The script does not read a live table or execute any event command lines. TestClock
is fixed to fixture time so tests do not become stale with `ago()`.

Regenerate test scripts after changing filters/fixtures:

```bash
python scripts/build_kql_tests.py
python scripts/check_kql.py --write-evidence
python -m unittest discover -s tests -v
```

The local checker parses only the small predicate subset used here, maps the
synthetic records to FileName/ProcessCommandLine, and compares 150 query-event
outcomes with independent expected rule IDs. It checks case and lookback behaviour
but **is not a Kusto compiler or runtime**. It does not validate query projection,
join/datatables, engine syntax, performance or a Microsoft deployment. The five
self-contained KQL test scripts have not been executed in a tenant.

Current evidence: [offline results](../evidence/kql-offline-checks.json).
Existing Sigma evidence is unchanged. Record actual tenant/compiler results separately
before claiming live KQL testing, detection accuracy or production deployment.

## Official references

- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- https://learn.microsoft.com/en-us/kusto/query/contains-operator
- https://learn.microsoft.com/en-us/kusto/query/in-operator
- https://learn.microsoft.com/en-us/kusto/query/datatable-operator
