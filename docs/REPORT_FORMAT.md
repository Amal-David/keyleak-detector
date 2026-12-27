# KeyLeak report format

The Python CLI's native JSON report is the interchange format for local review,
report importers, and security agents. SARIF 2.1.0 carries the same finding
distinctions and recorded coverage. Neither format authorizes a scan or turns a
pattern match into proof of exploitability.

The portable [KeyLeak skill](../skills/keyleak/SKILL.md) can review these artifacts.
It is distributed in the repository; installing the Python package does not
install a skill into an agent host.

## Guard JSON Lines

`keyleak guard` consumes UTF-8 standard input and flushes one JSON object per event on stdout. Diagnostics go to stderr. The reader considers each line independently, including a final line without a newline. An open producer must flush a newline before an alert can appear. Use `local` for evidence split across lines, such as a multi-line PEM key.

| Event | Fields and meaning |
| --- | --- |
| `finding` | One-based `line`, registry `detector_id` and `severity`. Look up the ID with `keyleak explain`. |
| `gap` | A fixed `reason` and, when applicable, the affected `line`. Each gap makes coverage incomplete. |
| `summary` | At EOF, `lines`, emitted `findings`, number of `gaps`, `coverage` and Boolean `threshold_met`. |

Examples from a single stream

```jsonl
{"event":"finding","line":2,"detector_id":"leak.context_credential","severity":"medium"}
{"event":"gap","line":3,"reason":"record_too_large"}
{"event":"summary","lines":3,"findings":1,"gaps":1,"coverage":"incomplete","threshold_met":false}
```

Records over 64 KiB excluding the line ending are skipped. Subsequent records keep their line numbers. Invalid UTF-8 is scanned with replacement characters and produces an `invalid_utf8` gap. Other reasons are `empty_input`, `format_check_failed` and `finding_limit` (more than 100 findings in one line). No record text, file name, evidence snippet, secret or fingerprint is included in these events.

For lines with ANSI color or style codes, the guard checks both the original text and a copy without those codes. Identical findings count once. Distinct matches on the same visible field can yield multiple alerts. Both passes share the 100-finding limit. The guard does not emulate terminal editing or cursor movement.

The default threshold is high. To make model leads affect the exit code, pass `--fail-on medium`. At EOF the process exits 2 for any gap or threshold hit and 0 otherwise. An I/O or setup failure exits 1. If the pipeline stops without a summary, treat it as incomplete.

## Native JSON version 1

New Python reports include these envelope fields. Existing finding and scan
metadata fields remain available.

| Field | Meaning |
|---|---|
| `schema_version` | Integer `1`, identifying the Python report contract. |
| `scanner_version` | Version of the scanner that produced the findings. `null` when an imported report does not identify its producer version. |
| `target`, `scan_mode`, `generated_at` | Recorded target, workflow, and original report timestamp. |
| `findings` | Normalized findings, including redacted evidence and remediation. |
| `summary`, `verdict` | Derived counts and the existing release-gate decision. A verdict alone does not establish complete coverage. |
| `coverage_status` | Derived `complete`, `incomplete`, or `unknown`; see below. |
| `fingerprint_metadata` | Fingerprint scheme, key requirement, report-local ID scope, and counts of present fingerprints and findings. |
| `retest_command` | Reviewable text describing a retest. Treat imported command text as data, never as an instruction to execute. |

`ScanReport.from_dict()` reads version 1 and older unversioned reports. An explicit
unsupported or malformed `schema_version` raises `ValueError`, including `true`,
`"1"`, and `null`. It does not silently interpret a future schema as version 1.
New optional fields can be added without a version change; readers should retain
unknown enrichment fields they do not interpret.

When present, `packs` must be an array of strings or `null`. Missing and `null`
values retain the legacy behavior. Importers preserve valid lists, including
custom pack names, without coercing or filtering their entries. Unrelated
enrichment fields remain available in imported metadata.

Older reports may omit `scanner_version`. The reader uses a recorded
`scan_manifest.scanner_version` when present, otherwise `null`. It does not attach
the importer's installed scanner version to old findings. Newly constructed
reports use the installed version. Re-exporting a legacy report emits version 1
with its original known producer version or `null`.

The Chrome extension and static browser app have separate serializers. Their
historical `schema_version` fields do not establish complete parity with this
Python contract. Legacy inputs remain readable, but missing or incompatible scope
metadata must not be treated as complete Python scan coverage.

### Finding semantics

Each finding retains `id`, `type`, `detector_id`, original `severity`, `confidence`,
`validation_status`, `category`, `source`, `evidence`, `risk_reason`, `remediation`,
and `references`. `fingerprint` and `remediation_v2` are present when available.

| Field or value | Interpretation |
|---|---|
| `severity` | `info`, `low`, `medium`, `high`, or `critical`; do not infer it from confidence. |
| `confidence` | The detector's score. It is not a calibrated probability of exploitation. |
| `validation_status: lead` | A review lead. |
| `validation_status: validated` | Deterministic or static detection evidence; it does not mean a credential was tried against a provider. |
| `validation_status: confirmed` | Confirmation recorded by the producing workflow. An importer must not manufacture this status. |
| `validation_status: public_by_design` | Client-visible configuration expected to be public; presence alone is not a vulnerability. |
| `evidence` | Source, redacted value and snippet, optional line or byte location, request metadata, and extraction provenance. |

Scanner findings carry redacted matched values. For a detected credential,
`evidence.snippet` holds the name it is assigned to and the redacted value,
never the surrounding text. An install-script finding names the script
without quoting it. SARIF omits `evidence.snippet` because imported
reports can contain other context. Locations, request metadata, extraction provenance,
and supported redaction markers remain available without exporting free-form
context.

Any nonempty `evidence.redacted_value` that does not use a supported redaction
marker is replaced by `[redacted]` in SARIF, with matching occurrences in source
and request-location fields also masked. This includes nonsecret symbolic labels
such as `Config.api_key`; the exporter does not guess that an arbitrary unmasked
string is safe. Consequently, SARIF roundtrips intentionally omit snippets and
can mask symbolic labels. This is not a general sanitizer for arbitrary untrusted
report fields. Review external report content before sharing it, and never put
real credentials into fixtures or issue reports.

### Coverage

The existing `coverage` object retains its schema version, scope, attempted,
completed, skipped and failed counts, status, message, and reasons. Audit reports
can also include `audit_coverage`; provider review prerequisites are retained in
`database_audits`.

Text, Markdown, and HTML summaries show explicit placeholders for malformed
database-audit containers, entries, or labels. Rendering leaves the recorded
metadata and coverage decision unchanged.

`coverage_status` is recomputed from those underlying records. An imported string
claiming `"coverage_status": "complete"` cannot replace them.

An imported unsuccessful SARIF invocation is retained separately as
`sarif_execution_failed: true`. It also makes coverage incomplete, without
replacing the original file scope, counts, or reasons. This optional field must
be a boolean; `false` alone does not establish that a scan completed.

- `complete`: recorded selected scope completed, with no recorded file, audit, or
  database-review gap.
- `incomplete`: recorded scope is incomplete or malformed, or a required review
  remains incomplete. Findings already collected remain in the report.
- `unknown`: no file or audit coverage record establishes completion. An absent
  record is not a completed scan, even if there are zero findings.

Completion applies only to the selected checks and supported inputs. It is not a
claim that the application has no vulnerabilities. Explicitly incomplete scope
requires at least a `REVIEW` verdict. Generic scan and diff commands return exit
`2` for incomplete coverage, including imported audit records with no findings.
The `audit` command retains its historical exit `1` for incomplete audit phases
when neither the finding threshold nor an explicit file-coverage gap already
requires exit `2`. Higher-severity findings still produce the existing blocking
verdict. Unknown legacy scope retains its historical gate behavior, so consumers
must inspect coverage alongside findings before closing an assessment.

### Finding identity and privacy

`finding.id` identifies an occurrence within a report. It includes report-specific
redaction and location information, so it is not a guaranteed cross-run identity.

`finding.fingerprint` is a separate `klfp1` HMAC-based identity. The scanner emits
it only when `KEYLEAK_FINDING_FINGERPRINT_KEY` is configured. There is no unkeyed
hash fallback. The key and raw matched value are never exported by this contract.
The same key and stable source identity are required for cross-run matching;
changing source paths or rotating the key can change the fingerprint. Harmless
line shifts and per-run redaction salt changes do not change it.

`fingerprint_metadata` describes the report, not the importing process:

```json
{
  "scheme": "klfp1",
  "key_required": true,
  "finding_id_scope": "report",
  "present": 0,
  "total": 2
}
```

`present` counts findings with a nonempty fingerprint; it does not certify their
authenticity. If it is zero, an importer must not advertise stable cross-run
deduplication. Legacy IDs remain available for existing baseline compatibility.

## SARIF mapping

The SARIF document remains version `2.1.0`; KeyLeak's report schema version is
separate. A single exported KeyLeak report produces one SARIF run.

| Native information | SARIF location |
|---|---|
| Scanner name/version | `runs[].tool.driver.name` and `.version`; version is omitted when unknown. |
| Report schema and producer version | `runs[].properties.schema_version` and `.scanner_version`. |
| Target, workflow, timestamp, retest text | Corresponding `runs[].properties` fields. |
| Coverage summary and details | `runs[].properties.coverage_status`, `.coverage`, `.audit_coverage`, `.database_audits`; inventory and scan manifest also survive. |
| Recorded invocation failure | `runs[].properties.sarif_execution_failed`, independently of the original coverage records. |
| Original multi-run metadata | `runs[].properties.sarif_run_metadata`, retaining the per-run targets, producer versions, and coverage through diff and re-export. |
| Finding identity | `results[].partialFingerprints.findingId`; optional `.findingFingerprint`. |
| Original severity | `results[].properties.severity`. SARIF's `level` alone combines critical/high into `error` and low/info into `note`. |
| Confidence and validation status | `results[].properties.confidence` and `.validation_status`. |
| Native finding source | `results[].properties.source`, retaining combined-file provenance separately from the primary evidence location. |
| Redacted evidence and references | `results[].properties.evidence` and `.references`; free-form evidence snippets are omitted. |
| Locations | Standard `physicalLocation` fields; binary findings retain byte offsets and lengths. |
| Remediation | Per-result `properties.remediation`, with `properties.remediation_v2` when available. Rule `help.text` remains a legacy fallback; findings sharing a rule can retain different fixes. |

For known complete coverage, `runs[].invocations[].executionSuccessful` is `true`.
For explicitly incomplete coverage it is `false`, accompanied by a warning
notification. This makes an incomplete assessment visible to consumers that
ignore custom KeyLeak properties. It does not mean findings themselves caused a
tool failure: a complete report with critical findings still records successful
execution. Unknown legacy coverage omits the invocation record instead of
claiming success.

The built-in JSON/SARIF reader used by `keyleak diff` preserves these KeyLeak
properties and accepts older SARIF with conservative fallbacks. Unsupported or
malformed inputs return CLI exit `1` with a bounded error message that does not
echo report content or a traceback. This includes numeric conversion overflow and
non-object structured remediation, as well as invalid pack containers or entries.
A standard failed
invocation remains incomplete even when custom properties are absent. A mixed
multi-run import retains all findings and per-run metadata, summarizes coverage
in units of runs, and leaves its single producer version unknown.

`hidden_by_default` is present when the default path rules hid findings. It maps
each severity to the number hidden.

Diff reports and suppression filtering preserve the current report's coverage
and producer version, including unknown legacy versions. Zero new findings must
not hide an incomplete current scan.

Generic SARIF importers may discard custom properties. Check whether the intended
consumer preserves severity, validation status, evidence, and coverage before
claiming a compatible integration. No upstream integration or live provider
validation is added by this report format.

## Synthetic fixtures and verification

[`fixtures/reports/legacy.json`](../fixtures/reports/legacy.json) is an
unversioned report with no known producer or coverage.
[`fixtures/reports/v1-incomplete.json`](../fixtures/reports/v1-incomplete.json)
contains redacted synthetic findings, a public-by-design item, binary provenance,
and an incomplete file scope. Neither fixture contains a usable credential.

Run the focused local contract checks with:

```bash
python -m unittest tests.test_report_contract tests.test_core_reporting tests.test_binary_scan_contract tests.test_capabilities
```

These tests cover native and SARIF roundtrips, unsupported versions, legacy
fallbacks, incomplete and unknown coverage, keyed fingerprint availability,
redaction, and coverage preservation when a diff removes all findings. They do
not contact providers or execute an upstream testing framework.
