# DefectDojo contribution brief

Status: prepared locally; no upstream PR or live DefectDojo import has been run.
Generate the [synthetic report set](README.md) before testing an adapter.

## Proposed upstream change

Suggested title: **Preserve KeyLeak report semantics in file imports**.

Suggested description to adapt after implementation:

> KeyLeak reports distinguish scan coverage, finding validation state, and stable
> keyed identity from report-local occurrence IDs. Losing those distinctions can
> make a partial assessment look complete or cause repeated findings to acquire
> different identities. This contribution adds synthetic KeyLeak import fixtures
> and the narrowest report mapping needed to preserve those semantics. It also
> documents the reimport behavior required when coverage is incomplete or unknown.
>
> Validation must cover a normal import, a repeat with changed redaction salt,
> remediation, an empty incomplete report, a legacy report with unknown coverage,
> and public-by-design configuration. Record the actual results before posting.

Start with DefectDojo's existing SARIF support. If its mapping cannot preserve the
contract, propose a focused KeyLeak file parser or SARIF subclass, following the
[parser contribution guide](https://docs.defectdojo.com/get_started/contributing/how-to-write-a-parser/).
Choose the smallest accepted upstream extension point. Keep closure policy in the
import/reimport workflow; a parser unit test alone cannot prove that policy.

## Source review to confirm with executable tests

Reviewed on 2026-12-11 against
[`dojo/tools/sarif/parser.py`](https://github.com/DefectDojo/django-DefectDojo/blob/master/dojo/tools/sarif/parser.py),
Git blob `c37f4e70eac476a7d20db05bdd6a373d771ae555`. These are source observations,
not an end-to-end compatibility verdict:

- Standard SARIF `level` maps `error` to High and `note` to Info. KeyLeak's original
  five-level severity lives in `results[].properties.severity` and needs a mapping
  check. Do not invent a CVSS score to preserve severity.
- The parser combines available `partialFingerprints` when building
  `unique_id_from_tool`. KeyLeak supplies both a changing `findingId` and, when a
  private key is configured, a stable `findingFingerprint`. Test the configured
  deduplication algorithm as well as this parser field.
- Invocation handling reads timestamps; the inspected parser does not apply
  `executionSuccessful` as an assessment-completion policy. Check the surrounding
  importer before asserting how incomplete reports affect finding closure.
- KeyLeak's validation status, confidence, redacted evidence, and per-result
  remediation are custom properties. Verify their destination explicitly.

## Acceptance matrix

| Scenario | Required outcome |
|---|---|
| Import `before` | Preserve Critical severity, redacted evidence, source, remediation, and the actual recorded validation status. Static `validated` evidence is not live credential verification. |
| Reimport `repeat` | Keep the same finding under the supported deduplication configuration. The report-local ID is not a stable cross-run key. |
| Import without fingerprints | Explain the fallback and its limits; do not advertise stable deduplication. |
| Reimport `after` | Allow resolution only within the same selected scope and the documented closure policy. |
| Reimport `incomplete-empty` / `incomplete-diff` | Retain existing findings; show an incomplete assessment or reject automatic closure. |
| Import `legacy-unknown` | Preserve unknown producer and coverage; never infer a completed assessment from zero findings. |
| Import `public-by-design` | Keep its informational meaning and original status; do not mark it as a confirmed vulnerability. |

Also exercise KeyLeak's existing
[`v1-incomplete.json`](../../fixtures/reports/v1-incomplete.json) fixture for binary
byte locations and extraction provenance. Include a malformed-input test in the
eventual parser suite. Sample reports must remain synthetic and redacted.

Before opening the PR, pin the tested DefectDojo revision, copy only the necessary
fixtures into its expected test locations, run its parser and importer tests,
and replace the proposed description's validation paragraph with observed results.
