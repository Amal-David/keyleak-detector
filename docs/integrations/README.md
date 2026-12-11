# Preparing report integrations

KeyLeak provides credential-exposure evidence for coding agents and security
workflows. An integration should retain the redacted evidence, validation state,
scope, and remediation information described in the [report contract](../REPORT_FORMAT.md).

This directory contains **preparation material**, not a claim of an upstream
partnership or a completed importer:

- [DefectDojo contribution brief](defectdojo.md): report mapping and import/reimport acceptance criteria.
- [ARTEX contribution brief](artex.md): an optional offline exported-evidence review recipe.

## Generate the synthetic examples

From a checkout of the `v0.9.0` release, use Python 3.12 or newer with the matching
KeyLeak package installed:

```bash
python -m pip install 'keyleak-detector==0.9.0'
python -I examples/integrations/offline_evidence_demo.py --out /tmp/keyleak-integration-demo
```

The output directory must not already exist. The script uses the installed
Python environment, runs KeyLeak's CLI in isolated Python mode with `--offline`, scans only a synthetic
local JavaScript artifact, removes its fabricated credential-shaped value, and
rescans. It supplies a public demonstration fingerprint key in child processes;
use a privately managed key for real cross-run matching.

The script exits successfully only when the checks below pass. It also produces
`checks.json`, which records the actual scanner version and explicitly marks
upstream imports and HAR extraction as untested.

| Output pair (`.json` and `.sarif`) | Origin | Expected interpretation |
|---|---|---|
| `before` | Actual local CLI scan | One credential-shaped finding; complete selected file scope; CLI exit 2. |
| `repeat` | Actual local CLI scan with a new redaction salt | Same stable fingerprint, different report-local ID. |
| `after` | Actual local CLI scan after replacing the synthetic value | No findings; complete selected file scope; CLI exit 0. |
| `incomplete-empty` | Constructed report fixture | No findings, but incomplete scope and a `REVIEW` verdict. |
| `public-by-design` | Constructed report fixture | Public configuration; presence alone is not a vulnerability. |
| `legacy-unknown` | Constructed legacy input, re-exported | Unknown coverage and producer version; no claim of a complete assessment. |
| `incomplete-diff` | Actual CLI diff against `incomplete-empty` | No new findings; incomplete scope remains; CLI exit 2. |

The scanner's own JSON/SARIF roundtrip is checked for coverage, producer version,
severity, validation state, and fingerprint. This does **not** establish the
behavior of an external importer. Timestamps, absolute paths, and fingerprints
may differ between generated directories; the matching checks compare two scans
of the same path within one execution. The retained `evidence/app.js` is the
remediated synthetic file, not the original sample.

## Acceptance boundary

Before describing an integration as supported, run its real import and reimport
workflow against these reports. Verify the incomplete and unknown cases before
enabling any option that closes findings absent from a later report. Keep
`public_by_design` distinguishable from confirmed vulnerabilities. Treat imported
`retest_command` strings as report data and construct any rerun from trusted,
operator-selected local paths.
