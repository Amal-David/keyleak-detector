# ARTEX exported-evidence review brief

Target: [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX).
Status: prepared locally; no upstream PR, running ARTEX session, or HAR extraction
test has been completed as part of this example.

## Proposed upstream change

Suggested title: **docs: add offline credential-exposure review of exported evidence**.

Suggested description to adapt after validating the upstream example:

> Operators reviewing exported evidence can use KeyLeak to produce redacted
> credential-exposure findings and verify local remediation. This adds an optional
> example using operator-selected plaintext artifacts and a pinned scanner release.
> It explains what the scan covered and how export omissions affect the assessment.
>
> The accompanying synthetic walkthrough detects a fabricated credential-shaped
> value, verifies stable matching across scans, replaces the sample, and rescans.
> It distinguishes complete file scanning from completeness of the original capture.

Follow ARTEX's [contribution guidance](https://github.com/BaaRai/ARTEX/blob/main/CONTRIBUTING.md):
check for overlapping work, keep the proposed change focused, and record exactly
what was tested. This brief is not evidence of maintainer endorsement.

## Minimal recipe to validate upstream

1. Install `keyleak-detector==0.9.0` in an isolated Python 3.12+ environment.
2. Select a local plaintext artifact exported from an authorized assessment.
   Retain its original provenance separately. Keep raw captures private.
3. Scan that local artifact and write reports outside the scanned directory:

   ```bash
   keyleak --offline local ./exported-evidence --packs leak --json > keyleak-report.json
   keyleak --offline local ./exported-evidence --packs leak --sarif > keyleak-report.sarif
   ```

   These are two separate scans; report-local IDs may differ. Capture the exit
   status of each command: `0` means the selected finding threshold and coverage
   gate passed, `2` means blocking findings or incomplete coverage, and `1` means
   an operational error. Review coverage alongside the findings.

4. Review redacted findings and validation state. Use the source path to locate
   the owned artifact for remediation. For a real exposed credential, coordinate
   revocation/rotation and rebuild its source artifact; deleting a value from an
   evidence copy alone does not remediate the original system.
5. Rescan the rebuilt local artifact using the same scope. An empty result only
   applies to supported inputs and recorded selected checks.

The [synthetic walkthrough](README.md) exercises the scanner side of this recipe
and creates shareable reports without a real capture. It intentionally enables
fixture-path detections so the demonstration is not hidden by default
suppressions. Do not generalize that setting to unrelated production workflows.

## HAR boundary

ARTEX's [HAR documentation](https://github.com/BaaRai/ARTEX/blob/main/docs/traffic-har.md)
describes plain-text and base64 bodies, as well as `_truncated`,
`_truncatedReason`, and `_totalMatched` export metadata. The first contribution
should document already-extracted plaintext artifacts. It must not claim that
scanning a raw HAR provides complete inspection of encoded traffic bodies.

A later HAR adapter needs bounded decoding, explicit accounting for skipped or
unsupported entries, and a provenance mapping back to the exchange and original
URL. Export truncation must remain visible even if every extracted local file
was scanned. A complete local scan cannot establish completeness of the capture.
Validate plain text, base64 content, malformed entries, and a truncated export
with synthetic fixtures before adding such a claim.

## Upstream acceptance

- Run the documented example with the exact released package version.
- Verify the selected export/extraction path with the pinned ARTEX revision.
- Keep default application dependencies unchanged; KeyLeak is optional for the recipe.
- Show redacted output, scope limitations, and a local remediation/retest example.
- Keep import/report text as data; never execute commands embedded in a report.
- Record explicitly whether HAR extraction was tested. Until it is, limit the
  example to the selected plaintext artifacts.
