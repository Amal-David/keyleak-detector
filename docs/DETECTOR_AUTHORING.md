# Detector Authoring

KeyLeak detectors should be small, explainable, and fixture-backed.

## Detector Metadata

Each detector needs:

- `id`: stable snake_case identifier
- `pattern`: regular expression
- `severity`: `low`, `medium`, `high`, or `critical`
- `description`: what was found
- `remediation`: what the user should do next
- `categories`: where the detector applies, such as `env`, `mcp`, `ci`, `docker`, `sourcemaps`, or `logs`
- `text` in `categories`: runs the rule on every text file; use it for credentials
- `case_sensitive`: set it for tokens with a fixed-case prefix, such as `AKIA`

Local file detectors live in `keyleak/detectors.py`.

If the format identifies a provider secret, register its canonical ID in
`PROVIDER_TOKEN_DETECTORS` so URL redaction, documentation handling and
extension header checks agree. Include a benign public sibling where applicable.

The optional `_LITERALS` entry speeds up checks on large ASCII inputs. Each
possible match must contain at least one of those lowercase strings after
case folding. If that guarantee is uncertain, leave the rule out of the table.
The scanner will run the full pattern. Exercise long inputs in the regression
tests whenever an entry changes.

## Quality Bar

Good detectors:

- match a real leak shape
- avoid placeholders and docs examples
- explain blast radius
- include one vulnerable fixture
- include false-positive coverage when broad

Avoid detectors that only match variable names like `apiKey`, `token`, or `secret` without a high-entropy value.

## Fixture Workflow

1. Add a fixture under `keyleak/fixtures/vulnerable-demo/`.
2. Add or update a `unittest` case under `tests/`.
   `tests/test_detection_accuracy.py` checks recall per file type and false alarms
   through the CLI: add a benign sample there for a broad rule. After changing a
   detector, run `python3 scripts/generate_extension_patterns.py`.
3. Run:

```bash
python -m unittest
poetry run keyleak local keyleak/fixtures/vulnerable-demo
```

## Severity Guidance

- `critical`: likely usable credential, private key, database URL, production payment key.
- `high`: credential-like value with meaningful blast radius or auth-sensitive config.
- `medium`: suspicious exposure, prompt-injection content, introspection, weak auth signal.
- `low`: hardening issue or metadata that needs review but is not a direct secret.
