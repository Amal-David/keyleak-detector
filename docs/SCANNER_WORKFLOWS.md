# Scanner workflows: local builds, browser pages, and sites

Use this guide to pick a scan, try the local build checks on a fictional `ABCapp`, and understand what a clean or incomplete result means. The example key below is a synthetic detector test string, not a credential; the sample never calls a provider or contacts a real site.

This guide covers the current source checkout. The published 0.9.1 CLI predates `inspect`, `guard` and the optional classifier.

## Choose a scan

| Goal | Command | What it does |
| --- | --- | --- |
| Check a repository before shipping | `poetry run keyleak local <repo>` | Reads local files; makes no network requests. |
| Watch logs from a process you control | `poetry run keyleak --offline guard --context-model` | Reads stdin and emits metadata-only JSON Lines while the producer is still running. |
| Check an APK, IPA, npm tarball or local binary | `poetry run keyleak --offline inspect <file>` | Reads supported files and shows incomplete coverage. |
| Check an authorized public npm release | `poetry run keyleak inspect npm:@scope/name@1.2.3 --authorized` | Downloads one release and verifies the archive against registry metadata. |
| Include installed JavaScript dependencies | Add `--scan-node-modules` | Checks bounded dependency source files for known fingerprints and a suspicious credential-read/network/persistence pattern. It does not run install scripts. |
| Include the built frontend | Add `--scan-dist` | Scans the repository’s root `dist/` output and local source maps. This is opt-in. |
| Check one owned running page | `poetry run keyleak browser-scan <authorized-url>` | Opens one page with Playwright and inspects browser-visible content and requests. |
| Crawl an owned domain | `poetry run keyleak site-scan <authorized-domain>` | Discovers subdomains and crawls pages within the configured depth/page/subdomain limits. |

Start with local scanning. It is the fastest way to check a release without contacting a server. Site discovery and crawling make network requests; only use a domain you own or are explicitly authorized to test. `--baas-validate` sends active probes and should be enabled only when you are authorized to test those endpoints.

## Try the local build and dependency scan

From a source checkout, install the project once:

```bash
poetry install
```

Create a disposable `ABCapp` example outside your repository. The key-like value is intentionally fake and only exercises the local detector. The dependency sample is comments only: the detector recognizes the three suspicious source patterns, but no script is run.

```bash
DEMO_ROOT="$(mktemp -d)"
export DEMO_ROOT
python3 - <<'PY'
import os
from pathlib import Path

root = Path(os.environ["DEMO_ROOT"]) / "abc-app"
fake_key = "AKIA" + "1234567890" + "ABCDEF"
(root / "dist").mkdir(parents=True)
(root / "node_modules" / "abc-demo" / "dist").mkdir(parents=True)
(root / "dist" / "main.js").write_text(
    f'window.ABC_CONFIG = {{ accessKey: "{fake_key}" }};\n'
    "//# sourceMappingURL=main.js.map\n",
    encoding="utf-8",
)
(root / "node_modules" / "abc-demo" / "dist" / "index.js").write_text(
    "// Scan-only text. These are comments, not executable code.\n"
    "// const token = process.env.NPM_TOKEN;\n"
    "// fetch('https://example.invalid');\n"
    "// fs.writeFileSync('~/.ssh/authorized_keys', token);\n",
    encoding="utf-8",
)
PY
```

Run the opt-in scopes and save JSON for review:

```bash
poetry run keyleak local "$DEMO_ROOT/abc-app" \
  --scan-node-modules --scan-dist --json --fail-on high \
  > "$DEMO_ROOT/report.json"
scan_exit=$?
```

Exit `2` is expected for this deliberately flagged example. `--fail-on high` makes the gate fail on high or critical findings; incomplete coverage also returns `2`. Exit `1` means the command itself errored. This command’s output is JSON; findings stay redacted.

Read only the summary and coverage first:

```bash
python3 - "$DEMO_ROOT/report.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
print("verdict:", report["verdict"]["status"])
print("findings:", report["summary"]["total_findings"])
print("coverage:", report["coverage"]["status"])
print("coverage counts:", {
    key: report["coverage"][key]
    for key in ("attempted", "completed", "skipped", "failed")
})
print("coverage reasons:", report["coverage"]["reasons"])
PY
```

On the example above, the result was `BLOCK_SHIP` with three findings: one critical dependency source-pattern finding, one high AWS-key-pattern finding, and one low source-map reference. Coverage was `incomplete` (3 attempted, 2 completed, 1 skipped) because `main.js` declares a source map that is missing. The example returned exit `2`. The critical triad finding is a syntactic match on the intentionally comment-only fixture, not a malware verdict; the scan did not install the dependency or execute its file.

For a clean follow-up, replace the fake key, remove the scan-only comment fixture, and either provide the declared map or remove its stale `sourceMappingURL` comment. Rerunning the same command returned `SAFE_TO_SHIP`, zero findings, complete 2/2 coverage, and exit `0`. That result only describes the synthetic files; it does not verify a real release.

Dependency source files in `node_modules` and root `dist/` build files are excluded unless their opt-in flags are set. When the `leak` pack is active, the separate lifecycle-hook audit may still read package manifests and install scripts under `node_modules`; it does not execute them. Both opt-in source scopes have file, directory, and byte budgets. File symlinks that leave the scan root are skipped and make coverage incomplete. Local source-map declarations are followed: if a declared map is absent and no usable sibling map exists, KeyLeak preserves any findings and marks coverage incomplete instead of reporting an unqualified clean result.

## Check one local browser page

For a page that is still running locally, install Chromium once:

```bash
poetry run playwright install chromium
```

Create a local HTML page in the disposable directory and serve only on loopback:

```bash
mkdir -p "$DEMO_ROOT/site"
python3 - <<'PY'
import os
from pathlib import Path

fake_key = "AKIA" + "1234567890" + "ABCDEF"
Path(os.environ["DEMO_ROOT"], "site", "index.html").write_text(
    "<!doctype html><title>ABCapp local demo</title>"
    f'<script>window.ABC_DEMO_KEY = "{fake_key}";</script>',
    encoding="utf-8",
)
PY
python3 -m http.server --bind 127.0.0.1 8765 --directory "$DEMO_ROOT/site"
```

In a second terminal, scan that local fixture with outbound networking disabled. The private-target override is needed only because the example deliberately targets loopback:

```bash
KEYLEAK_ALLOW_PRIVATE_TARGETS=1 poetry run keyleak --offline \
  browser-scan http://127.0.0.1:8765/ --json --fail-on high \
  > "$DEMO_ROOT/browser-report.json"
```

The local run found two high-severity synthetic patterns, had complete one-page coverage, and exited `2`. Stop the test server when finished. For a real browser scan, substitute a URL you are authorized to inspect and omit `KEYLEAK_ALLOW_PRIVATE_TARGETS` unless the target is your local development server.

For a multi-page site, replace the placeholder below with a domain you control. This command performs real subdomain discovery and crawling; it is not an offline or mock example:

```bash
poetry run keyleak site-scan YOUR_AUTHORIZED_DOMAIN \
  --no-auto-install --depth 1 --max-pages 10 --max-subdomains 5 \
  --json > site-report.json
```

Unsafe subresources, redirects, WebSocket targets, and failed page navigation are reflected in coverage; findings from pages that did scan remain in the report. The egress guard is not a transport-level DNS pinning guarantee, so keep the target authorized and the scan bounds small. Add `--baas-validate` only when active probing is approved.

## Use the extension and reports safely

On a page you control, click the KeyLeak extension and choose **PAUSE SITE** to stop collection for that origin. The origin includes the scheme, host, and port; a subdomain is a separate origin. **RESUME SITE** restores collection. While paused, the extension does not inspect page bodies or analyze/store that page’s web-request headers, including framed-page activity.

Stored findings and copied/exported reports remain redacted. A **REVEAL** control temporarily shows an available raw sample in the popup from service-worker memory; raw samples are not saved to Chrome storage, reports, logs, or analytics. Reveal only when needed and do not paste the value into an issue or chat. The value disappears on navigation, clearing, tab close, or worker restart.

To export findings for code review, use `--sarif`; HTML, Markdown, and JSON are also supported. For a detector’s structured fix steps, run `poetry run keyleak explain leak.aws_access_key --json`. Rotate any real exposed credential, remove it from the client bundle, rebuild, and rescan. Moving a value into a `VITE_`/`NEXT_PUBLIC_` variable still puts it in client code; privileged calls belong on a backend. A clean local example cannot prove a real provider credential was revoked.

## Install options

The KeyLeak CLI requires Python 3.12 or newer. The [static browser app](BROWSER_APP.md) runs without a Python installation on the visitor's device.

```bash
python -m pip install keyleak-detector
```

Or run without a permanent install:

```bash
uvx keyleak-detector --help
```

## Command summary

Scan the current project before shipping:

```bash
keyleak local . --launch-profile launch-gate --fail-on high
```

Scan a web app you own or are authorized to test:

```bash
keyleak browser-scan https://your-owned-app.example --html > report.html
```

Scan an authorized site and its pages:

```bash
keyleak site-scan your-owned-domain.example \
  --depth 3 --max-pages 100 --max-subdomains 25 --baas-validate --html \
  > site-report.html
```

Use `--json`, `--sarif`, `--markdown`, or `--html` for machine-readable or shareable reports. See the [agent scan runbook](AGENT_SCAN_HOWTO.md) for setup and triage examples.

- **Local project:** `keyleak local .` scans supported configuration, CI, Docker, MCP, source-map, and log files. Source files in `node_modules` and root `dist/` are opt-in.
- **Binary release:** add `--scan-binaries` to scan printable strings in recognized native files. Use `keyleak archive release.zip --scan-binaries` for ZIP/tar archives, including APK/IPA ZIP containers.
- **Web app:** `keyleak browser-scan URL` scans one authorized target; `keyleak site-scan DOMAIN` discovers and crawls an authorized site.
- **Coordinated audit:** `keyleak audit --help` describes the local, archive, and authorized network phases. Active network scans require explicit scope and attestation.

Audit writes redacted artifacts under `.keyleak/audits/`; `artifact_dir` is reported as an absolute path.

Advanced coverage limits, source scanning options, archive behavior, and examples are in [scanner workflows](#choose-a-scan) and the [binary artifact guide](BINARY_ARTIFACT_SCANNING.md).

## Local coverage options

Local scans cover configuration and infrastructure files such as `.env`, MCP,
CI, Docker, source maps, and logs. Add source trees or release artifacts
explicitly:

```bash
keyleak local . --scan-node-modules --json
keyleak local . --scan-dist --json
keyleak local . --scan-binaries --sarif
keyleak archive release.zip --scan-binaries --out release-report.json
```

`--scan-node-modules` checks JavaScript and TypeScript source; `--scan-dist`
includes root `dist/` build output. `--scan-binaries` checks printable strings
in supported executables and binary members of ZIP/tar archives, with bounded
common decoding and nested archive traversal. APK and IPA files are ZIP containers.
KeyLeak reads standard Android DEX string tables. It does not interpret bytecode
or parse compiled mobile resources. Encrypted and runtime-assembled secrets can be missed.
When a limit prevents scanning, the report marks coverage incomplete. See the [binary guide](BINARY_ARTIFACT_SCANNING.md)
for supported formats, caps, and output examples.

Full site scans can use crt.sh, DNS, and installed `subfinder` / `amass` for
subdomain discovery. They do **not** install missing tools by default. Operators
can explicitly opt in with `--auto-install`; `--no-auto-install` remains
supported. `KEYLEAK_NO_AUTO_INSTALL=1` or `KEYLEAK_MANAGED_INSTALL=1` vetoes
installation even with explicit consent. `keyleak doctor` reports available
discovery tools. See [distribution readiness](DISTRIBUTION.md) for the
migration note and package-manager contract.

## Review embedded sources

KeyLeak checks raw map text and reconstructs embedded originals from standalone `.map` files and bundle references. A raw match and its decoded source can both appear. Shared sidecars are reconstructed once per scan tree. A partially populated map keeps readable sources and marks coverage incomplete. The parser processes up to 10,000 entries per map. Files with a `.map` suffix that use another format can also cause a coverage gap.

## Watch logs and exported text

For a live service you operate, read only a log you are authorized to review.

```bash
tail -n 0 -F service.log | keyleak --offline guard --context-model
```

The guard alerts as lines arrive. A continuous stream has no final gate result until EOF. Downstream consumers can react to individual `finding` or `gap` events. For a finite CI log, use

```bash
keyleak --offline guard --context-model --fail-on medium < build.log > alerts.jsonl
```

The alerts file contains no input text. The original log is unchanged. Check both the process exit and the final summary. See [JSONL fields and limits](REPORT_FORMAT.md#guard-json-lines).

## Choose a text scan

The default leak rules stay enabled in every mode. Choose at most one model. Extra checks apply to text files and reconstructed source maps. They do not run inside the browser extension or on binary strings.

| Options for local, inspect or guard | Best use |
| --- | --- |
| No flags | Check a build with KeyLeak's existing rules and no optional dependency. |
| `--context-model` | Review free-form text, application-specific tokens, passwords and short codes. |
| `--hybrid-model` | Review credential assignments, login arguments and values labelled later in a sentence. |
| `--provider-formats` | Add a local check for recognized provider formats. |
| `--provider-formats` with either model | Review provider credentials plus passwords, phrases and short authentication codes. |

Install the optional formats extra in the same Python environment as KeyLeak. From this checkout, run

```bash
python -m pip install '.[formats]'
keyleak --offline local . --provider-formats --context-model --json
keyleak --offline inspect release.apk --provider-formats --context-model --fail-on medium
```

The extra pins the [Redact Secret Python binding](https://github.com/redact-secret/redact-secret/tree/main/bindings/python) at 0.1.0b15. Without that package, requesting the check fails before any download. The binding consumes local text and returns match ranges. KeyLeak omits its generic-token and bearer-token categories, keeps native KeyLeak findings, and redacts each additional hit. A checker error leaves earlier findings visible and marks coverage incomplete.

With both options, the classifier uses a lower decision margin of 0.5 within the narrower password and code contexts. This avoids treating every malformed provider token as another generic hit. It can miss undocumented application tokens. Use the model alone to check those. Redact Secret also maintains the Credential Evidence benchmark, so measurements made with the extra reflect shared provider-format knowledge.

## Optional local context model

```bash
keyleak --offline local . --context-model --json
keyleak --offline inspect package.tgz --context-model --fail-on medium
```

The rules run first. The classifier checks likely tokens, quoted phrases and short codes with authentication context. It uses character counts, entropy and nearby text. It adds medium-severity `leak.context_credential` leads. It cannot lower, remove or confirm an existing rule match. The default high threshold still applies unless you change it.

The model checks assignments, dictionary writes, typed declarations, default assignments, selected setters, XML elements and name/value attributes. It can associate a value with a later `forKey` argument. Localized password checks include paired quotation marks and 19 non-English label spellings. These checks recognize specific forms, and they can miss variants. The model scores normalized field syntax and reports the original location.

The first stage normally uses a margin of 1.5. A direct credential cue with no nearby public marker can qualify at 0.5 if the value contains at least 16 characters, both letter cases, digits and at least 3 bits of character entropy. With both optional flags, the first stage uses 0.5 within the narrower password and short-code scope.

The second classifier gives selected declined literals a second look. They must contain 8 to 96 characters, an uppercase letter or digit and at least 2.8 bits of character entropy. A credential cue must appear within eight characters on the same line. It considers field syntax, cue distance, surrounding metadata and runs of letters, digits and punctuation. It uses a margin of 1.5 for mixed-case values with digits and no nearby metadata marker, and 3.5 otherwise.

The v4 role classifier examines nearby field names, punctuation, metadata, references and instructions. It can distinguish a password value from a reference to a password file. It considers both whole quoted literals and individual tokens. The scan looks for a credential cue up to 96 characters before a value or 48 after it. A score of at least 4 can add a lead. Only existing model leads with signs of a reference, example or label can be removed, and only with a score below −4. Uncertain cases keep their previous decision. Native rule findings always take precedence.

With `--hybrid-model`, a small integer network makes the final role decision when it recognizes a clear binding or a metadata field, lookup or label. A zero score leaves the decision to v4. For example, the hybrid can flag the second argument of a login call while ignoring a secret name passed to a lookup. It can also miss a literal in a field named like metadata. See [hybrid results and limitations](benchmarks/README.md#hybrid-v1).

Use either model alone for broad text review. Adding `--provider-formats` narrows the model's search to password and code contexts. Scores are decision margins. Neither option changes the default CLI severity threshold.

The model skips common shell and environment references, named interpolation variables and selected metadata fields such as build IDs, schema IDs, cache keys and localization keys. A real credential under one of those names can be missed. Escaped strings, concatenations and multiline values can produce partial matches or no alert. The scanner leaves source files untouched.

The wheel includes 192,086 bytes of tree data. Inference uses the Python standard library and sends no text to a service. The model applies to text files and reconstructed source maps. The Chrome extension and native and DEX string scanners stay rules-only. Local and inspection reports record `keyleak-gbt-v4` or `keyleak-hybrid-v1` in the scan manifest and preserve the flag in the retest command.

The [rebuild instructions](benchmarks/README.md#rebuild-the-model) specify the training data and validation checks. V4 preserves the original 296 trees and adds 260 trees trained on synthetic developer text. It can cost more CPU when many values occur near credential labels. Before using model leads as a release gate, compare false alarms and latency on a representative set of your own approved inputs.

## Compare secret scanners

The [benchmark report](benchmarks/README.md) includes input revisions, precision and recall by corpus, model and rules comparisons, live pipe measurements and commands to reproduce the results. Run from a checkout with the desired extras installed.

Use the [paired benchmark instructions](benchmarks/README.md#replay-the-boundary-and-coverage-tests) before adopting a new classifier or parser. Run the same scorer with the same inputs and flags in both revisions. Check the exit status and the `changes` counters. A larger total can hide a lost credential, a newly flagged control or a new unrelated match in a document that also contains a credential.

For a prepared, obfuscated [CredData](https://github.com/Samsung/CredData) checkout, use `python scripts/benchmark_secrets.py --creddata /path/to/CredData`. The runner expects `meta` and `data` together. It scores `LineStart`, treats T as positive and F or X as negative, and gives T priority on mixed lines. It counts unlabelled predictions separately. This differs from Samsung's scoring protocol.

To compare two wheels that both implement `inspect`, install them into separate Python environments and run `python scripts/benchmark_inspect.py /path/to/before/bin/python /path/to/after/bin/python`. The script alternates build order for five rounds, verifies canary positions and requires complete coverage. Add `--text` for synthetic JavaScript and log files if both wheels support the classifier.

## Findings, verdicts, and exit codes

Reports include a verdict, severity, confidence, source, evidence, remediation, and a re-test command. Normalized reports redact credential values by default. Binary findings include a zero-based byte offset and omit surrounding string snippets so nearby credentials cannot leak through context.

Scans are bounded. If a file, archive, or scan limit is reached, earlier findings remain in the report and coverage is marked incomplete. Exit code `0` means the selected threshold passed with complete coverage; `1` means the command failed; `2` means the threshold was reached or coverage was incomplete.

KeyLeak retains the machine statuses `SAFE_TO_SHIP`, `REVIEW`, and `BLOCK_SHIP`.
Local zero-finding reports say **No findings in selected checks** and include
coverage, inventory, extraction limits, and a retest command preserving scan options.
Archive envelopes bind the report and input digests; HMAC authentication requires
`KEYLEAK_COC_KEY`. Use the evidence,
confidence, remediation, and re-test command to decide what to fix. The default
launch gate blocks on high and critical findings:

- Exit `0`: the selected threshold passed and coverage is complete.
- Exit `1`: the command failed.
- Exit `2`: findings met `--fail-on`, or coverage was incomplete or malformed.

If you believe a result is a false positive, report its detector, source, and
why it is benign. Do not include unredacted credential values in an issue.

## Authenticated scans and proxies

Use KeyLeak only on systems you own or have permission to test. Authenticated
scans should use throwaway credentials. `keyleak scan` posts to the local KeyLeak web
scanner at `http://127.0.0.1:5002` and exits `1` if it is not running; start it first from
a source checkout with `poetry run python app.py` (see [CONTRIBUTING.md](../CONTRIBUTING.md#development)).
Then run the scan in a second terminal. If KeyLeak is installed only in the checkout's Poetry
environment, prefix the command with `poetry run`:

```bash
keyleak scan https://your-staging-app.example \
  --profile authenticated --bearer "$THROWAWAY_TOKEN"
```

KeyLeak does not upload reports to a hosted service. Values are redacted in
normalized reports by default. A proxy can see the scan traffic routed through
it, so use a trusted local proxy rather than an unknown public service. Read the
[security model](SECURITY_MODEL.md) before scanning sensitive targets.
