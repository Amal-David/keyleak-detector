# KeyLeak Detector

**Find credentials in build logs, release packages and running web apps. Check what your Supabase and Firebase clients expose.**

[![PyPI](https://img.shields.io/pypi/v/keyleak-detector?color=34d399&logo=python&logoColor=white)](https://pypi.org/project/keyleak-detector/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/Amal-David/keyleak-detector/blob/main/LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/Amal-David/keyleak-detector?style=flat&logo=github)](https://github.com/Amal-David/keyleak-detector)

A build step can put a secret into a package or a log even when the repository is clean. KeyLeak checks each of those places locally. Rules recognize provider formats. Two optional CPU classifiers share **192,086 bytes of learned weights** and use nearby text to flag possible passwords, passphrases and application-specific credentials. Both preserve rule findings.

[Live log example](#watch-a-build-without-copying-its-output) · [Use cases](#where-the-model-helps) · [Benchmark results and data](docs/benchmarks/README.md) · [Release formats](docs/BINARY_ARTIFACT_SCANNING.md#inspect-a-release)

![KeyLeak scan ending in BLOCK SHIP](https://raw.githubusercontent.com/Amal-David/keyleak-detector/main/docs/assets/keyleak-demo.gif)

[Website](https://keyleakdetector.com) · [Chrome Web Store](https://chromewebstore.google.com/detail/keyleak-detector/ildodbfchnbmndkcijllpmihcbfchgdl) · [All commands](https://github.com/Amal-David/keyleak-detector/blob/main/docs/SCANNER_WORKFLOWS.md) · [Security model](https://github.com/Amal-David/keyleak-detector/blob/main/docs/SECURITY_MODEL.md)

## Quick start

Use Python 3.12 or newer. For `guard`, `inspect` and the local model, install from this branch. The published 0.9.1 package predates these commands.

```bash
python -m pip install .
keyleak demo      # try it on a sample with fake keys
keyleak local .   # scan the current folder
```

To scan a running app, install the browser once, then give it a URL you own:

```bash
python -m playwright install chromium
keyleak browser-scan https://your-app.example
```

## Watch a build without copying its output

Pipe the build's stdout and stderr to KeyLeak. In Bash, `pipefail` keeps a failed build from looking successful when the scan passes.

```bash
set -o pipefail
./build.sh 2>&1 | keyleak --offline guard --context-model --fail-on medium
```

An alert appears as soon as the matching line arrives. For example, a possible password on line 42 produces

```json
{"event": "finding", "line": 42, "detector_id": "leak.context_credential", "severity": "medium"}
```

The JSON Lines output omits input text, credential values and snippets. At the end of the stream, KeyLeak emits a summary and exits with code 2 if the threshold was met or coverage was incomplete. It does not erase logs already stored by the producer. [Stream limits and event format](docs/REPORT_FORMAT.md#guard-json-lines)

## Where the model helps

| Situation | What to look for | Local check |
| --- | --- | --- |
| CI build or test run | A debug print that includes a password | `keyleak --offline guard --context-model` |
| Support bundle before handoff | A one-time code or passphrase in a diagnostic transcript | `keyleak --offline inspect support.zip --context-model` |
| Coding agent traces | A tool response that quotes a credential | `keyleak --offline local ./traces --context-model` |
| Mobile release | Secrets in text assets and recognized provider keys in DEX strings | `keyleak --offline inspect app.aab --context-model` |
| Package publishing | A build-time secret left in the shipped configuration | `keyleak --offline inspect package.tgz --context-model` |
| Internal Java service | A hardcoded database password in a nested JAR's properties file | `keyleak --offline inspect service.war --context-model` |
| Desktop editor add-on | Keys embedded in bundled JavaScript or source maps | `keyleak --offline inspect plugin.vsix --context-model` |

Choose one model for `local`, `guard` or `inspect`. Omit both flags for rules only.

- `--context-model` runs v4. Start here for general text review.
- `--hybrid-model` adds hand-written weights that distinguish a literal login argument from a reference such as a secret-store lookup. Try it when reviewing configuration files or build output. It can dismiss a real credential stored under a misleading field name.

```bash
keyleak --offline inspect release.zip --hybrid-model --json
keyleak --offline guard --hybrid-model --fail-on medium < build.log
```

For provider-specific checks, install `python -m pip install '.[formats]'` and add `--provider-formats`. This extra uses [Redact Secret](https://github.com/redact-secret/redact-secret) locally. It narrows either classifier to passwords, phrases and short authentication codes. That can miss unfamiliar tokens.

The model runs on text, including reconstructed source maps. The browser app, Chrome extension and binary string checks use rules. Treat any report as a review aid. It cannot certify that a file is safe to share.

## Measured results

On [3,000 fresh synthetic documents](docs/benchmarks/README.md#hybrid-v1), hybrid v1 matched **1,204 of 1,570 targets exactly**, up from 1,185 with v4. It flagged 18 of 1,600 benign documents, down from 48. All 30 cleared alerts came from variations of one Go lookup. On a separate public eGemma benchmark, the hybrid found eight more positive lines and flagged five more negative lines than v4.

The optional **KeyLeak GBT v4** runs locally on CPU. Its 192,086 bytes of weights include 260 new trees that judge whether a literal belongs to a credential field or refers to something nearby, such as its name or fingerprint. No extra inference dependency is required.

On [two new blind synthetic sets](docs/benchmarks/README.md#complete-credential-matches), v4 matched **715 of 1,140 credentials exactly**, up from 683 with v3. It flagged 60 of 1,476 benign documents, down from 75. Code and configuration improved from 477 to 493 exact matches out of 624. Notes and logs were harder, with 222 of 516 exact matches. The scanner cleared 20 false alarms there and introduced five.

On [3,851 generated snippets](docs/benchmarks/README.md#generated-text-and-lookalikes), v4 found 1,474 of 2,144 positive lines, up from 1,380. It flagged 23 negative lines, up from 13. A line hit can cover the wrong part of a value. Use these results to choose a configuration for evaluation on your own approved data.

The built-in rules run first. The model can add or remove uncertain model leads. It cannot suppress a provider-rule finding. The shared bearer-token rule covers punctuation and padding in [720 synthetic header cases](docs/benchmarks/README.md#release-and-log-coverage).

### Experimental models

The [earlier weight-space study](scripts/weight_lab/README.md) compares v4 with a directly programmed integer network, a character CNN, a sequence tagger and two student models. The selected add-on found three more exact matches across 1,482 synthetic targets and kept the same 43 control alerts on 1,692 benign documents. Those experiments run separately from the CLI.

## Pick a way to run it

| You want to | Use |
| --- | --- |
| Check a project before release | `keyleak local . --launch-profile launch-gate --fail-on high` |
| Inspect a built release without running it | `keyleak --offline inspect app.apk --json` |
| Inspect your published npm package | `keyleak inspect npm:@scope/name@1.2.3 --authorized` |
| Check a live site or preview | `keyleak browser-scan <url>` |
| See findings as you browse your app | [Chrome extension](https://chromewebstore.google.com/detail/keyleak-detector/ildodbfchnbmndkcijllpmihcbfchgdl) |
| Block a pull request that leaks a key | [GitHub Action](#ci) |
| Let a coding agent run the checks | [Agent skill](#ai-agent-skill) |
| Scan pasted text or files without Python | [Browser app, served locally](https://github.com/Amal-David/keyleak-detector/blob/main/docs/BROWSER_APP.md) |

`keyleak local` skips `node_modules` and the root `dist/` folder by default. Add `--scan-dist` to check a finished build.

[`keyleak inspect`](docs/BINARY_ARTIFACT_SCANNING.md#inspect-a-release) reads files, directories and release archives without running them. Only an explicit `npm:` target contacts the public registry. Use a local tarball for private packages. Check the coverage summary for skipped files and limits.

## What it finds

| Area | Examples |
| --- | --- |
| API keys and tokens | OpenAI, Anthropic, Gemini, AWS, Stripe, GitHub, GitLab, Slack, npm, PyPI, SendGrid |
| Cloud and deployment credentials | DigitalOcean, Doppler, Neon, RubyGems, SonarQube, Trigger.dev |
| Application credentials | Google OAuth client secrets, PostHog personal and project secrets, Postman API and collection keys, Resend |
| Other credentials | Database URLs, private keys, JWTs, secrets in MCP configs |
| Backend access | Supabase, Firebase, Appwrite, PocketBase, and Convex configuration and access-control issues |
| Supply chain | Risky npm lifecycle hooks and git dependencies, unsafe GitHub Actions settings |

Opt-in application-security checks report leads to review, not confirmed exploits.

## Reading the result

File and site reports include a verdict such as `BLOCK SHIP`, coverage, findings and a command to repeat the scan. Each finding has a severity, redacted evidence and fix steps. For a stream alert, run `keyleak explain <detector_id>` for remediation.

- Reports: add `--markdown`, `--html`, `--json`, or `--sarif`.
- Exit code: `2` when a finding reaches `--fail-on` or coverage is incomplete.
- Pattern matches are not proof that a key works. Check them before you act.

To pass results to another tool, see the [offline integration examples](https://github.com/Amal-David/keyleak-detector/blob/main/docs/integrations/README.md).

## Safe use

- Scan only systems you own or have permission to test.
- `--baas-validate` is off by default. It sends read-only requests to the app's own Supabase or Firebase project, using the key found in the app, to see whether data is open. Use it only when you are authorized.
- Apart from that, detected keys are never sent to their provider to check whether they are live. Details: [security model](https://github.com/Amal-David/keyleak-detector/blob/main/docs/SECURITY_MODEL.md).

## CI

```yaml
- uses: actions/checkout@v4
- uses: Amal-David/keyleak-detector@v0.9.1
  with:
    mode: local
    fail-on: high
```

Browser mode, SARIF upload, and preview-deployment examples: [GitHub Action guide](https://github.com/Amal-David/keyleak-detector/blob/main/docs/github-action.md).

## AI agent skill

Use the portable [`keyleak` skill](https://github.com/Amal-David/keyleak-detector/blob/main/skills/keyleak/SKILL.md) from Claude Code,
Codex, Oh My Pi (OMP), or another Agent Skills-compatible host. It guides local
secret checks, artifact inspection, report triage, and verification of fixes
with redacted evidence and explicit coverage.

From a trusted checkout, install it into the project your agent is reviewing:

```bash
python scripts/install_agent_skill.py --agent claude --project /path/to/your-project
```

Choose `--agent codex` or `--agent omp` for those hosts. The installer copies
instructions only; install the KeyLeak CLI separately. See the [agent skill
guide](https://github.com/Amal-David/keyleak-detector/blob/main/docs/AGENT_SKILLS.md) for user-wide installation, invocation commands,
example requests, the versioned skill download, and host documentation.

## More

- [Scanner workflows](https://github.com/Amal-David/keyleak-detector/blob/main/docs/SCANNER_WORKFLOWS.md): every command, coverage options, verdicts, exit codes
- [Chrome extension](https://github.com/Amal-David/keyleak-detector/blob/main/docs/CHROME_EXTENSION.md): unpacked ZIP, native host, permissions
- [Browser app](https://github.com/Amal-David/keyleak-detector/blob/main/docs/BROWSER_APP.md)
- [Binary and archive scanning](https://github.com/Amal-David/keyleak-detector/blob/main/docs/BINARY_ARTIFACT_SCANNING.md)
- [Agent runbook and skills](https://github.com/Amal-David/keyleak-detector/blob/main/docs/AGENT_SCAN_HOWTO.md) and [integration audit](https://github.com/Amal-David/keyleak-detector/blob/main/docs/AGENT_INTEGRATION_AUDIT.md)
- [Python secret serialization review](https://github.com/Amal-David/keyleak-detector/blob/main/docs/SERIALIZATION_REVIEW.md)
- [PHP patch assessment and incident checks](https://github.com/Amal-David/keyleak-detector/blob/main/docs/OCTOBER_2026_INCIDENTS.md)
- [Convex support](https://github.com/Amal-David/keyleak-detector/blob/main/docs/CONVEX_SUPPORT.md)
- [Releases and packaging](https://github.com/Amal-David/keyleak-detector/blob/main/docs/DISTRIBUTION.md) and [changelog](https://github.com/Amal-David/keyleak-detector/blob/main/CHANGELOG.md)

## Contributing, security, license

See [CONTRIBUTING.md](https://github.com/Amal-David/keyleak-detector/blob/main/CONTRIBUTING.md) to set up a checkout and add detectors. Report vulnerabilities privately through [SECURITY.md](https://github.com/Amal-David/keyleak-detector/blob/main/SECURITY.md); review ownership is in [MAINTAINERS.md](https://github.com/Amal-David/keyleak-detector/blob/main/MAINTAINERS.md). MIT licensed: [LICENSE](https://github.com/Amal-David/keyleak-detector/blob/main/LICENSE).
