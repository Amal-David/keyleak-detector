# KeyLeak Detector

**Find the API keys and open Supabase/Firebase tables your live web app exposes.**

[![PyPI](https://img.shields.io/pypi/v/keyleak-detector?color=34d399&logo=python&logoColor=white)](https://pypi.org/project/keyleak-detector/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/Amal-David/keyleak-detector/blob/main/LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/Amal-David/keyleak-detector?style=flat&logo=github)](https://github.com/Amal-David/keyleak-detector)

A key can be missing from your source code and still reach every visitor, through a JavaScript bundle, a source map, or an API response. KeyLeak checks your files and the running app, then tells you what leaked, where, and how to fix it. Key values are redacted and reports stay on your machine.

![KeyLeak scan ending in BLOCK SHIP](https://raw.githubusercontent.com/Amal-David/keyleak-detector/main/docs/assets/keyleak-demo.gif)

[Website](https://keyleakdetector.com) · [Chrome Web Store](https://chromewebstore.google.com/detail/keyleak-detector/ildodbfchnbmndkcijllpmihcbfchgdl) · [All commands](https://github.com/Amal-David/keyleak-detector/blob/main/docs/SCANNER_WORKFLOWS.md) · [Security model](https://github.com/Amal-David/keyleak-detector/blob/main/docs/SECURITY_MODEL.md)

## Quick start

Needs Python 3.12 or newer. Older Pythons install the outdated 0.5.0 release.

```bash
pip install keyleak-detector
keyleak demo      # try it on a sample with fake keys
keyleak local .   # scan the current folder
```

To scan a running app, install the browser once, then give it a URL you own:

```bash
python -m playwright install chromium
keyleak browser-scan https://your-app.example
```

## Pick a way to run it

| You want to | Use |
| --- | --- |
| Check a project before release | `keyleak local . --launch-profile launch-gate --fail-on high` |
| Check a live site or preview | `keyleak browser-scan <url>` |
| See findings as you browse your app | [Chrome extension](https://chromewebstore.google.com/detail/keyleak-detector/ildodbfchnbmndkcijllpmihcbfchgdl) |
| Block a pull request that leaks a key | [GitHub Action](#ci) |
| Let a coding agent run the checks | [Agent skill](#ai-agent-skill) |
| Scan pasted text or files without Python | [Browser app, served locally](https://github.com/Amal-David/keyleak-detector/blob/main/docs/BROWSER_APP.md) |

`keyleak local` skips `node_modules` and the root `dist/` folder by default. Add `--scan-dist` to check a finished build.

## What it finds

| Area | Examples |
| --- | --- |
| API keys and tokens | OpenAI, Anthropic, Gemini, AWS, Stripe, GitHub, GitLab, Slack, npm, PyPI, SendGrid |
| Other credentials | Database URLs, private keys, JWTs, secrets in MCP configs |
| Backend access | Supabase, Firebase, Appwrite, PocketBase, and Convex configuration and access-control issues |
| Supply chain | Risky npm lifecycle hooks and git dependencies, unsafe GitHub Actions settings |

Opt-in application-security checks report leads to review, not confirmed exploits.

## Reading the result

A scan ends in a verdict such as `BLOCK SHIP`, followed by its coverage and the findings. Each finding has a severity, a redacted value, and fix steps. The report also gives a command to re-test.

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
