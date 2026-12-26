# Running a KeyLeak Scan — Agent How-To

A self-contained runbook for an AI agent (or a human) dropped into this repo with the
task "scan something for leaked secrets." It covers environment setup, choosing the
right command, running it, and interpreting the result — including the false-positive
patterns that trip up a naive read of the output.

> **Authorization first.** Only scan assets you own or are explicitly authorized to
> test. `site-scan` enumerates subdomains and crawls live pages; `--baas-validate`
> sends *active* probes to detected Supabase/Firebase endpoints. Treat it like any
> other active security tool.

## Local checks before sharing an artifact

From this source checkout, use the smallest command that covers the input. For a transcript or diagnostic ZIP you have permission to review, try

```bash
poetry run keyleak --offline guard --context-model --fail-on medium < session.log
poetry run keyleak --offline inspect diagnostics.zip --context-model --json
```

The first command streams alert metadata and never forwards the original lines. The second reports locations in the package. Look for a final summary or complete coverage, check every gap and keep the original input private. For possible model findings use `keyleak explain leak.context_credential`. Only an authorized operator can decide whether to share the source material.

See the [input and output limits](REPORT_FORMAT.md#guard-json-lines) and [model measurements](benchmarks/README.md).

---

## TL;DR — the comprehensive live scan

```bash
# From the repo root, after setup (see Step 1):
poetry run keyleak audit example.com \
  --intent security-audit \
  --depth exploit-validation \
  --authorized-scope "owned domain + staging accounts" \
  --attest-network-scope \
  --include-subdomains \
  --json
```

This classifies the target, records an audit plan, runs the right deterministic
scanner (`local`, `archive`, `browser-scan`, or `site-scan`), writes redacted
artifacts to the absolute artifact directory emitted as `artifact_dir` (by
default, `.keyleak/audits/<timestamp>-<target>-<run-id>/` resolved from the
working directory), and reports skipped
exploit-validation phases honestly. A domain audit is exact-host by default; add
`--include-subdomains` only when the stated authorization covers registrable-domain
discovery and crawling.

---

## Step 1 — Set up the environment (pick ONE)

The CLI entry point is `keyleak` (defined in `pyproject.toml` → `keyleak.cli:main`).
You get that command after any install path below. All scanning modes that touch a
live site need a Playwright browser binary, so install Chromium too.

```bash
# Poetry (canonical)
poetry install
poetry run playwright install chromium

# uv
uv sync
uv run playwright install chromium

# pip + venv
python -m venv venv && source venv/bin/activate
pip install -e .
python -m playwright install chromium
```

### No-install fallback (run straight from a checkout)

If you can't or don't want to install the package but the dependencies are importable
(e.g. an existing `venv/` is present), invoke the CLI module directly from the repo
root — there is no `python -m keyleak` entry, so call `main()`:

```bash
./venv/bin/python -c "import sys; from keyleak.cli import main; sys.exit(main())" \
  site-scan example.com --launch-profile full --json > report.json
```

Everywhere below, `keyleak <args>` is shorthand for `poetry run keyleak <args>` or the
fallback launcher above.

---

## Step 2 — Preflight with `doctor`

```bash
keyleak doctor
```

`doctor` checks Python, Playwright, mitmproxy, Node, loopback network, and the
allowlist file, and prints a `fix:` line for each failure. A common one on a partial
checkout:

```text
[✗] keyleak-imports: Missing modules: yaml
    fix: Run `pip install -e .` (or `poetry install`) from the repo root.
```

That means dependencies aren't fully installed. A scan mode may still run if its code
path doesn't import the missing module — but don't trust a green result from a red
`doctor`. Fix the environment first.

---

## Step 3 — Pick the right command

| Goal | Command | Notes |
|---|---|---|
| Let KeyLeak pick the right workflow and persist audit artifacts | `keyleak audit <target>` | Preferred for agents and OSS users. Supports local path, archive, URL, or domain. |
| Scan a **local repo / build artifacts** for secrets, MCP/CI configs, source maps | `keyleak local <path>` | No network. Fastest. Good for CI / pre-merge gates. |
| Scan **one live page or SPA** | `keyleak browser-scan <url>` | Headless Playwright injects the analyzer into a single URL. |
| Scan a **whole domain** (subdomains + crawl) | `keyleak site-scan <domain>` | The comprehensive live option. Bounded by `--depth` / `--max-pages` / `--max-subdomains`. |
| Scan a deployment **archive** (tar/zip/dir) | `keyleak archive <path>` | Emits a chain-of-custody envelope. |
| Scan via the **Flask web bridge** (mitmproxy capture) | `keyleak scan <url> --server http://127.0.0.1:5002` | Start `python app.py` first. |
| Audit **this repo's own** supply-chain hygiene | `keyleak self-audit .` | Tag pins, dangerous workflow triggers, lockfile, CODEOWNERS. |

For "run a security audit", "vulnerability detection", "bug bounty scan", "check
this app/repo", or "is this exploitable?", the answer is **`keyleak audit`**.
Use the lower-level commands only when the user explicitly asks for that scanner.

---

## Step 4 — Run the comprehensive audit

```bash
keyleak audit example.com \
  --intent security-audit \
  --depth exploit-validation \
  --authorized-scope "owned domain + staging accounts" \
  --attest-network-scope \
  --include-subdomains \
  --max-pages 100 \
  --max-subdomains 25 \
  --scan-budget 30 \
  --fail-on low \
  --json
```

`security-audit` and `bug-bounty` default to `--depth exploit-validation`; `ship`
defaults to `--depth active`. Active network scans and exploit-validation refuse
to run unless both `--authorized-scope` and `--attest-network-scope` are present.
The scope text is an operator attestation, not independent technical proof of
authorization. `--plan` produces a redacted plan without scanning, navigating, or
installing tooling. The audit command intentionally does not accept raw credentials
on the command line; its two-user access-control comparison remains explicitly
unavailable until a non-command-line credential handoff is implemented.

Use `--assessment-mode blue-team` to frame the summary around defensive posture and
remediation, `--assessment-mode red-team` for bounded attacker-perspective exposure
questions, or the default `balanced` view for both. This changes the plan and
summary framing only; it never expands the allowed tools or network permissions.
An `--auth-state` file is supported only for an exact URL/host audit; the command
refuses it with `--include-subdomains` rather than silently losing authentication.

The audit writes:

- `audit-plan.json`
- `report.json`
- `findings.jsonl`
- `coverage.json`
- `evidence-ledger.json`
- `summary.md`

These artifacts are redacted. They must not contain raw auth headers, cookies,
bearer tokens, browser payloads, or raw secrets.

### Lower-level equivalent

```bash
keyleak site-scan example.com \
  --launch-profile full \
  --depth 3 --max-pages 100 --max-subdomains 25 \
  --baas-validate \
  --scan-budget 30 \
  --fail-on low \
  --json > report.json
```

- It can take several minutes (per-page budget × pages × hosts). Run it in the
  background / with a generous timeout and watch the `[keyleak] Scanning [n/N] ...`
  progress on stderr.
- `--json` is written to **stdout**; progress goes to **stderr**. Redirect stdout to a
  file (`> report.json`) and let progress print, or capture both separately.
- `--baas-validate` sends active probes. Drop it if you only want passive detection.

---

## Step 5 — Launch profiles & detector packs

`--launch-profile` selects which packs run (source of truth: `keyleak/detectors.py`).

| Profile | Packs enabled |
|---|---|
| `launch-gate` (default) | `leak` |
| `local-dev` | `leak` |
| `bug-bounty` | `leak`, `appsec`, `access-control`, `baas` |
| `ci` | `leak`, `appsec`, `access-control`, `baas` |
| `full` | **all**: `leak`, `appsec`, `access-control`, `correctness`, `housekeeping`, `baas` |

| Pack | Finds |
|---|---|
| `leak` | Secrets, exposed config, source maps, browser-visible leak signals |
| `appsec` | SQL injection, XSS, auth-bypass leads |
| `access-control` | IDOR, missing tenant checks, ownership-check leads |
| `correctness` | N+1, regressions, off-by-one, timezone/date, semantic config leads |
| `housekeeping` | Missing tests, dead code, stale comments/docs |
| `baas` | BaaS misconfig: open tables, exposed admin logic, storage, RPC abuse |

Use `--launch-profile full` for "comprehensive." Override precisely with
`--packs leak,baas` if you only want specific packs.

---

## Step 6 — Output formats (and how to get several from one crawl)

`--json`, `--sarif`, `--markdown`, and `--html` are **mutually exclusive** and each
prints to stdout. Don't re-crawl a live site just to change format — emit `--json`
once, then render the rest from the saved report:

```python
import json
from keyleak.models import ScanReport
from keyleak.reporting import format_html, format_markdown, report_to_text

report = ScanReport.from_dict(json.load(open("report.json")))
open("report.html", "w").write(format_html(report))
open("report.md", "w").write(format_markdown(report))
print(report_to_text(report))   # terminal summary
```

---

## Step 7 — Interpret the result

The report carries a top-level `verdict` (`SAFE_TO_SHIP`, `REVIEW`, or `BLOCK_SHIP`), a `summary` with
per-severity counts, a `pack_summary`, the `subdomains` and `scanned_urls` covered, and
`provenance` (which URLs each finding appeared on).

Audit reports also include `audit_plan`, `audit_coverage`, `validation_attempts`,
`skipped_phases`, `operator_attestation`, `artifact_dir`, and `next_probes`.
`audit_coverage` is explicitly incomplete when any phase is skipped, blocked, or
failed. URL/browser coverage guards the initial request, redirects, subresources,
and WebSocket connections against localhost, private networks, and metadata
endpoints.
Validation vocabulary is strict: `lead` means a plausible static/passive signal,
`validated` means deterministic evidence supports the finding, and `confirmed`
means active probe or exploit-validation evidence confirmed impact.
`public_by_design` marks a key the provider intends to ship to browsers (a Firebase
web config key, a Google Maps JavaScript key, a Supabase anon or publishable key).
These are reported as `low`: the thing to check is the access control behind the
key, not the key's secrecy.

**Exit codes** are driven by `--fail-on` (`low`/`medium`/`high`/`critical`):

| Exit | Meaning |
|---|---|
| `0` | No finding at or above the `--fail-on` threshold |
| `2` | At least one finding met the threshold, or file coverage was incomplete (gate should fail) |
| `1` | The scan errored (bad target, Playwright missing, etc.), or an `audit` phase did not complete |

For a CI gate use `--fail-on high`; to *see everything* during analysis use
`--fail-on low` (so the exit code reflects "found something") and read the report.

> If you append another shell command after the scan (e.g. `; echo done`), that
> command's exit code — not the scanner's — is what the shell reports. Check
> `report.json`'s `summary`/`verdict`, not just `$?`, when chaining.

---

## Step 8 — Triage: known false-positive / over-escalation patterns

A `BLOCK_SHIP` verdict is a prompt to investigate, not a confirmed breach. Always read
the **reported file and line, and the live context,** before reporting a finding as real.

- **Google `AIza…` keys in a `firebaseConfig`.** The `AIza…` prefix is shared by
  Firebase **Web** API keys and Gemini/Google API keys, so the same token can fire as
  both `baas.firebase_client_config` *and* `leak.gemini_api_key`. When the key sits
  next to Firebase config fields (`authDomain`, `storageBucket`, `messagingSenderId`)
  or in a Maps JavaScript URL, both findings are `low` and `public_by_design`. In
  other client-side files the Gemini finding is only softened to medium, and a bare
  key stays critical. A key sitting inside a `firebaseConfig` (`apiKey`, `authDomain`,
  `projectId`, `appId`) is a Firebase **Web** key, which Google designs to ship
  publicly in every client — it identifies the project, it is not a credential. The
  "critical Gemini leak" is usually an over-escalation of that same key. The *real*
  hardening action is to confirm the key has **API key restrictions** (HTTP-referrer
  allowlist + restrict to the APIs you actually use) and that **Firestore/Storage
  Security Rules** are locked down — the public key is only dangerous if it's
  unrestricted or the rules are open.
- **Fixture / example / test paths.** `.env.example`, `/fixtures/`, `/tests/`,
  `compose.dev.yml` and similar are hidden by default, and the report says how
  many findings that covers. Use `--no-default-suppressions` to see them; don't
  report them as live leaks. Provider-shaped keys there are shown at medium
  severity: check whether each one is live.
- **Same secret on many pages.** Check `provenance` — one bundled key reused across N
  routes is one finding, not N.

When in doubt, fetch the live URL and look at the surrounding code before escalating.

---

## Step 9 — Suppress known/expected findings

- `--allowlist <file>` — suppress known-OK findings (YAML, JSON or line-based). The
  CLI loads no allowlist by itself. The GitHub Action passes
  `keyleak-allowlist.yaml` when the file exists; see the
  [YAML format](github-action.md#allowlist-file).
- `--baseline <prev-report.json>` — suppress everything already present in a previous
  report, so you only see *new* exposures (pairs well with `keyleak diff`). Set
  `KEYLEAK_FINDING_FINGERPRINT_KEY` for both runs to match individual keys; without
  it, a baselined finding covers the same detector in the same file, and `keyleak
  diff` matches by detector and file.
- `--no-default-suppressions` — turn OFF the built-in fixture-path suppressions.

---

## Command quick reference

```bash
keyleak doctor                                   # environment preflight
keyleak local . --launch-profile launch-gate --fail-on high   # local pre-merge gate
keyleak self-audit . --fail-on high              # this repo's supply-chain hygiene
keyleak browser-scan https://app.example.com --html > report.html   # one live SPA
keyleak site-scan example.com --launch-profile full --baas-validate --json > report.json
keyleak explain leak.gemini_api_key              # remediation card for a detector
keyleak diff baseline.json current.json          # only findings new since baseline
```

See `CONTRIBUTING.md` for contribution conventions and `docs/DETECTOR_AUTHORING.md`
for adding detectors.

## Capability discovery and agent skills

Discover supported checks and their limits without starting a scan:

```bash
keyleak capabilities --json
```

Scan agent assets in the current directory:

```bash
keyleak local . --include agent-assets --packs leak --json
```

The scan checks skill instructions, agent rules, MCP configuration and
common scripts/config files under agent directories for credential patterns. It does
not execute those files or certify prompt-injection resistance.

Available skills: [audit planning](../.codex/skills/keyleak-audit/SKILL.md),
[local review](../.codex/skills/keyleak-local-review/SKILL.md),
[agent assets](../.codex/skills/keyleak-agent-assets/SKILL.md), and
[report triage](../.codex/skills/keyleak-report-triage/SKILL.md).
Review and copy a selected skill directory into your agent host's supported skills
directory. These skills require KeyLeak on PATH and are distributed through the
repository, not automatically installed by pip.

See the [flow audit and ecosystem comparison](AGENT_INTEGRATION_AUDIT.md) for
implementation evidence, positioning, validation limits and follow-up work.
