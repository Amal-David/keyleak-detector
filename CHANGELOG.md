# Changelog

All notable changes to KeyLeak Detector are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project aims to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `keyleak guard` reads UTF-8 records from a pipe, emits JSONL alerts without source text, and reports skipped records and gate status at EOF.
- `keyleak inspect` scans local release packages and authorized public npm releases. It verifies npm integrity before unpacking, never runs install hooks and reports incomplete coverage.
- `local`, `guard` and `inspect` accept an offline context classifier and an optional Redact Secret format checker. See the [benchmark methods and results](docs/benchmarks/README.md).
- The CLI, browser app and Chrome extension recognize 12 additional credential formats across ten providers.
- The benchmark runner compares frozen targets and individual controls across revisions. It supports the Tamarillo, Weio and Secret Scan Corpus synthetic datasets and a separate 14,040-file robustness check.

### Changed

- The local classifier recognizes typed assignments, named arguments, additional setter calls, XML attributes and localized password labels. It suppresses common metadata and interpolation references. Direct mixed-case assignments with digits can qualify at a lower decision margin. The weights and default CLI severity gate are unchanged.
- Paired benchmarks reject mismatched scorers, inconsistent totals and new unrelated findings on positive records.
- `guard` checks terminal-colored lines with and without style codes. It applies the same limit of 100 findings to the combined results.
- `inspect` checks supported configuration files in bundled dependencies, nested builds and metadata shipped inside archives. Local scans reconstruct embedded originals from standalone source maps and report incomplete maps.
- Binary scanning reads supported Android DEX string tables and accepts individual binaries up to 32 MiB within the 100 MiB aggregate limit. Nested ZIP-based packages use the shared archive budgets.

### Security

- The shared bearer-token rule includes punctuation and trailing padding, closing a gap where redaction could leave part of a token visible.

- Local reports mask recognized provider tokens in file names, archive labels and replay metadata. The browser extension also scrubs stored tab URLs and source labels when it starts.
- A failed format check or an invalid match range marks coverage incomplete without copying the checker's exception text into a report.

## [0.9.1] — 2026-12-25

A fix release: reports could show keys and passwords from the text around a
finding, and several cases looked safe with a leak present. The Chrome extension
version is 1.4.1.

### Security

- Reports no longer quote the text around a finding. In 0.9.0 and earlier,
  JSON, archive and audit reports masked only the finding's own key, so another
  key or password nearby could appear in full. `evidence.snippet` now holds the
  variable name and the redacted value. Review reports you have shared, including
  JSON that the GitHub Action uploaded, and rotate any key that appears in them.
  Commands that read an older report mask the keys they recognise in it.
- A provider key anywhere in a web address is masked in reports, whatever the
  parameter is called.

### Added

- Supabase `sb_secret_` keys are detected. A legacy `service_role` key is now
  critical in local, browser and extension scans; it was medium.
- `browser-scan` reads the source maps that a page's scripts name, when they are
  on the same origin, and scans the original sources inside them.
- `keyleak --version`. `keyleak local` scans the current folder when no path is
  given. `keyleak explain` accepts the short name that reports print.

### Changed

- Text output gives the line number and first fix step for each finding, and the
  HTML report says where each one was found.
- The GitHub Action log lists each scan's findings with file, line and fix.
- `docker-compose.yml` and `compose.yml` are checked like any other config. The
  `compose.dev.*` and `compose.test.*` files keep the quieter treatment.
- `self-audit` rates an action pinned to a tag medium, as `local` does. The
  documented Action workflow no longer fails its own check.

### Fixed

- An AWS secret key on the line after its access key ID is found when its name
  does not mention AWS, as in a Terraform provider block.
- `browser-scan` scans a page that never finishes loading or never stops making
  requests, and marks the coverage incomplete; it used to time out without a
  report. A dead port, an
  untrusted certificate and a timeout each get their own message.
- A key with a custom name in an indented `mcpServers` config is found; it was
  found only when the JSON was on one line.
- `keyleak audit` can pass on a clean repository, and a Firebase, Appwrite or
  PocketBase app no longer fails only because KeyLeak has no database audit for
  that provider.
- `keyleak diff` without a fingerprint key matches findings by detector and file
  and reports the extra ones. It used to report every finding as new.
- Re-test commands for `self-audit` and `audit` run the same check again.
- A missing path, an address without `https://` and an empty folder each say what
  to do next. `doctor` warns when Chromium is not installed.
- Local scans skip `.keyleak/`, and audits add a `.gitignore` to
  `.keyleak/audits/`, so a scan no longer reports findings in earlier audit
  output and `git add` does not pick it up.
- Chrome extension: a leak stays listed when a single-page app changes route, a
  reload scans the current script instead of a cached copy, and leaks from a full
  scan count towards the verdict and every export. Each case could show SAFE TO
  SHIP with a leak present.
- Chrome extension: a page shown again with Back or Forward is rescanned, and a
  script the extension cannot read makes the verdict REVIEW instead of SAFE TO SHIP.
- Chrome extension: HTML comments are scanned, an open popup updates by itself,
  findings come before coverage details, and RESTORE SUPPRESSED undoes SUPPRESS ID.
  Before results arrive the popup says CHECKING.

## [0.9.0] — 2026-12-25

An accuracy and agent-use release: scans check every text file for keys, report
fewer false alarms, and come with a portable skill for coding agents. Expect new
findings on the first run. The Chrome extension release is v1.4.0 and is
distributed separately.

### Added

- A portable `keyleak` Agent Skill for local credential review, artifact scans,
  report triage, and remediation checks, with installation instructions for
  Claude Code, Codex, and Oh My Pi.
- Versioned native report metadata describing the producing scanner, coverage,
  and the availability of stable finding fingerprints.
- A versioned, allowlisted agent-skill ZIP with its copy installer, documentation,
  and release checksums, plus pinned Skills CLI installation instructions.
- Reproducible synthetic offline evidence examples and contribution plans for
  DefectDojo report imports and ARTEX evidence review.

### Changed

- Local scans check every text file for credentials, whatever its name.
  Before, most source and config files (`.ts`, `.py`, `.go`, `.tf`, `.sh`, …)
  were counted as scanned without being checked for provider keys. Expect new
  findings on the first run.
- Provider-shaped keys in test, example, docs and compose paths are reported at
  medium severity for review instead of being hidden. Other findings there stay
  hidden, and every report now states how many.
- Default path rules match whole path segments below the scan root. A checkout
  under `demo/`, or a file named `latest_config.js`, no longer hides findings.
  `.env.local`, `.env.dev`, `.env.development` and `.envrc` are no longer
  treated as examples.
- A baseline finding suppresses the same finding, or without fingerprints the
  same detector in the same file. Before, one baselined key hid every later key
  of that type in the repository.
- Allowlist entries that set several of `detector`, `type` and
  `source_contains` apply only where all of them match. An empty rule such as
  `source:` is an error; it used to suppress everything. An entry with a
  `fingerprint` matches only that finding and needs
  `KEYLEAK_FINDING_FINGERPRINT_KEY` to be set; before, its `detector` hid every
  finding of that type.

### Fixed

- `keyleak demo` works in an installed package. Its sample files were left out.
- Browser scans no longer report a 403, 503 or other error page as safe to ship.
- Browser scans read response bodies up to 10 MiB instead of 2 MiB, and report
  incomplete coverage when a body could not be read.
- Browser scans apply the same entropy, placeholder and local-address filters as
  file scans, report every match in a page or storage value, and list a key
  once when it appears in both the document and its response.
- A server-side Google key such as `GEMINI_API_KEY` is critical again; only
  Firebase, Maps and similar browser contexts lower it.
- URL logins are judged by their password, so short user names are found and
  `${TOKEN}` placeholders are ignored.
- Provider tokens match case-sensitively, and the SQL injection, logged secret,
  XSS, auth bypass, tenant check, prompt injection, webhook, GraphQL and BaaS
  rules no longer fire on ordinary code. Direct-object and client-side admin
  checks are low severity.
- Admin endpoint probes ignore sites that answer every path the same way.
- Install scripts that only load a file from their own package, as core-js does,
  are not flagged, and Apache's default 404 page is not reported as an unclaimed
  Unbounce domain.
- SARIF exports preserve original severity, confidence, validation status, and
  redacted evidence. Report imports and diffs retain coverage limitations rather
  than presenting a partial assessment as complete.
- SARIF re-exports retain per-run provenance and original file coverage when an
  invocation fails. Invalid numeric, structured remediation, and pack metadata
  inputs return a bounded import error.
- Text, Markdown, and HTML coverage summaries handle malformed database-audit
  metadata without failing.

### Browser app

- A file that contains a cloud-storage link is scanned. Before, it was skipped
  and reported as a coverage gap.

### Chrome extension 1.4.0 — 2026-12-25

- Sites on shared hosts such as `vercel.app`, `cloudfront.net` and
  `github.io` are scanned. Provider and vendor domains are matched by host, so
  `netflix.com` is no longer taken for `x.com`.
- One storage link or signed URL in a script no longer hides every key in it.
  Only the signed URL itself is skipped. Meta tags are scanned.
- Error responses, `+json` types and `responseType = "json"` requests are
  scanned, as are requests made before the pause state is known. Those are
  dropped unread if the site is paused.
- A provider key sent to the provider from a page, in the URL or an
  `Authorization` header, is reported.
- Placeholder, entropy and local-address checks match the CLI. A session token
  in browser storage is low severity.
- Snippets, sources and URLs redact every credential found in the same text,
  and short credentials are no longer shown whole. Findings with a short value
  get a new ID, so an earlier suppression of one has to be repeated.
- A page that was not scanned, or that belongs to a provider KeyLeak skips, is
  `REVIEW` instead of `SAFE TO SHIP`.
- Scans that finish together no longer overwrite each other's findings, the
  report is about the page rather than an embedded frame, and pages that extend
  `WebSocket` keep working.

### Distribution

- Document the existing GitHub Pages environment restriction separately from the
  successful browser build. This release does not change website deployment
  policies or replace the current site.

### Security maintenance

- Include the December 4 and December 11 dependency and offline-startup
  maintenance already merged on `main`, including the audited dependency pins.
- Pin the Docker base image by digest, run the container as a dedicated
  non-root user, and test its offline CLI and Chromium behavior in CI.
- Remove redundant unpinned tool upgrades from the composite GitHub Action.
  See the [December 11 audit](docs/audit/maintenance/2026-12-11.md) for scope and
  verification limits.

## [0.8.1] — 2026-11-20

A small release that labels keys meant for browsers instead of reporting them
as leaked secrets, and shows the probe behind each active BaaS finding. The
Chrome extension release is v1.3.2 and is distributed separately.

### Added
- Findings produced by an active BaaS probe show the probe next to them: the
  request method and URL, the HTTP status, and a summary of what came back
  (row count, column names and types; never row values). Text, Markdown and
  HTML reports print a `Probe:` line, and JSON evidence gains `request_method`.

### Changed
- Keys meant to ship to browsers are labeled `public_by_design` and reported as
  `low` instead of looking like leaked secrets: a Google key in a Firebase web
  config or a Maps JavaScript URL, a Supabase anon key (JWT with role `anon`), and
  Supabase publishable keys. Text, Markdown and HTML reports show the label. The
  CLI, the extension and the browser app apply the same rule.
- `firebase_client_config` only fires when the object holding `apiKey: AIza...`
  also has Firebase config fields, so a Gemini SDK key is not reported as a
  Firebase web key, even beside a real Firebase config.

### Chrome extension 1.3.2 — 2026-11-20
- Labels keys meant for browsers as public by design and reports them as low,
  using the same rule as the CLI.

## [0.8.0] — 2026-11-19

A feature release adding PHP and incident checks, a Python serialization
review, and a browser app, with a safer default for discovery-tool installation.
The Chrome extension release is v1.3.1 and is distributed separately.

### Added
- `keyleak php-check URL --authorized` assesses ordinary response headers for the
  October 2026 PHP advisories. Hidden versions remain unknown.
- `keyleak incident-check PATH` checks selected manifests for compromised
  dependencies and outdated trust packages, with optional `--ca-bundle` and
  `--railway` inputs.
- `keyleak local . --include serialization` reviews Python dataclasses, attrs
  classes, Pydantic models and NamedTuples for credential fields exposed through
  repr or serializers. It is opt-in and does not import or execute scanned code.
- `keyleak capabilities --json` lists installed checks, skills, coverage limits
  and report contracts without scanning; `--include agent-assets` checks skill
  instructions, agent rules and MCP configuration for credential patterns.

### Changed
- `keyleak site-scan` and `scan_site()` no longer install `subfinder` by
  default. Pass `--auto-install` to opt in; `KEYLEAK_NO_AUTO_INSTALL=1` or
  `KEYLEAK_MANAGED_INSTALL=1` vetoes installation. `amass` is never installed
  by KeyLeak; it is used only when already present.
- The README is a short entry point; scan options, agent usage and extension
  setup moved to `docs/`.

### Fixed
- Local, archive and binary scans keep findings collected before a limit or a
  decompression error and report the remaining scope as incomplete coverage.
- Prefixed ZIP archives are scanned within the existing bounds, and nested
  archive discovery stays inside the selected directories.
- Partial TAR members are removed after extraction errors.

### Security
- Dependency pins updated for reviewed advisories, including `requests` 2.34.2,
  `soupsieve` 4.1, `certifi` 2026.10.23, `python-dotenv` 1.2.4 and `PyYAML` 6.0.3.
- Scan exception details stay out of public error responses, scan progress
  streams end with their public error, and a TLS minimum is enforced.
- URL redaction covers encoded secret query names and bounds its work on long
  or international URLs.

### Chrome extension 1.3.1 — 2026-11-19
- The popup's key test no longer sends detected credentials to their provider;
  it inspects JWT claims locally only. The Supabase access checks are unchanged:
  a Supabase key seen in page traffic is still sent to that project's own
  endpoints to test table and storage access.

### Browser app and delivery

- Add a static browser scanner for local text, files/folders, ordinary ZIP text
  entries and embedded source-map content, with a dedicated worker, redacted
  local history, report exports and offline application caching.
- Support explicit CORS-limited HTTPS resource scanning and bounded DNS-over-HTTPS
  candidate discovery. Browser reports state unsupported and incomplete scope;
  native CLI/runtime scanning remains a separate capability.
- Add GitHub Pages publication from tested `main` builds, with project-path and
  custom-domain-root support and the existing PHP utility preserved.
- Automate allowlisted extension ZIP packaging and checksummed GitHub Release
  assets alongside the existing PyPI Trusted Publishing workflow. Chrome Web
  Store submission remains a separate publisher operation.

## [0.7.0] — 2026-10-11

A feature release for deeper local audits and browser privacy controls. The
Chrome extension release is v1.3.0 and is distributed separately.

### Added
- `keyleak audit` coordinates local, archive, and authorized browser/site scan
  phases, records coverage and artifacts, and requires explicit authorization
  and network attestation for active network phases.
- Opt-in `--scan-binaries` inspects bounded printable strings in recognized
  native artifacts and in supported ZIP/tar archives without executing files.
- Opt-in dependency-source and build-output scanning reports skipped or capped
  work as incomplete coverage.

### Security and privacy
- Browser and site scans guard redirects, subresources, and WebSocket targets;
  incomplete collection is visible in reports.
- The extension stores redacted findings, keeps raw values in service-worker
  memory, and can pause collection for the current origin.
- HTML and SARIF reports include structured remediation with a legacy fallback.

### Chrome extension 1.3.0 — 2026-10-11
- Per-origin pause/resume applies to page content, network headers, and frames.
- Raw findings are removed from persisted extension storage and stay in
  service-worker memory; copied reports remain redacted.
- Local full scans use the native helper with an exact extension-origin
  allowlist and a challenge before sending the selected target to loopback.

## [0.6.1] — 2026-07-08

A patch release for finding identity, report reliability, and Python dependency
hardening after the 0.6.0 launch.

### Security
- Updated the Python dependency graph, including the JWT/request stack, and moved
  `mitmproxy` out of the core package dependency path so normal installs are not
  blocked by optional proxy-capture dependencies.
- Proxy capture now preserves and logs concrete `mitmproxy` import-time failures
  before falling back to the existing disabled-proxy runtime path.

### Fixed
- Finding fingerprints are stable across harmless line shifts and can be keyed
  with configured HMAC material for reproducible, non-secret report identity.
- Legacy baseline and suppression files remain compatible with the newer
  fingerprint/report identity shape.
- Scan errors and suppression loading now fail louder instead of silently
  producing misleadingly clean reports.

## [0.6.0] — 2026-06-10

A security-and-usefulness release. Highlights: an attack-chain correlation engine,
scan bundles, a dependency lifecycle-hook scanner, and a full hardening pass that
fixed an SSRF in the active prober. The Chrome extension ships separately as
**v1.2.0** (see below).

### Security
- **Fixed an SSRF in BaaS active probing.** The probe target was taken from the
  scanned page's own JavaScript, so a hostile page could make the scanner issue
  requests to internal/`169.254.169.254`/loopback hosts. Egress is now validated
  through a guard that also **re-validates every redirect hop** (no 302-into-internal),
  with IPv4-mapped-IPv6/NAT64/encoding bypasses covered.
- **Cross-host credential safety on redirects:** `Authorization`/`Cookie`/api-key
  headers are stripped when a redirect changes host, and the verb is normalized
  (303 / non-idempotent 301-302 → bodyless GET). Default request timeouts added.
- **PII scrubbing now applies to every scan surface** (CLI, browser, and the
  extension), not just local-file scans — adjacent emails/phones/cards are masked
  before any report or serializer sees them.
- **Extension remote-fetch SSRF guard:** blocks internal/non-routable targets
  (incl. IPv4-mapped IPv6) unless same-origin, and refuses to follow redirects.
- BaaS write-probe stays **read-only by default**; the one mutating probe is
  opt-in and enabled by no built-in bundle.

### Added
- **Attack-chain correlation engine** — correlates individual findings into
  chained attack vectors (e.g. a published anon key **+** an RLS-less table =
  unauthenticated data exfiltration) and renders them in the JSON/Markdown/HTML
  reports.
- **Scan bundles** — `keyleak bundles` and `--bundle <id>` select named groups of
  detector packs + scan phases (secrets, quick, baas, authz, recon, deep, …).
- **Dependency lifecycle-hook scanner** — walks `node_modules` (incl. nested
  monorepo trees) and flags malicious `preinstall`/`postinstall`/`prepare`
  scripts (download-and-exec, base64 stagers, PowerShell IEX, Bun stagers, known
  payload filenames) and non-registry git-ref/tarball dependencies — the
  Shai-Hulud / Miasma / Bitwarden-CLI supply-chain class.
- **GitHub Actions hardening detectors** — unpinned actions / reusable workflows /
  `docker://` tags, `permissions: write-all`, and secrets echoed in `run:`.
- **OpenAPI-root table enumeration** for Supabase, catching tables reachable via
  the REST root even when not referenced in client code.
- **`--proxy` support** (HTTP/HTTPS/SOCKS5, with `warp`/`tor` aliases) covering
  every outbound path of a scan.
- **CI** (`.github/workflows/ci.yml`, `pull_request`-triggered, SHA-pinned
  actions) running the Python + extension test suites and the launch-gate.
- A ranked runtime-vulnerability catalog and full code-audit report under `docs/`.

### Changed
- **Ship verdict is confidence-aware:** it distinguishes findings confirmed by a
  live probe from static detections, and no longer claims a confidence gate it
  doesn't enforce.
- **Bundles fail loud:** a bundle with no runnable detectors hard-fails instead of
  running an empty "passing" scan; passive-only runs warn rather than implying
  active coverage.
- `pip install .` now ships runtime dependencies (added `[project].dependencies`).

### Fixed
- False-positive/negative hardening across the Supabase table enumeration
  (`200 []` is treated as protected, views handled correctly, token-boundary
  table-severity matching with plural support).
- Detection-surface consistency between the CLI and the browser/extension paths.

## [0.5.x] — earlier

- 0.5.4 / 0.5.1 / 0.5.0 — Full Site Scan (subdomain enumeration + crawl), GitHub
  Action, BaaS vulnerability scanner with active validation, Chrome extension,
  HTML reports, and the `baas` detector pack. See the GitHub Releases page for
  details.

---

## Chrome extension

The browser extension is versioned independently of the Python package
(it ships to the Chrome Web Store).

### Extension 1.2.0 — 2026-06-10
- PII scrubbing of evidence snippets in the live browser scan (parity with the CLI).
- Vulnerable-JS-library (CVE) detection on loaded libraries.
- SSRF-guarded remote-resource fetches (internal-host + redirect protections).
- Shared detection logic kept in sync with the CLI detector bundle.

[0.6.1]: https://github.com/Amal-David/keyleak-detector/releases/tag/v0.6.1
[0.6.0]: https://github.com/Amal-David/keyleak-detector/releases/tag/v0.6.0
[0.7.0]: https://github.com/Amal-David/keyleak-detector/releases/tag/v0.7.0
[0.8.0]: https://github.com/Amal-David/keyleak-detector/releases/tag/v0.8.0
[0.8.1]: https://github.com/Amal-David/keyleak-detector/releases/tag/v0.8.1
