# Security Model

KeyLeak Detector is designed to be local-first. The safest way to use it is on your own machine, against systems you own or have permission to test.

## What Stays Local

- Target URLs
- Captured browser traffic
- Auth cookies and bearer tokens
- Findings and reports
- Local file scan results

The project does not require a hosted service for scanning.

## Local streams and release packages

`guard` reads one line at a time from stdin, emits only alert metadata and keeps no history. It never forwards the input. Logs already written to disk, displayed in a terminal or uploaded by the producer are outside its control. Do not use it as a filter that forwards clean copies. Treat gaps and a missing final summary as incomplete coverage.

`--context-model` loads numeric decision trees from the package. It evaluates local text without sending input for inference. The optional `--provider-formats` extra runs a pinned native library in the same process. It sees the text it scans. Neither mode tries credentials against a provider.

`inspect` reads local archives through temporary snapshots and extraction directories. That means unredacted package contents may exist temporarily on local storage. Use an appropriately protected temporary directory. The scanner does not install or execute the package.

Reports mask recognized provider tokens in local paths and archive labels. The browser extension cleans saved tab URLs and nested source and request labels on upgrade. Names can still reveal private project details or unrecognized credentials. Review reports before sharing them. If a retest command contains a masked path, supply the original path locally.

An `npm:` target with `--authorized` discloses the package name and requested version to the public npm registry. The client rejects redirects and verifies the archive against the SHA-512 digest from that same registry. This detects transfer mismatches but cannot establish publisher trust. `--offline` refuses registry targets. For private packages use a local tarball.

## Authenticated Scans

Authenticated scans can reveal issues that unauthenticated scans cannot, but they also carry more risk.

Use this operating model:

- Use throwaway test accounts.
- Use short-lived cookies or tokens.
- Avoid production administrator credentials.
- Revoke test credentials after scanning sensitive environments.
- Do not paste real customer data into bug reports or screenshots.

Two-user access-control comparison is opt-in on the direct `keyleak scan` command.
Provide a second throwaway user with `--bearer-b` or `--cookie-b`; KeyLeak will
only compare object-looking URLs with those explicit credentials and will not
reuse browser cookies automatically. The agentic `keyleak audit` command never
accepts raw credentials on the command line and does not currently offer this
comparison.

For proxy-backed `basic` and `extensive` web scans, supplied bearer tokens,
cookies, and user-ID headers are scoped to the initial URL's scheme, hostname,
and effective port. The local proxy removes those headers from cross-origin
requests, including redirected requests; concurrent scans retain separate
credential scopes even when they use the same token. Private per-scan routing
markers are removed before a request reaches the scanned website.
Single-page Python browser scans filter supplied storage state to exact-host
cookies and exact-origin storage entries. HTTP requests use the guarded request
transport, with a 10 MiB response limit and credentials removed off the target
origin. Native HTTP proxy tunnels are denied. Routed WebSockets never connect to
the server; blocked transport requests make scan coverage incomplete.

The legacy proxy and findings collector support one `basic`/`extensive` scan at
a time. Overlapping requests return HTTP 409 before accessing that shared scan
state; full-site scans use their separate engine.

The proxy checks each upstream connection and HTTP request against the shared
target policy. Loopback and private targets still require
`KEYLEAK_ALLOW_PRIVATE_TARGETS=1`; cloud-metadata and link-local targets remain
blocked. These checks are DNS prechecks, not connection-time IP pinning: DNS
rebinding remains a limitation. This does not provide a general network sandbox
for Chromium or cover every separate attack-surface/recon transport. Keep the
scanner local and use network isolation for sensitive environments.

## Private Scans Through a Proxy

The global `--proxy` flag (off by default) routes a scan's outbound traffic
through an HTTP/HTTPS/SOCKS5 proxy so the operator's source IP stays private. It
governs only target and validation traffic — crt.sh subdomain lookups, the
Playwright crawl, and BaaS validation probes. The local KeyLeak web bridge
(loopback) is never proxied.

- Aliases: `--proxy warp` (Cloudflare WARP proxy mode, `socks5://127.0.0.1:40000`)
  and `--proxy tor` (`socks5://127.0.0.1:9050`).
- **Trust the proxy, not the protocol.** Whoever runs the proxy can see and log
  every request routed through it, including secrets a scan discovers. Prefer a
  trusted local proxy (Cloudflare WARP, Tor) over random free public proxies,
  which are an active man-in-the-middle risk and the wrong tool for a
  secret-scanner.
- WARP and Tor are loopback endpoints, so `--proxy warp` coexists with
  `--offline`. A non-loopback proxy is refused under `--offline`, preserving the
  "only loopback sockets" guarantee.

## Detector Packs

The default CLI and web profile runs the `leak` pack. The Chrome extension runs `leak`, `appsec`, `access-control`, and `baas` as a launch-gate front door. `correctness` and `housekeeping` are repo/CI-oriented packs and are advisory unless the caller opts into blocking on their severities.

Appsec and correctness checks are intentionally labeled as leads unless KeyLeak has direct proof, such as a two-user access-control comparison. Treat lead findings as review prompts, not exploit claims.

## Redaction

Normalized reports redact detected values by default. The web scanner's JSON
and SSE responses expose normalized findings, including the grouped
attack-surface panel, and exclude legacy raw-value records. Matched values are
also masked when they occur in adjacent finding context or display text. Treat
local logs, screenshots, and any deliberate reveal action as sensitive.

## Local audit artifacts, archives, and redirects

New audit report directories use owner-only permissions on POSIX systems, and
report files are written privately and atomically replaced. Existing report-file
symlinks are not followed. The default `.keyleak/audits` path rejects pre-existing
symlink components; an explicit `--out-dir` rejects a final directory symlink.
Keep output parent directories under operator control: these checks are not a
general defense against concurrent filesystem replacement by another local user.

Default ZIP and TAR-family scans enforce the same entry, member-size, expanded
size, compression-ratio, and link restrictions as binary archive scans. These
limits apply without `--scan-binaries`; an over-budget archive fails instead of
being reported as completely scanned.

Browser redirect handling scopes sensitive request headers to the scheme,
hostname, and effective port. A redirect across any of those boundaries strips
the headers, and returning to the original URL does not restore them. This is
header scoping, not connection-time IP pinning or a general browser sandbox.

## Chrome Extension

The extension uses powerful browser permissions because it passively observes web traffic in the active browser.

Use it when:

- testing your own app
- testing an approved bug bounty target
- reviewing a local/staging environment

Avoid it when:

- browsing unrelated personal accounts
- handling highly sensitive third-party data
- using a shared browser profile

The extension stores per-tab reports in `chrome.storage.local` and renders redacted evidence by default. The popup has a deliberate reveal control for local debugging, but copied JSON/Markdown reports use redacted values.

Detected provider credentials are never sent back to their provider for live
validation. The popup can inspect JWT claims locally, without verifying the
signature or contacting the issuer; other credential types must be revoked or
rotated rather than tested.

Confirmed open-table findings require a returned record, not just HTTP 200 or a visible schema. The extension reuses up to two rows already returned by its bounded read probe and stores only a structural preview: safe field names, masked string prefixes and lengths, and type markers. PII, token-like identifiers, scalar values, nested content, excess fields, and excess output are masked or truncated before the finding reaches extension storage.

An explicit popup action can reveal those one or two raw rows. They are held only in the tab's in-memory BaaS state and are never included in normalized findings, storage, reports, logs, clipboard exports, or native messages. Navigation, clear, tab close, and service-worker restart discard them. Empty arrays produce a low-severity readable-empty observation, not a confirmed data-exposure finding, and expose no reveal action.

Convex validation is observation-only. The page-world interceptor strips client WebSocket messages down to an opaque connection ID, query ID, function path, and authentication state; it never forwards Convex auth tokens or arguments. A finding is confirmed only when a matching anonymous subscription on the same socket receives a `QueryUpdated` result. KeyLeak never calls Convex's query, mutation, action, or HTTP-action APIs and never guesses functions. The public deployment URL and public-function declaration are leads, not vulnerabilities by themselves. See [Convex support](CONVEX_SUPPORT.md) for current protocol and coverage limits.

`RUN FULL SCAN` is an explicit user action. The extension sends a fixed `ensure_running` message with a random challenge to the installed Chrome native host. The host can open Docker Desktop and run this repository's named Compose service, then returns a proof derived from a local per-install secret; it does not accept commands, URLs, site credentials, findings, or report data. The extension verifies the proof before sending the target URL to the authenticated extension scan endpoint. While the scan runs, fixed `touch` messages renew an idle lease. Only a container whose ID was recorded when the helper started it can be stopped after about five idle minutes. Pre-existing local scanners and containers are not claimed or stopped.

## Hosted Scanning

Hosted scanning is intentionally deferred. The V1 agentic audit layer is local
and self-hosted: `keyleak audit` runs deterministic scanners on the operator's
machine, writes redacted local artifacts, and only performs active probing after
an explicit `--authorized-scope` plus `--attest-network-scope`. This is an
operator attestation, not independent technical proof of authorization. The audit
front door invokes direct KeyLeak APIs only; it does not invoke shell commands,
user-specified scripts, arbitrary external tools, or package installation. The
optional Poetry lock-drift subprocess is deliberately skipped during agentic
audits. Browser URL coverage guards the initial navigation, redirects,
subresources, and WebSocket connections against localhost, private networks, and
metadata endpoints. `--offline` refuses URL and domain audits before the browser
scanner launches, because Chromium runs outside Python's socket-level offline guard.

The future cloud shape is a control plane over isolated local or self-hosted
workers, not hosted scanning by default. Tenancy, retention policy, abuse
controls, credential custody, and legal review remain deferred until the local
artifact and safety model are proven.

## Limits

KeyLeak is not a full DAST or exploit framework. It does not prove exploitability
for every finding. Treat `lead` findings as high-signal prompts, `validated`
findings as deterministic evidence, and `confirmed` findings as active
probe/exploit-validation evidence. `public_by_design` findings are keys meant to
ship to browsers; check the RLS, security rules or key restrictions behind them.

## GDPR Article 30 Record

Honest record of every field KeyLeak captures, where it lives, how long, and why. Operators of authenticated scans become data controllers for any third-party data the capture touches; this table is the basis for a DPA conversation.

| Surface | Field | Source | Stored where | Retention | Purpose |
|---|---|---|---|---|---|
| `keyleak local` | File content (≤5 MiB / file) | Local FS | RAM only; stdout if `--json/--sarif/--markdown` | Scan lifetime | Secret + leak detection |
| `keyleak scan` | Request headers + URLs | mitmproxy capture (localhost) | RAM | Scan lifetime | Header / URL leak detection |
| `keyleak scan` | Response bodies (≤5 MiB) | mitmproxy capture | RAM | Scan lifetime | Bundle / source-map detection |
| `keyleak scan` | Session cookies / bearer tokens | User-supplied via `--bearer/--cookie` flags | RAM | Scan lifetime | Authenticated scan |
| `keyleak self-audit` | Workflow YAML, lockfile metadata, CODEOWNERS, package.json | Local FS | RAM | Scan lifetime | Supply-chain hygiene |
| `keyleak audit` | Redacted plan, findings, coverage, evidence ledger, and Markdown summary | Local scan + derived reports | Absolute `.keyleak/audits/<timestamp>-<target>-<run-id>/` path or normalized `--out-dir` | Until operator deletes the directory | Durable, redacted assessment handoff |
| `keyleak allowlist-diff` | Per-PR allowlist + changed-file list | Git refs / repo working tree | RAM | Scan lifetime | Allowlist provenance gate |
| Chrome extension (legacy / sunsetting) | DOM, localStorage, sessionStorage | content script | `chrome.storage.local` | Until tab close + redact | Live in-browser detection |

### Redaction guarantees

- Detected secrets are emitted as `[redacted:<8-hex>]` where the 8-hex is HMAC-SHA256(`per_scan_salt`, secret). Two reports of the same content scanned with different salts produce different HMACs — diffing them does not recover the secret. Within one scan (same salt), the same secret produces the same HMAC, so deduplication still works.
- The per-scan salt is 32 bytes of `os.urandom`, held in memory only, discarded at process exit.
- Snippet emission additionally masks adjacent emails (→ `[email]`), phone numbers (→ `[phone]`), SSN-like strings (→ `[ssn]`), card-like numbers (→ `[card-or-num]`), and US-style street addresses (→ `[addr]`). The matched (already-redacted) secret survives the PII pass.

### What is NOT collected

- No telemetry. No analytics. No phone-home.
- No crash reports.
- Apart from the explicit redacted `keyleak audit` artifact directory, findings are not persisted to disk by KeyLeak. Delete the audit output directory to erase that local record; do not place it in shared storage without an appropriate retention policy.
- No outbound network call is made under `--offline` mode (Wave 1.5).

### Local artifact evidence

Binary scans remain local and do not execute analyzed files. Common decoding and
nested archive traversal share explicit work limits; unsupported members and
exhausted scope are reported as incomplete. Extraction evidence identifies original
byte spans and transforms without retaining decoded values. ELF section addresses
are declared static metadata, not proof of runtime use.

Archive inputs and nested containers are copied into bounded temporary snapshots,
hashed, and scanned from those snapshots. Temporary snapshots and extracted files
are removed when the scan exits. Reports retain member digests, effective scan
options, limits, coverage, and redacted findings. Retest commands preserve scope;
changed artifacts, suppression files, environment settings, or scanner versions
can produce different results.

Version-2 envelopes bind the complete report and envelope metadata. With
`KEYLEAK_COC_KEY`, HMAC authenticates the envelope; without it, hashes provide
integrity checking only. Consumers requiring authentication must call
`verify_envelope(..., require_signature=True)`. Version-1 verification remains
available for shipped reports and only binds findings plus the original envelope
fields. It does not protect coverage or other report metadata. Neither format proves
external provenance or legal admissibility.

### Right to erasure

Deleting a captured scan is the operator's responsibility. Remove redirected report files and delete `.keyleak/audits/<timestamp>-<target>-<run-id>/` or the configured `--out-dir` to erase durable audit artifacts. The Chrome extension's `chrome.storage.local` data is cleared by uninstalling the extension or via the popup's "clear" control.

### Responsible disclosure

When KeyLeak detects a leaked third-party credential during a pentest (e.g., a customer's Stripe key in their public bundle), the operator becomes a *knowing possessor* of an active credential. The `keyleak disclose` CLI (Wave 1.7) produces a signed, timestamped disclosure packet that routes to the vendor's published security contact and creates a chain-of-custody record.
