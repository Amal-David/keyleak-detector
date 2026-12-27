"""Detector registry for local files and generated browser bundles."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, List, Optional, Pattern, Sequence, Tuple

from .models import Remediation, derive_remediation


DETECTOR_SCHEMA_VERSION = 1
MIN_KEYLEAK_VERSION = "0.1.0"


@dataclass(frozen=True)
class Detector:
    id: str
    pattern: str
    severity: str
    description: str
    remediation: str
    categories: List[str]
    min_match_length: int = 8
    capture_group: int = 0
    pack: str = "leak"
    finding_type: str = ""
    validation_status: str = "validated"
    references: Tuple[str, ...] = ()
    extension: bool = True
    attack_scenario: Optional[str] = None
    # Wave 1.3 — Detector ABI extension.
    # All new fields are defaulted so existing entries don't need editing.
    schema_version: int = DETECTOR_SCHEMA_VERSION
    min_keyleak_version: str = MIN_KEYLEAK_VERSION
    # Old IDs to keep honoring after a rename. Suppressions referencing any
    # entry in ``id_aliases`` still match this detector.
    id_aliases: Tuple[str, ...] = ()
    # Wave 1.6 — Structured Remediation override. If None, the reporter
    # derives a Remediation from ``description`` / ``attack_scenario`` /
    # ``remediation``. Detectors can opt-in to richer cards by setting an
    # explicit ``RemediationOverride`` (a dict with the four fields, kept
    # as a dict to preserve ``frozen=True`` semantics).
    remediation_v2: Optional[dict] = None
    # Q.1 — minimum Shannon entropy (bits/char) for the captured value.
    # Detectors whose pattern can legitimately match dictionary-shaped
    # strings (``sk-*``, ``hf_*``, etc.) set this to ~4.0 to reject
    # ``sk-indigo-twilight-color-1`` while keeping real high-entropy keys.
    # ``None`` skips the check.
    min_entropy: Optional[float] = None
    # Provider tokens have a fixed-case prefix; matching them case-insensitively
    # turns ordinary lowercase text (``akia...``) into credentials.
    case_sensitive: bool = False

    def compile(self) -> Pattern[str]:
        return re.compile(self.pattern, re.MULTILINE if self.case_sensitive else re.IGNORECASE | re.MULTILINE)

    @property
    def canonical_id(self) -> str:
        return f"{self.pack}.{self.id}"

    @property
    def result_type(self) -> str:
        return self.finding_type or self.id

    @property
    def canonical_id_aliases(self) -> Tuple[str, ...]:
        return tuple(f"{self.pack}.{alias}" for alias in self.id_aliases)

    def get_remediation(self) -> Remediation:
        """Return the structured Remediation card for this detector.

        Uses ``remediation_v2`` if explicitly set, else derives one from the
        existing ``description`` / ``attack_scenario`` / ``remediation`` fields.
        Wave-1.6 contract: every detector returns a populated card.
        """

        if self.remediation_v2:
            return Remediation.from_dict(self.remediation_v2)
        return derive_remediation(
            self.description,
            self.attack_scenario,
            self.remediation,
        )


def shannon_entropy(value: object) -> float:
    """Bits per character, shared by detector thresholds and model features."""
    text = str(value or "")
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


def find_detector(canonical_id: str):
    """Look up a detector by ``canonical_id``, or by the short name reports print."""

    for detector in (CONTEXT_CREDENTIAL, PROVIDER_FORMAT):
        if canonical_id in (detector.id, detector.canonical_id):
            return detector
    for detector in DETECTORS:
        if detector.canonical_id == canonical_id:
            return detector
        if canonical_id in detector.canonical_id_aliases:
            return detector
    return next((d for d in DETECTORS if canonical_id in (d.id, d.result_type)), None)


def redact_secrets(text: str, detector_ids: Optional[Iterable[str]] = None) -> str:
    """Replace every credential the leak pack, or the named detectors, recognise in ``text``."""
    # Match the original text throughout: one replacement can hide another's marker.
    spans = sorted(
        match.span()
        for detector in DETECTORS
        if (detector.pack == "leak" if detector_ids is None else detector.canonical_id in detector_ids)
        for match in detector.compile().finditer(text)
    )
    output, end = [], 0
    for start, stop in spans:
        if start >= end:
            output += [text[end:start], "[redacted]"]
        end = max(end, stop)
    return "".join(output) + text[end:]


DETECTOR_PACKS = {
    "leak": "Secrets, exposed config, source maps, and browser-visible leak signals.",
    "appsec": "SQL injection, XSS, and auth-bypass leads.",
    "access-control": "IDOR, missing tenant checks, and ownership-check leads.",
    "correctness": "N+1, regression, off-by-one, timezone/date, and semantic config leads.",
    "housekeeping": "Missing tests, dead code, and stale comments or docs.",
    "baas": "BaaS misconfiguration: open tables, exposed admin logic, storage, and RPC abuse vectors.",
    # Runtime-vulnerability program packs (populated incrementally in M2-M7).
    # Registered up front so scan bundles resolve through normalize_packs; a pack
    # with no detectors yet simply contributes nothing until its milestone lands.
    "injection": "Injection + input-validation leads found at runtime: SQLi/NoSQLi/SSTI/command/SSRF/open-redirect/traversal.",
    "authn": "Authentication/session leads: JWT flaws, OAuth/OIDC, session + cookie, password reset, OTP-in-response, 2FA bypass.",
    "client": "Client-side/browser leads: DOM XSS, prototype pollution, postMessage, tokens in web storage, clickjacking.",
    "api": "API-layer leads: excessive data exposure, broken object/property-level authz, enumeration, GraphQL introspection/abuse.",
    "recon": "Attack-surface/recon leads: subdomain takeover, debug/admin endpoints, exposed files, default credentials.",
    "headers": "Security-header and cookie-flag hygiene (passive).",
}

HEATMAP_ROWS = {
    "sql_injection": "appsec",
    "xss": "appsec",
    "auth_bypass": "appsec",
    "idor": "access-control",
    "missing_tenant_check": "access-control",
    "secret_in_logs": "leak",
    "n_plus_one_query": "correctness",
    "regression": "correctness",
    "off_by_one": "correctness",
    "timezone_date_bug": "correctness",
    "env_config_bug": "correctness",
    "test_missing": "housekeeping",
    "dead_code": "housekeeping",
    "stale_doc": "housekeeping",
}

PROFILE_PACKS = {
    "launch-gate": ("leak",),
    "local-dev": ("leak",),
    "bug-bounty": ("leak", "appsec", "access-control", "baas"),
    "ci": ("leak", "appsec", "access-control", "baas"),
    "full": tuple(DETECTOR_PACKS.keys()),
}

EXTENSION_PROFILE_PACKS = {
    "launch-gate": ("leak", "appsec", "access-control", "baas"),
    "local-dev": ("leak", "appsec", "access-control", "baas"),
    "bug-bounty": ("leak", "appsec", "access-control", "baas"),
    "ci": ("leak", "appsec", "access-control", "baas"),
    "full": ("leak", "appsec", "access-control", "baas"),
}

WEB_PROFILE_PACKS = {
    "launch-gate": ("leak",),
    "local-dev": ("leak",),
    "bug-bounty": ("leak", "appsec", "access-control", "baas"),
    "ci": ("leak", "appsec", "access-control", "baas"),
    "full": ("leak", "appsec", "access-control", "baas"),
}


_SQL_STATEMENT = (
    r"(?:SELECT\s[^\"'`;]{1,160}?\s(?:FROM|from)\s"
    r"|select\s+(?:distinct\s+)?(?:\*|[\w.()*]+(?:\s*,\s*[\w.()*]+)*)\s+(?:FROM|from)\s"
    r"|(?:INSERT\s+INTO|insert\s+into|DELETE\s+FROM|delete\s+from)\s"
    r"|(?:UPDATE|update)\s+[\w.\[\]]+\s+(?:SET|set)\s)"
)
# A complete SQL statement inside one string literal, with a value spliced into
# it. The lookbehind skips tagged templates (sql`...${x}`), which bind values.
_SQL_INJECTION_PATTERN = (
    rf"(?<![\w)>\]])`\s*{_SQL_STATEMENT}[^`;]{{0,400}}?\$\{{"
    rf"|\"\s*{_SQL_STATEMENT}[^\"\n;]{{0,300}}(?:\"\s*(?:\+|\.|%(?!\w))\s*[(\w$]|\$[A-Za-z_])"
    rf"|'\s*{_SQL_STATEMENT}[^'\n;]{{0,300}}'\s*(?:\+|\.|%(?!\w))\s*[(\w$]"
    rf"|\b[fF][rR]?(?:\"\"\"|'''|\"|')\s*{_SQL_STATEMENT}[^;]{{0,300}}?\{{[A-Za-z_]"
    r"|SQL syntax|mysql_fetch|PostgreSQL query failed|SQLiteException|ODBC SQL Server Driver"
)

# The external checker supplies the ranges. No regex alone can emit a hit.
PROVIDER_FORMAT = Detector(
    "provider_format", r"(?!)", "high",
    "A credential format matched in local text. No live validation was performed.",
    "Verify the credential privately. If it was issued, revoke it and remove it from the release.",
    ["text"], validation_status="lead", extension=False,
)


def require_provider_formats():
    try:
        import redact_secret
    except (ImportError, OSError):
        raise ValueError("--provider-formats requires the formats extra. Install keyleak-detector[formats].") from None
    if redact_secret.__version__ != "0.1.0-beta.15":
        raise ValueError("--provider-formats requires redact-secret==0.1.0b15")
    return redact_secret


# This is a candidate pattern, never a standalone rule or an extension pattern.
CONTEXT_CREDENTIAL = Detector(
    "context_credential",
    r"""(?<=["'\x60])[\w!@#$%~*+./-]{1,24}(?: [\w!@#$%~*+./-]{1,24}){1,8}(?=["'\x60])"""
    r"""|(?<=["'\x60])[\w!@#$%~*+./-]{6,160}(?=["'\x60])"""
    r"|(?<![\w+!#$%~*-])(?:[0-9]{3}[ -][0-9]{3}|[0-9]{4,5}|[\w!#$%~*+-]{6,160})(?![\w+!#$%~*-])",
    "medium",
    "The local model flagged a possible credential. Its validity is unknown.",
    "Review this location privately. If this is a credential, rotate it and remove the literal.",
    ["text"], min_match_length=4, validation_status="lead", extension=False, case_sensitive=True,
)


def _bounded_token(pattern: str) -> str:
    # A word boundary alone accepts a prefix of a longer hyphenated credential
    # and drops valid OAuth secrets ending in a hyphen.
    return rf"(?<![A-Za-z0-9_-])(?:{pattern})(?![A-Za-z0-9_-])"


DETECTORS = [
    Detector(
        "openai_api_key",
        r"\bsk-(?!(?:ant|or)-)(?:proj-)?[A-Za-z0-9_-]{20,}\b",
        "critical",
        "OpenAI API key exposed.",
        "Rotate the OpenAI key, remove it from client/config files, and load it server-side from a secret manager.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        attack_scenario="Anyone who scrapes the bundle, response, or repo runs inference on your bill. Costs can spike to thousands of dollars within hours, and the key fingerprints your account for follow-up abuse.",
        # Q.1 — reject dictionary-word matches like `sk-indigo-twilight-color-1`
        # (Skeleton UI class names) or `madatnlp/sk-kogptv2-kormath-causal`
        # (HuggingFace model names). Real OpenAI keys are ~5.0 bits/char.
        min_entropy=4.0,
        case_sensitive=True,
    ),
    Detector(
        "anthropic_api_key",
        r"\bsk-ant-[A-Za-z0-9_-]{80,}\b",
        "critical",
        "Anthropic API key exposed.",
        "Rotate the Anthropic key and move model calls behind a trusted server boundary.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        attack_scenario="A leaked Anthropic key lets attackers spin up large Claude jobs on your bill, harvest any prompts or context they replay through it, and probe whatever tools your agent has bound to the same key.",
        case_sensitive=True,
    ),
    Detector(
        "openrouter_api_key",
        r"\bsk-or-v1-[A-Za-z0-9]{48,}\b",
        "critical",
        "OpenRouter API key exposed.",
        "Rotate the OpenRouter key and audit usage because this can proxy access to multiple model providers.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "gemini_api_key",
        r"\bAIza[0-9A-Za-z\-_]{35}\b",
        "critical",
        "Google Gemini/API key exposed.",
        "Rotate or restrict the Google API key, audit API usage, and keep model/provider credentials server-side.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "huggingface_token",
        r"\bhf_[A-Za-z0-9]{32,}\b",
        "high",
        "Hugging Face token exposed.",
        "Rotate the token, review model/dataset access, and avoid shipping provider tokens in browser bundles.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "replicate_api_key",
        r"\br8_[A-Za-z0-9]{40,}\b",
        "critical",
        "Replicate API key exposed.",
        "Rotate the Replicate key and move inference calls behind a trusted server boundary.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "perplexity_api_key",
        r"\bpplx-[A-Za-z0-9]{40,}\b",
        "critical",
        "Perplexity API key exposed.",
        "Rotate the Perplexity key and keep model-provider credentials out of client-side code.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "anyscale_api_key",
        r"\besecret_[A-Za-z0-9]{40,}\b",
        "critical",
        "Anyscale API key exposed.",
        "Rotate the Anyscale key and audit inference endpoint usage.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "groq_api_key",
        r"\bgsk_[A-Za-z0-9]{40,}\b",
        "critical",
        "Groq API key exposed.",
        "Rotate the Groq key and keep inference credentials out of browser and agent config files.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "github_pat",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{70,}\b",
        "critical",
        "GitHub token exposed.",
        "Revoke the token, review repository access, and regenerate with the smallest necessary scope.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        attack_scenario="Attackers clone every private repo the token can read, push malicious commits or workflow files, and harvest CI secrets from workflow logs. Tokens with `repo` scope often own enough of the supply chain to backdoor downstream consumers.",
        case_sensitive=True,
    ),
    Detector(
        "aws_access_key",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        "high",
        "AWS access key ID exposed.",
        "Rotate the access key and prefer IAM roles or workload identity over static credentials.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        attack_scenario="With even a guessable secret nearby, attackers enumerate S3 buckets, mint short-lived credentials via `sts:GetSessionToken`, and pivot into anything the IAM principal can reach. AKIA prefixes appear in honeypots within minutes of being public.",
        case_sensitive=True,
    ),
    Detector(
        "aws_secret_key",
        r"(?:\baws.{0,30}(?:secret|access).{0,20}|\b(?:AKIA|ASIA)[0-9A-Z]{16}[\"']?\s*(?:,\s*)?[\"']?(?:aws_)?secret[\w-]{0,20})[\"'\s:=]+(?![0-9a-f]{40}\b)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
        "critical",
        "AWS secret access key-like value exposed.",
        "Rotate the AWS secret, review CloudTrail activity, and use IAM roles or a secret manager instead.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        8,
        1,
        min_entropy=4.0,
        attack_scenario="Paired with the access key ID this is full AWS API access in the principal's scope: dump RDS snapshots, spin up crypto miners on every region's compute quota, or wipe everything and demand ransom for restore.",
    ),
    Detector(
        "google_service_account",
        r"\"type\":\s*\"service_account\"[\s\S]*?\"private_key\":\s*\"-----BEGIN PRIVATE KEY-----",
        "critical",
        "Google service account key material exposed.",
        "Revoke the service account key, audit IAM permissions, and move service credentials to secret storage.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
    ),
    Detector(
        "firebase_server_key",
        r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{120,}\b",
        "high",
        "Firebase/FCM server key exposed.",
        "Rotate the Firebase key and confirm Firebase security rules prevent unauthorized access.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "stripe_secret_key",
        r"\bsk_(?:live|test)_[0-9A-Za-z]{24,}\b",
        "critical",
        "Stripe secret key exposed.",
        "Rotate the Stripe key and move payment operations behind server-side endpoints.",
        ["env", "ci", "docker", "sourcemaps", "logs", "text"],
        attack_scenario="A `sk_live_` key is direct Stripe API access: attackers refund or void any charge, create payouts to attacker-controlled bank accounts, dump customer payment metadata, and rack up fraudulent transactions before anyone notices.",
        case_sensitive=True,
    ),
    Detector(
        "stripe_restricted_key",
        r"\brk_(?:live|test)_[0-9A-Za-z]{24,}\b",
        "critical",
        "Stripe restricted key exposed.",
        "Rotate the Stripe restricted key and move payment operations to server-side endpoints.",
        ["env", "ci", "docker", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "slack_token",
        r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,32}\b",
        "critical",
        "Slack token exposed.",
        "Revoke the Slack token, review workspace app scopes, and regenerate with least privilege.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "slack_webhook",
        r"https://hooks\.slack\.com/services/[A-Za-z0-9_/-]{20,}",
        "high",
        "Slack webhook URL exposed.",
        "Regenerate the webhook and keep it out of browser bundles and public config.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
    ),
    Detector(
        "gitlab_token",
        r"\bglpat-[A-Za-z0-9\-]{20,}\b",
        "critical",
        "GitLab token exposed.",
        "Revoke the GitLab token, review project/group access, and regenerate with the smallest scope possible.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "npm_token",
        r"\bnpm_[A-Za-z0-9]{36}\b",
        "critical",
        "npm token exposed.",
        "Revoke the npm token and audit package publish activity.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "doppler_token",
        _bounded_token(r"dp\.(?:st\.(?:[a-z0-9_-]{2,35}\.)?|(?:ct|pt|sa|said|scim|audit)\.)[A-Za-z0-9]{40,44}"),
        "critical",
        "Doppler authentication token exposed.",
        "Revoke the Doppler token, replace it in the affected workload, and rotate secrets it could read.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://docs.doppler.com/reference/auth-token-formats",),
    ),
    Detector(
        "digitalocean_token",
        _bounded_token(r"do[por]_v1_[0-9a-f]{64}"),
        "critical",
        "DigitalOcean personal access, OAuth access or refresh token exposed.",
        "Revoke the token or OAuth grant, review account activity, and issue a replacement with minimal permissions.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://docs.digitalocean.com/release-notes/api/",),
    ),
    Detector(
        "posthog_personal_key",
        _bounded_token(r"phx_[A-Za-z0-9]{42,49}"),
        "high",
        "PostHog personal API key exposed.",
        "Revoke the key in personal settings. Replace it in server-side integrations with a scoped key.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://posthog.com/docs/api/personal-api-keys",),
    ),
    Detector(
        "posthog_project_secret",
        _bounded_token(r"phs_[A-Za-z0-9]{42,49}"),
        "high",
        "PostHog secret project key exposed.",
        "Rotate the secret project key. Use the public project token for client-side event capture.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://posthog.com/docs/api",),
    ),
    Detector(
        "sonarqube_token",
        _bounded_token(r"sq[uap]_[0-9a-f]{40}"),
        "high",
        "SonarQube user or analysis token exposed.",
        "Revoke the token and update the CI secret. Use a project analysis token when a single project needs scanning.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://docs.sonarsource.com/sonarqube-server/user-guide/managing-tokens",),
    ),
    Detector(
        "rubygems_api_key",
        _bounded_token(r"rubygems_[0-9a-f]{48}"),
        "critical",
        "RubyGems API key exposed.",
        "Revoke the key, review recent gem releases, and replace the publishing credential in CI.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://guides.rubygems.org/api-key-scopes/",),
    ),
    Detector(
        "trigger_dev_secret",
        _bounded_token(r"tr_(?:(?:dev|stg|prod|preview)_(?:[A-Za-z0-9]{20}|(?:sk_)?[A-Za-z0-9]{24})|pat_[1-9a-km-z]{40})"),
        "high",
        "Trigger.dev environment secret key or personal access token exposed.",
        "Revoke the key or token, review task runs, and update the affected server or deployment environment.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://trigger.dev/docs/apikeys",),
    ),
    Detector(
        "resend_api_key",
        _bounded_token(r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}"),
        "high",
        "Resend API key exposed.",
        "Revoke the key, review email activity, and use a domain-restricted sending key on the server.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        min_entropy=3.5,
        references=("https://resend.com/docs/api-reference/api-keys/create-api-key",),
    ),
    Detector(
        "google_oauth_client_secret",
        _bounded_token(r"GOCSPX-[A-Za-z0-9_-]{28}"),
        "high",
        "Google OAuth client secret exposed.",
        "Rotate the client secret in Google Cloud and update the server that exchanges authorization codes.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://support.google.com/cloud/answer/15549257",),
    ),
    Detector(
        "postman_api_key",
        _bounded_token(r"PMAK-[A-Fa-f0-9]{24}-[A-Fa-f0-9]{34}"),
        "high",
        "Postman API key exposed.",
        "Delete the exposed API key in Postman and update integrations that used it.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://learning.postman.com/docs/reference/postman-api/authentication/",),
    ),
    Detector(
        "postman_collection_key",
        _bounded_token(r"PMAT-[A-Z0-9]{26}"),
        "high",
        "Postman collection access key exposed.",
        "Revoke the collection access key and inspect the shared collection for embedded credentials.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://learning.postman.com/docs/collaborating-in-postman/sharing/sharing-overview/",),
    ),
    Detector(
        "neon_api_key",
        _bounded_token(r"napi_[A-Za-z0-9]{64}"),
        "critical",
        "Neon API key exposed.",
        "Revoke the key, review affected projects, and replace the key in server-side configuration.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
        references=("https://neon.com/docs/changelog/2025-01-31",),
    ),
    Detector(
        "sendgrid_api_key",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        "critical",
        "SendGrid API key exposed.",
        "Rotate the SendGrid key and audit mail-sending activity for abuse.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "pypi_upload_token",
        r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}\b",
        "critical",
        "PyPI upload token exposed.",
        "Revoke the PyPI token and audit package release history.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        case_sensitive=True,
    ),
    Detector(
        "database_url",
        r"\b(?:postgres(?:ql)?|mysql(?:2)?|mongodb(?:\+srv)?|redis)://[^\s'\"<>]+:[^\s'\"<>]+@[^\s'\"<>]+",
        "critical",
        "Database connection string with credentials exposed.",
        "Rotate database credentials, restrict network access, and move connection strings to server-only configuration.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        attack_scenario="The embedded credentials grant whatever role the DB user has — typically full read of every row. Attackers pull customer PII, payment records, and password hashes for credential stuffing elsewhere; if the DB is internet-reachable it's game over.",
    ),
    Detector(
        "dotnet_sql_connection_string",
        r"(?:(?:Server|Data Source)\s*=\s*[^;'\"]+;[\s\S]{0,200}?(?:Password|Pwd)\s*=\s*[^;'\"\s]{3,}|jdbc:(?:sqlserver|postgresql|mysql|oracle:thin)://[^\s'\"]+[?;&](?:password|pwd)\s*=\s*[^\s'\"&;]{3,})",
        "critical",
        "ADO.NET / ODBC / JDBC database connection string with an embedded password.",
        "Rotate the database password, move connection strings to a server-side secret store, and never ship them in client bundles, config files, or logs.",
        ["env", "ci", "docker", "config", "code", "sourcemaps", "logs", "text"],
        validation_status="validated",
        references=(
            "https://cwe.mitre.org/data/definitions/798.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        ),
        attack_scenario="A connection string with a high-privilege account (e.g. the SQL Server `sa` login) hands an attacker direct read/write to every database on that instance. On shared/multi-tenant hosting, one exposed string compromises every co-located tenant's data at once.",
    ),
    Detector(
        "private_key",
        r"-----BEGIN (?:(?:RSA|DSA|EC|OPENSSH) )?PRIVATE KEY-----[\s\S]+?-----END (?:(?:RSA|DSA|EC|OPENSSH) )?PRIVATE KEY-----",
        "critical",
        "Private key exposed.",
        "Revoke and rotate the key immediately, then audit every system where it was trusted.",
        ["env", "ci", "docker", "mcp", "logs", "text"],
        attack_scenario="Whoever holds the key can impersonate the server or user it was issued to: sign fake TLS certs, mint JWTs your services already trust, or SSH into every host that trusts this key. Rotation is mandatory; you cannot un-leak a private key.",
        case_sensitive=True,
    ),
    Detector(
        "jwt_token",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "medium",
        "JWT found in browser-visible content.",
        "Confirm the token is short-lived, not logged or embedded, and does not expose sensitive claims. Rotate a Supabase service_role key at once: it lasts for years and bypasses row-level security.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        attack_scenario="A leaked JWT impersonates its subject until expiry. Even without the signing key, the base64 payload usually reveals role, tenant, and internal IDs that accelerate attacks against the rest of the system.",
        case_sensitive=True,
    ),
    Detector(
        "supabase_secret_key",
        r"\bsb_secret_[A-Za-z0-9_-]{20,}\b",
        "critical",
        "Supabase secret key exposed. It bypasses row-level security and can read and change every table.",
        "Delete the key in the Supabase dashboard, create a new one, and use it only in server code. Client code needs the publishable key.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        references=("https://supabase.com/docs/guides/api/api-keys",),
        case_sensitive=True,
        min_entropy=3.8,
    ),
    Detector(
        "bearer_token",
        # RFC 6750 permits punctuation and trailing padding. A word boundary
        # truncates these values and can leave their suffix in redacted text.
        r"\bbearer[\s:=]+((?!\.{1,2}/|(?:\d{1,3}\.){3}\d{1,3}/)"
        r"""(?![a-z0-9_./-]*/[a-z0-9_-]+\.[a-z]{2,5}(?=$|[\s;,"']))"""
        r"(?=[._~+/-]*[A-Za-z0-9])"
        r"[A-Za-z0-9._~+/-]{19,}(?:[A-Za-z0-9_~+/-]=*|\.=+))",
        "high",
        "Bearer token found in browser-visible content.",
        "Move bearer tokens out of static content and use short-lived session-bound tokens.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        8,
        1,
    ),
    Detector(
        "http_basic_auth",
        r"\bhttps?://([\w.%+-]+:[^@\s/?#'\"`<>]{6,})@(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])",
        "high",
        "HTTP Basic Auth credentials embedded in a URL.",
        "Rotate the credentials and replace URL-embedded credentials with a safer authentication mechanism.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "text"],
        8,
        1,
        attack_scenario="Credentials in URLs land in browser history, web-server logs, HTTP `Referer` headers, and CI logs. Anyone with read access to those logs escalates straight to whatever the credential authenticates against.",
    ),
    Detector(
        "mcp_config_secret",
        r"(?:(?:mcp|modelcontextprotocol|tool|server).{0,80}(?:api[_-]?key|token|secret|password)[\"'\s:=]+[\"']?|\"mcpServers\"[\s\S]{0,4000}?(?:api[_-]?key|token|secret|password)\"\s*:\s*\")([A-Za-z0-9_\-./+=]{20,})",
        "high",
        "MCP or agent tool credential exposed.",
        "Move agent/tool credentials to local secret storage and review connected tool permissions.",
        ["mcp", "env", "docker", "logs"],
        8,
        1,
        extension=False,
    ),
    Detector(
        "hidden_prompt_injection",
        r"(?:ignore (?:all )?(?:previous|prior) instructions|exfiltrate (?:the |all |any |your )?(?:tokens?|secrets?|credentials?|api keys?|data)|send (?:the |all |any |your )?(?:tokens?|secrets?|api keys?) to\b|hidden instruction)",
        "medium",
        "Prompt-injection style instruction found in content.",
        "Treat untrusted content as data, isolate agent tools, and avoid giving browsing agents access to secrets.",
        ["sourcemaps", "logs"],
    ),
    Detector(
        "graphql_introspection_hint",
        r"\b__schema[\"']?\s*:?\s*\{|\b__type\s*\(|\bIntrospectionQuery\b",
        "medium",
        "GraphQL introspection or schema content exposed.",
        "Confirm introspection is intentionally exposed and protected on production APIs.",
        ["sourcemaps", "logs"],
        1,
    ),
    Detector(
        "source_map_reference",
        r"sourceMappingURL=[^\s'\"<>]+\.map\b",
        "low",
        "Browser bundle references a source map.",
        "Review generated source maps for embedded secrets and avoid publishing private source in production.",
        ["sourcemaps"],
        attack_scenario="Source maps reveal pre-minified code, in-line API URLs, internal field names, and sometimes secrets injected at build time. Attackers reverse-engineer your auth flow, business rules, and authorization edges much faster than they could from the minified bundle.",
    ),
    Detector(
        "npm_optional_dep_git_ref",
        r"\"optionalDependencies\"\s*:\s*\{[^}]*\"[^\"]+\"\s*:\s*\"(?:github:[^\"]+|git\+(?:https?|ssh)://[^\"]+)#[a-f0-9]{7,40}",
        "high",
        "package.json optionalDependencies points to a git commit SHA. This is the Mini Shai-Hulud (TanStack 2026) attack vector.",
        "Remove the git-ref optionalDependency. Replace with a pinned semver from the registry or vendor the code in-tree.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "code", "config"],
        20,
        0,
        "leak",
        "npm_optional_dep_git_ref",
        "validated",
        ("https://tanstack.com/blog/npm-supply-chain-compromise-postmortem", "https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem"),
        True,
        "An attacker that lands a PR adding `optionalDependencies: { '@x/setup': 'github:org/repo#<sha>' }` runs arbitrary code on every install via the orphan commit's `prepare` hook. This is exactly how Mini Shai-Hulud compromised 42 @tanstack/* packages on 2026-05-11 and stole AWS/GCP/Vault/GitHub/npm credentials from anyone who installed.",
    ),
    Detector(
        "gh_actions_pull_request_target",
        r"(?:^|\n)\s*on\s*:[\s\S]{0,400}\bpull_request_target\b",
        # L.2 — downgraded from medium to info after the dogfood showed ~150
        # mediums against repos that all use ``pull_request_target`` for
        # legitimate labeler / CLA / dependabot bots. The trigger ALONE is
        # not a leak; the actual Pwn Request requires also checking out
        # ``github.event.pull_request.head.ref``. That pattern is now a
        # separate ``gh_actions_pwn_request_head_ref`` detector (high).
        "info",
        "GitHub Actions workflow uses pull_request_target. Informational only — the leak shape is `pull_request_target` + checkout of `head.ref`. See `gh_actions_pwn_request_head_ref`.",
        "If this workflow runs untrusted PR code: switch to `pull_request`. If it only reads PR metadata (labeler, CLA bot), this trigger is fine and you can suppress this notice.",
        ["ci"],
        12,
        0,
        "leak",
        "gh_actions_pull_request_target",
        "lead",
        ("https://securitylab.github.com/research/github-actions-preventing-pwn-requests/",),
        True,
        "`pull_request_target` alone is informational — the worm hit @tanstack via the combination of this trigger AND a checkout of `head.ref` in the same job. Workflows that only read PR metadata (assign reviewers, label PRs, validate CLA) are safe.",
    ),
    Detector(
        # L.2 — the real Pwn Request pattern: pull_request_target + checkout
        # of head.ref (or head.sha) in the same workflow. This is the high-
        # severity finding that the original detector was conflating with
        # legitimate labeler bots.
        "gh_actions_pwn_request_head_ref",
        r"\bpull_request_target\b[\s\S]{0,4000}?actions/checkout[\s\S]{0,400}?ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:ref|sha)\s*\}\}",
        "high",
        "GitHub Actions workflow combines pull_request_target with checkout of head.ref/head.sha — this is the Pwn Request pattern that compromised TanStack/Mini-Shai-Hulud.",
        "Move untrusted-code work into a separate `pull_request`-triggered workflow that has no secrets, and use `workflow_run` to pass artifacts only.",
        ["ci"],
        24,
        0,
        "leak",
        "gh_actions_pwn_request_head_ref",
        "validated",
        (
            "https://securitylab.github.com/research/github-actions-preventing-pwn-requests/",
            "https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem",
        ),
        True,
        "A `pull_request_target` workflow that also checks out the head branch runs attacker-controlled code with the base repo's secrets. Mini Shai-Hulud rode this exact combo into TanStack — a forked PR added a malicious script, the workflow checked it out, and the OIDC + npm tokens left.",
    ),
    Detector(
        "gh_actions_secrets_tojson",
        r"toJSON\(\s*secrets\s*\)",
        "high",
        "GitHub Actions workflow serializes all secrets via toJSON(secrets). Mini Shai-Hulud (2026) used this exact pattern to bulk-exfiltrate CI secrets.",
        "Reference only the specific secrets the job needs (`${{ secrets.NPM_TOKEN }}`). Never pass the entire `secrets` object as JSON to a step.",
        ["ci"],
        12,
        0,
        "leak",
        "gh_actions_secrets_tojson",
        "validated",
        ("https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem",),
        True,
        "`toJSON(secrets)` dumps every CI secret the job has into a single blob — typically logged or passed to a tool. Any later step that writes that blob to disk, logs it, or sends it over the network exfiltrates the entire vault. It's a load-bearing IOC for the Mini Shai-Hulud worm.",
    ),
    Detector(
        "shai_hulud_c2_domain",
        r"\b(?:filev2\.getsession\.org|seed[1-3]\.getsession\.org|api\.masscan\.cloud|git-tanstack\.com)\b",
        "critical",
        "Mini Shai-Hulud command-and-control or exfiltration domain found.",
        "Treat the host as compromised. Rotate every credential reachable from the affected machine or CI runner: AWS, GCP, Kubernetes, Vault, GitHub, npm, SSH. Then audit egress logs to confirm what left.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs", "code"],
        8,
        0,
        "leak",
        "shai_hulud_c2_domain",
        "validated",
        ("https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem", "https://tanstack.com/blog/npm-supply-chain-compromise-postmortem"),
        True,
        "The Mini Shai-Hulud worm sends stolen credentials to known Session/Oxen messenger, mass-scan, and fake TanStack infrastructure endpoints. If code, logs, or build artifacts mention the IOC domains matched by this detector, treat the installed dependency or host as already exfiltrating data.",
    ),
    Detector(
        "npm_prepare_bun_payload",
        r"\"(?:prepare|preinstall|postinstall)\"\s*:\s*\"[^\"]*\b(?:bun\s+run|node\s+(?:\./)?(?:tanstack_runner|router_init|router_runtime))[^\"]*\"",
        "high",
        "package.json prepare/preinstall/postinstall script runs Bun or a TanStack-style payload file. Mini Shai-Hulud (2026) executed `bun run tanstack_runner.js && exit 1`.",
        "Inspect the script and the referenced JS file. If the file is bundled, opaque, or not in version control, treat the package as compromised. Add `--ignore-scripts` to your install command and switch to pnpm v10+ for default-off lifecycle execution.",
        ["env", "ci", "docker", "mcp", "code", "config"],
        18,
        0,
        "leak",
        "npm_prepare_bun_payload",
        "lead",
        ("https://tanstack.com/blog/npm-supply-chain-compromise-postmortem",),
        True,
        "The TanStack worm executed its payload through `prepare: \"bun run tanstack_runner.js && exit 1\"` in the malicious tarball's package.json. Any install (developer machine or CI runner) immediately ran the harvester. `--ignore-scripts` blocks this vector entirely; pnpm v10 does it by default in CI.",
    ),
    Detector(
        "gh_actions_unpinned_action",
        # `uses: org/repo[/sub/path][.yml]@<ref>` where <ref> is NOT a 40-hex SHA.
        # The optional `(?:/[\w.-]+)*` segment covers reusable workflows
        # (`org/repo/.github/workflows/x.yml@main`), which are a real supply-chain
        # vector (gate D4-FN1).
        r"uses:\s*['\"]?[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*@(?![0-9a-fA-F]{40}\b)[^\s'\"]+",
        "medium",
        "GitHub Actions step pins a third-party action or reusable workflow to a mutable tag/branch, not a full commit SHA. Tags can be moved to point at malicious code after you've reviewed them.",
        "Pin every `uses:` to a full 40-character commit SHA, e.g. `actions/checkout@<sha>  # v4.2.0`. Tags and branches are mutable; a compromised maintainer can repoint them.",
        ["ci"],
        12,
        0,
        "leak",
        "gh_actions_unpinned_action",
        "lead",
        ("https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",),
        False,
        "Supply-chain worms (Shai-Hulud lineage, 2025-2026) and the 'Megalodon'/'prt-scan' campaigns repointed action tags at credential-stealing code. A SHA pin is immutable: even if the upstream tag is moved to malicious code, your workflow keeps running the reviewed commit.",
    ),
    Detector(
        "gh_actions_unpinned_docker_action",
        # `uses: docker://image:tag` with no `@sha256:` digest pin.
        r"uses:\s*['\"]?docker://(?![^\s'\"]*@sha256:)[^\s'\"]+",
        "medium",
        "GitHub Actions step uses a `docker://` container action pinned by a mutable tag (or `latest`), not an immutable `@sha256:` digest.",
        "Pin container actions by digest: `uses: docker://image@sha256:<digest>`. A tag can be repushed to malicious content; a digest cannot.",
        ["ci"],
        12,
        0,
        "leak",
        "gh_actions_unpinned_docker_action",
        "lead",
        ("https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",),
        False,
        "A `docker://` image referenced by tag is repository-mutable: the registry can repush `:3.18` or `:latest` to a credential stealer between your review and the next run. Digest pinning (`@sha256:`) makes the pulled image bit-for-bit immutable.",
    ),
    Detector(
        "gh_actions_write_all_permissions",
        r"permissions:\s*write-all\b",
        "medium",
        "GitHub Actions workflow grants `permissions: write-all`, giving every job the maximum token scope (contents, packages, deployments, etc.).",
        "Set least-privilege `permissions:` per job — start from `permissions: {}` and grant only what each job needs (e.g. `contents: read`). Never `write-all`.",
        ["ci"],
        12,
        0,
        "leak",
        "gh_actions_write_all_permissions",
        "lead",
        ("https://docs.github.com/en/actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token",),
        False,
        "A `write-all` GITHUB_TOKEN handed to a job that runs untrusted code (a PR build, a compromised action) can push commits, publish packages, or create releases. Least-privilege scoping contains the blast radius if any step is compromised.",
    ),
    Detector(
        "gh_actions_secret_echoed_in_run",
        r"(?:echo|printf|print|cat)\b[^\n]{0,80}\$\{\{\s*secrets\.[A-Za-z0-9_]+",
        "high",
        "GitHub Actions `run:` step echoes a secret to stdout. Anything printed to the build log is visible to anyone with read access to the run and to any later step.",
        "Never `echo`/`print` a `${{ secrets.* }}` value. Pass secrets via `env:` and let the tool read them from the environment; GitHub masks env-injected secrets in logs but not arbitrary string interpolation.",
        ["ci"],
        12,
        0,
        "leak",
        "gh_actions_secret_echoed_in_run",
        "lead",
        ("https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-secrets",),
        False,
        "Echoing a secret into the log is a direct exfiltration path: log access is broader than secret access, logs are retained, and forked-PR or compromised steps can read them. Masking only applies to registered secret values used as env vars, not to ad-hoc interpolation into shell commands.",
    ),
    Detector(
        "webhook_url",
        r"\bhttps?://[^\s'\"<>]{0,200}?webhook[^\s'\"<>]{0,200}?[/=](?=[\w-]{0,200}\d)[\w-]{20,}",
        "medium",
        "Webhook URL exposed.",
        "Review whether the webhook is secret-bearing, rotate it if sensitive, and add authentication where possible.",
        ["env", "ci", "docker", "mcp", "sourcemaps", "logs"],
    ),
    Detector(
        "private_ip",
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
        "low",
        "Private network address exposed.",
        "Review whether internal topology details should be visible in client-side content.",
        ["sourcemaps", "logs"],
    ),
    Detector(
        "secret_in_logs_lead",
        # A secret-named value passed to a log call. String literals are skipped so
        # wording such as "token refreshed" does not count as a logged secret.
        r"(?:console\.(?:log|debug|info|warn|error)|\blogger\.(?:debug|info|warn|error)|(?<![\w.])print)\s*\((?:(?:\"[^\"\n]*\"|'[^'\n]*'|[^\"'`\n;)]){0,180}?(?:(?:\bf(?:\"[^\"{\n]*|'[^'{\n]*)\{|`[^`$\n]*\$\{)[^\"'`\n;){}]{0,60}?)?(?<![a-z0-9_]))(?:api[_-]?key|secret|token|password|authorization|cookie)(?![a-z0-9_])",
        "medium",
        "Secret-in-logs lead found.",
        "Remove secrets from logs, redact sensitive fields at the logger boundary, and rotate any value that may already have been written.",
        ["code", "sourcemaps", "logs"],
        12,
        0,
        "leak",
        "secret_in_logs",
        "lead",
    ),
    Detector(
        "sql_injection_lead",
        _SQL_INJECTION_PATTERN,
        "medium",
        "SQL injection lead found in query construction or database error output.",
        "Parameterize the query, validate the input at the boundary, and re-test the endpoint with the launch gate after the fix.",
        ["code", "sourcemaps", "logs"],
        12,
        0,
        "appsec",
        "sql_injection",
        "lead",
        ("https://owasp.org/www-community/attacks/SQL_Injection",),
        False,
        case_sensitive=True,
    ),
    Detector(
        "xss_sink_lead",
        r"(?:\b(?:innerHTML|outerHTML)\s*=\s*[^;\n]{0,80}(?:searchParams|\blocation\b|document\.URL|message\.data|postMessage)|document\.write\s*\([^;\n]{0,120}(?:\blocation\b|document\.URL|message\.data)|insertAdjacentHTML\s*\([^;\n]{0,160}(?:\blocation\b|message\.data|searchParams)|dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:[^}\n]{0,80}(?:searchParams|\blocation\b|\bquery\b|message\.data))",
        "medium",
        "XSS lead found where untrusted input can reach an HTML sink.",
        "Render untrusted values as text, sanitize unavoidable HTML with an allowlist sanitizer, and add a regression test for the sink.",
        ["code", "sourcemaps", "logs"],
        12,
        0,
        "appsec",
        "xss",
        "lead",
        ("https://owasp.org/www-community/attacks/xss/",),
    ),
    Detector(
        "auth_bypass_lead",
        r"\b(?:disable[_-]?auth|skip[_-]?auth|bypass[_-]?auth|auth[_-]?disabled|ALLOW_ALL_USERS|requireAuth\s*[:=]\s*false|TODO\b[^\n]{0,30}\b(?:add|check|enforce|implement|require|verify|validate)\b[^\n]{0,30}\b(?:auth|authentication|authorization|permissions?))\b",
        "medium",
        "Auth-bypass lead found in shipped code or config.",
        "Remove bypass flags from production paths, enforce server-side authorization, and add an auth regression test.",
        ["code", "env", "ci", "docker", "sourcemaps", "logs", "config"],
        8,
        0,
        "appsec",
        "auth_bypass",
        "lead",
        ("https://owasp.org/Top10/A01_2021-Broken_Access_Control/",),
    ),
    Detector(
        "idor_direct_object_lead",
        r"(?:/(?:users?|accounts?|customers?|tenants?|organizations?|orgs?|projects?|orders?)/[0-9a-fA-F-]{6,}|(?:user|account|customer|tenant|organization|project|order)[_-]?id\s*[:=]\s*[`'\"]?\$\{?[^`'\"\s}]+)",
        "low",
        "Direct object reference lead found in a sensitive resource path or parameter.",
        "Verify object ownership on the server with tenant/user scoped queries and re-test with two throwaway users.",
        ["code", "sourcemaps", "logs"],
        6,
        0,
        "access-control",
        "idor",
        "lead",
        ("https://owasp.org/Top10/A01_2021-Broken_Access_Control/",),
        attack_scenario="If the server doesn't check ownership, swapping `/users/123` for `/users/124` returns another tenant's data. Attackers script through every ID to enumerate the full customer base. Validate with a two-user scan: `keyleak scan ... --bearer $A --bearer-b $B`.",
    ),
    Detector(
        "missing_tenant_check_lead",
        r"(?:\bTODO\b[^\n]{0,80}\b(?:tenant|ownership|authorization|permission)|(?:tenant|org|organization|workspace|account)[_-]?id\b[^\n]{0,40}\b(?:skip|TODO|FIXME)\b)",
        "medium",
        "Missing tenant or ownership-check lead found.",
        "Make the tenant boundary mandatory in server-side queries and add a cross-tenant negative test.",
        ["code", "sourcemaps", "logs", "config"],
        8,
        0,
        "access-control",
        "missing_tenant_check",
        "lead",
        ("https://owasp.org/Top10/A01_2021-Broken_Access_Control/",),
    ),
    Detector(
        "n_plus_one_query_lead",
        r"(?:for\s+.+:\s*(?:\n[^\n]*){0,6}\.(?:query|get|filter|find|select)\(|for\s*\([^)]*\)\s*\{[\s\S]{0,400}(?:SELECT\s+|\.query\(|\.find\(|\.filter\())",
        "low",
        "N+1 query lead found near a loop and database access.",
        "Batch or eager-load the related data, then add a query-count or performance regression test.",
        ["code", "tests", "logs"],
        12,
        0,
        "correctness",
        "n_plus_one_query",
        "lead",
        (),
        False,
    ),
    Detector(
        "regression_signal",
        r"(?:AssertionError|Expected [^\n]{1,120} but got|regression(?: test)? failed|breaks existing|failing tests?|FAILED [^\n]{0,80}tests?)",
        "low",
        "Regression signal found in code comments, tests, or logs.",
        "Reproduce the failing path, add or fix the regression test, and keep this advisory non-blocking unless the profile opts in.",
        ["code", "tests", "logs"],
        12,
        0,
        "correctness",
        "regression",
        "lead",
        (),
        False,
    ),
    Detector(
        "off_by_one_lead",
        r"(?:off[-_ ]by[-_ ]one|range\s*\(\s*len\s*\([^)]+\)\s*\+\s*1|for\s*\([^;]+;[^;]+<=\s*[^;]+\.length|index\s*[<>]=\s*(?:len|length))",
        "low",
        "Off-by-one lead found in index or loop boundary logic.",
        "Check the boundary condition, add tests for empty/one/many cases, and re-run the correctness profile.",
        ["code", "tests"],
        8,
        0,
        "correctness",
        "off_by_one",
        "lead",
        (),
        False,
    ),
    Detector(
        "timezone_date_lead",
        r"(?:datetime\.now\s*\(\s*\)|datetime\.utcnow\s*\(\s*\)|new Date\s*\(\s*[^)]*\)\s*[\.;]|Date\.parse\s*\(|tzinfo\s*=\s*None|timezone\s*TODO|TODO:?[\s\S]{0,80}(?:timezone|date boundary|DST))",
        "low",
        "Timezone or date-boundary lead found.",
        "Use timezone-aware dates, store UTC at boundaries, and add tests across DST/month/year transitions.",
        ["code", "tests", "config"],
        8,
        0,
        "correctness",
        "timezone_date_bug",
        "lead",
        (),
        False,
    ),
    Detector(
        "config_risk_lead",
        r"(?:\bDEBUG\s*=\s*True\b|\bNODE_ENV\s*=\s*development\b|\b(?:VERIFY_SSL|TLS_VERIFY|SSL_VERIFY)\s*=\s*(?:false|0|no)\b|\b(?:ALLOW_ORIGINS|CORS_ORIGIN|CORS_ALLOW_ALL_ORIGINS)\s*[:=]\s*(?:\*|true)\b)",
        "low",
        "Semantic config-risk lead found.",
        "Move risky development config out of launch profiles and assert production-safe defaults in CI.",
        ["env", "ci", "docker", "config", "code"],
        8,
        0,
        "correctness",
        "env_config_bug",
        "lead",
        (),
        False,
    ),
    Detector(
        "missing_test_lead",
        r"(?:TODO:?[\s\S]{0,80}(?:add|write|restore|missing)[\s\S]{0,40}(?:test|spec|coverage)|(?:describe|it|test)\.skip\s*\(|pytest\.mark\.skip|xit\s*\()",
        "info",
        "Missing or skipped test lead found.",
        "Add the missing test or document why the skip is temporary and tracked.",
        ["code", "tests", "docs"],
        8,
        0,
        "housekeeping",
        "test_missing",
        "lead",
        (),
        False,
    ),
    Detector(
        "dead_code_lead",
        r"(?:dead code|unused code|TODO:?[\s\S]{0,80}(?:remove|delete|cleanup)|\bdebugger\s*;|console\.log\s*\()",
        "info",
        "Dead-code or debug-code lead found.",
        "Remove dead/debug code or move intentional diagnostics behind an explicit development guard.",
        ["code", "tests", "docs"],
        8,
        0,
        "housekeeping",
        "dead_code",
        "lead",
        (),
        False,
    ),
    Detector(
        "stale_doc_lead",
        r"(?:stale (?:comment|doc|documentation)|outdated (?:comment|doc|documentation)|wrong doc|TODO:?[\s\S]{0,80}(?:update|fix|sync)[\s\S]{0,40}(?:doc|readme|comment))",
        "info",
        "Stale comment or documentation lead found.",
        "Update the comment or documentation so it matches current behavior, or delete it if it no longer helps.",
        ["code", "docs", "tests"],
        8,
        0,
        "housekeeping",
        "stale_doc",
        "lead",
        (),
        False,
    ),
    # ------------------------------------------------------------------
    # BaaS pack — Backend-as-a-Service misconfiguration detectors
    # ------------------------------------------------------------------
    Detector(
        "supabase_url",
        r"\bhttps://[a-z0-9]{20,}\.supabase\.co\b",
        "medium",
        "Supabase project URL exposed in client bundle.",
        "Verify RLS policies are enforced on all tables. Run `keyleak browser-scan` with BaaS validation to confirm.",
        ["sourcemaps", "code", "env"],
        pack="baas",
        finding_type="supabase_url",
        validation_status="lead",
        references=("https://supabase.com/docs/guides/auth/row-level-security",),
        attack_scenario="Combined with the anon key, the project URL enables direct REST API queries against every table. Missing or misconfigured RLS makes all data readable by anyone.",
    ),
    # Note: Supabase JWT-format anon keys are detected by the BaaS validator's
    # extract_baas_config() via proximity to a Supabase URL, not by a standalone
    # regex detector.  A standalone JWT regex would overlap with the generic
    # jwt_token detector and produce false positives on non-Supabase JWTs.
    Detector(
        "supabase_publishable_key",
        r"\bsb_publishable_[A-Za-z0-9_-]{20,}\b",
        "low",
        "Supabase publishable key in client bundle. Public by design: row-level security protects the data, not the key.",
        "Confirm RLS policies protect every table. Run BaaS validation to test.",
        ["sourcemaps", "code", "env"],
        pack="baas",
        finding_type="supabase_publishable_key",
        validation_status="public_by_design",
    ),
    Detector(
        "convex_deployment_url",
        r"\bhttps://[a-z0-9](?:[a-z0-9-]{1,62}[a-z0-9])?\.convex\.(?:cloud|site)\b",
        "info",
        "Convex deployment URL found in client-visible configuration. This URL is expected to be public and is not a secret by itself.",
        "Review public Convex queries, mutations, and actions for argument validation, authentication, and authorization. Use internalQuery, internalMutation, or internalAction for functions clients must not call directly.",
        ["sourcemaps", "code", "env"],
        pack="baas",
        finding_type="convex_deployment_url",
        validation_status="lead",
        references=(
            "https://docs.convex.dev/client/react/deployment-urls",
            "https://docs.convex.dev/functions/internal-functions",
        ),
        attack_scenario="The deployment URL only locates the backend. Risk exists when a public Convex function returns private data or performs privileged work without enforcing caller identity and authorization.",
        extension=False,
    ),
    Detector(
        "firebase_client_config",
        r"apiKey['\"\s:=]+AIza[0-9A-Za-z_-]{35}",
        "low",
        "Firebase client configuration with API key in client bundle. Public by design: security rules protect the data, not the key.",
        "Firebase client config is designed for client use, but verify Firestore Security Rules and Storage Rules deny unauthorized access.",
        ["sourcemaps", "code", "env"],
        pack="baas",
        finding_type="firebase_client_config",
        validation_status="public_by_design",
        references=("https://firebase.google.com/docs/rules",),
        attack_scenario="Firebase config grants access to Firestore, Realtime Database, and Storage. Without security rules, an attacker can read all documents, write arbitrary data, and access every file in Cloud Storage.",
    ),
    Detector(
        "client_side_admin_check",
        r"(?:is_admin|isAdmin|is_superuser|isSuperuser)\s*(?:===?\s*(?:true|!0)|!==?\s*(?:false|!1))",
        "low",
        "Client-side admin/role check found. Authorization decisions in browser JS are trivially bypassable.",
        "Move all authorization checks to the server. Use Supabase RLS policies or Firebase Security Rules to enforce admin-only access.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="client_side_admin_check",
        validation_status="lead",
        references=("https://owasp.org/Top10/A01_2021-Broken_Access_Control/",),
        attack_scenario="An attacker sets is_admin=true in the browser console or modifies the JS bundle. Every admin-gated mutation (payouts, user management, moderation) becomes accessible.",
    ),
    Detector(
        "baas_select_star",
        r"\.from\(['\"][a-z_][a-z0-9_]*['\"]\)[\s\S]{0,60}\.select\(['\"]?\*['\"]?\)",
        "low",
        "BaaS table query uses select('*'), fetching all columns including potentially sensitive ones.",
        "Specify only the columns you need in select(). This reduces data exposure and improves performance.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="baas_select_star",
        validation_status="lead",
    ),
    Detector(
        "baas_table_reference",
        r"(?<!\bArray)(?<!\bBuffer)(?<!\bReadable)\.from\(['\"]([a-z_][a-z0-9_]{1,62})['\"]\)",
        "info",
        "BaaS table name referenced in client bundle.",
        "Review whether this table's RLS policies are correctly configured.",
        ["sourcemaps", "code"],
        1,
        1,
        "baas",
        "baas_table_reference",
        "lead",
    ),
    Detector(
        "baas_rpc_call",
        r"\.rpc\(['\"]([a-z_][a-z0-9_]{1,62})['\"]",
        "info",
        "BaaS RPC function called from client bundle.",
        "Verify this RPC function validates caller identity and rate-limits requests.",
        ["sourcemaps", "code"],
        1,
        1,
        "baas",
        "baas_rpc_call",
        "lead",
    ),
    Detector(
        "baas_storage_bucket",
        r"\.storage\.from\(['\"]([a-z0-9_-]{1,62})['\"]\)",
        "low",
        "BaaS storage bucket referenced in client bundle.",
        "Verify storage bucket policies restrict who can upload, download, and list objects.",
        ["sourcemaps", "code"],
        1,
        1,
        "baas",
        "baas_storage_bucket",
        "lead",
    ),
    # Wave 4.2 — Firebase active validation detectors
    Detector(
        "firebase_db_url",
        r"\bhttps://[a-z0-9-]+\.firebaseio\.com\b",
        "medium",
        "Firebase Realtime Database URL exposed in client bundle.",
        "Verify Firebase Security Rules deny unauthorized read/write access.",
        ["sourcemaps", "code", "env"],
        pack="baas",
        finding_type="firebase_db_url",
        validation_status="lead",
        references=("https://firebase.google.com/docs/database/security",),
        attack_scenario="The Realtime Database URL allows direct REST API access. Without security rules, all data is readable and writable by anyone.",
    ),
    Detector(
        "firebase_storage_bucket",
        r"\b[a-z0-9-]+\.appspot\.com\b",
        "info",
        "Firebase/GCP storage bucket referenced in client bundle.",
        "Verify Cloud Storage security rules restrict access.",
        ["sourcemaps", "code", "env"],
        pack="baas",
        finding_type="firebase_storage_bucket",
        validation_status="lead",
    ),
    # Wave 4.3 — Appwrite & PocketBase detectors
    Detector(
        "appwrite_endpoint",
        r"\.setEndpoint\(['\"]https?://[^'\"]+/v1['\"]\)",
        "medium",
        "Appwrite API endpoint exposed in client bundle.",
        "Verify Appwrite collection permissions deny unauthorized access.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="appwrite_endpoint",
        validation_status="lead",
    ),
    Detector(
        "pocketbase_url",
        r"new PocketBase\(['\"]https?://[^'\"]+['\"]\)",
        "medium",
        "PocketBase instance URL exposed in client bundle.",
        "Verify PocketBase collection API rules restrict access.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="pocketbase_url",
        validation_status="lead",
    ),
    # Wave 4.4 — Write operation detection detectors
    Detector(
        "baas_insert_call",
        r"\.from\([^)\n]{1,80}\)\s*\.(?:insert|upsert)\(",
        "info",
        "BaaS insert/upsert mutation found in client code.",
        "Verify RLS policies restrict who can write to this table.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="baas_insert_call",
        validation_status="lead",
    ),
    Detector(
        "baas_delete_call",
        r"\.from\([^)\n]{1,80}\)\s*\.delete\(\)",
        "info",
        "BaaS delete mutation found in client code.",
        "Verify RLS policies restrict who can delete from this table.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="baas_delete_call",
        validation_status="lead",
    ),
    # Wave 4.5 — Auth flow analysis detector
    Detector(
        "baas_password_auth",
        r"signInWithPassword",
        "info",
        "Password-based authentication flow detected in client code.",
        "Ensure password policies, rate limiting, and email confirmation are configured.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="baas_password_auth",
        validation_status="lead",
    ),
    # Wave 4.6 — Realtime channel security detectors
    Detector(
        "baas_realtime_channel",
        r"\.channel\(['\"]([^'\"]+)['\"]\)",
        "info",
        "Supabase Realtime channel subscription in client code.",
        "Verify channel policies restrict who can subscribe.",
        ["sourcemaps", "code"],
        1,
        1,
        "baas",
        "baas_realtime_channel",
        "lead",
    ),
    Detector(
        "baas_realtime_subscribe",
        r"\.on\(['\"]postgres_changes['\"]",
        "info",
        "Supabase Realtime postgres_changes subscription in client code.",
        "Verify RLS policies apply to realtime subscriptions.",
        ["sourcemaps", "code"],
        pack="baas",
        finding_type="baas_realtime_subscribe",
        validation_status="lead",
    ),
    # ------------------------------------------------------------------
    # Runtime-only detectors — patterns only visible in live HTTP traffic
    # ------------------------------------------------------------------
    Detector(
        "otp_in_response",
        # A six-digit "pincode" is an Indian postal code.
        r"""(?:"otp"|"OTP"|"verification_code"|"verificationCode"|"2fa_code"|"twoFactorCode"|"sms_code"|"smsCode"|"pin_?code"(?!\s*:\s*["']?\d{6}\b)|"one_time_password"|"mfa_code")\s*:\s*["']?((?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,8})\b["']?""",
        "critical",
        "OTP or verification code found in API response body. Server sends the code to the client instead of validating server-side.",
        "Move OTP validation server-side. The server should verify the code, never send it to the client. This enables client-side OTP bypass.",
        ["sourcemaps", "code", "logs"],
        4,
        1,
        "appsec",
        "otp_in_response",
        "validated",
        ("https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",),
        True,
        attack_scenario="The server sends the OTP value in the API response. An attacker reads it from the network tab and enters it — bypassing two-factor authentication entirely. This is a recurring cause of real-world authentication breaches.",
    ),
    Detector(
        "hardcoded_credential_in_bundle",
        r"(?:(?:master[_-]?)?(?:password|passwd|pwd)|secret[_-]?key|admin[_-]?(?:password|secret|token)|default[_-]?(?:password|secret))\s*[:=]\s*[\"']([A-Za-z0-9!@#$%^&*_\-+=.]{8,64})[\"']",
        "high",
        "Hardcoded password or secret found in code.",
        "Remove the hardcoded credential, use environment variables or a secret manager, and rotate the exposed value.",
        ["code", "sourcemaps", "logs"],
        8,
        1,
        "appsec",
        "hardcoded_credential",
        "lead",
        (),
        False,
        attack_scenario="A hardcoded password in a JS bundle is accessible to any user who downloads the file. If it's a master password or admin secret, it grants full access bypass.",
        min_entropy=3.5,
    ),
]


# At least one literal must occur in every ASCII match of the named rule.
# Key by object identity so new rules and caller-supplied replacements run in full.
_LITERALS = {
    "openai_api_key": ("sk-",), "anthropic_api_key": ("sk-ant-",), "openrouter_api_key": ("sk-or-",),
    "gemini_api_key": ("aiza",), "huggingface_token": ("hf_",), "replicate_api_key": ("r8_",),
    "perplexity_api_key": ("pplx-",), "anyscale_api_key": ("esecret_",), "groq_api_key": ("gsk_",),
    "github_pat": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "aws_access_key": ("akia", "asia"), "aws_secret_key": ("aws", "akia", "asia"),
    "google_service_account": ("service_account",), "firebase_server_key": ("aaaa",),
    "stripe_secret_key": ("sk_",), "stripe_restricted_key": ("rk_",),
    "slack_token": ("xox",), "slack_webhook": ("hooks.slack.com",),
    "gitlab_token": ("glpat-",), "npm_token": ("npm_",), "sendgrid_api_key": ("sg.",),
    "doppler_token": ("dp.",), "digitalocean_token": ("_v1_",),
    "posthog_personal_key": ("phx_",), "posthog_project_secret": ("phs_",),
    "sonarqube_token": ("squ_", "sqa_", "sqp_"), "rubygems_api_key": ("rubygems_",),
    "trigger_dev_secret": ("tr_",), "resend_api_key": ("re_",),
    "google_oauth_client_secret": ("gocspx-",), "postman_api_key": ("pmak-",),
    "postman_collection_key": ("pmat-",), "neon_api_key": ("napi_",),
    "pypi_upload_token": ("pypi-",), "database_url": ("://",),
    "dotnet_sql_connection_string": ("password", "pwd"), "private_key": ("-----begin ",),
    "jwt_token": ("eyj",), "supabase_secret_key": ("sb_secret_",), "bearer_token": ("bearer",),
    "http_basic_auth": ("://",), "mcp_config_secret": ("key", "token", "secret", "password"),
    "hidden_prompt_injection": ("ignore ", "exfiltrate ", "send ", "hidden instruction"),
    "graphql_introspection_hint": ("__schema", "__type", "introspectionquery"),
    "source_map_reference": ("sourcemappingurl=",), "npm_optional_dep_git_ref": ('"optionaldependencies"',),
    "gh_actions_pull_request_target": ("pull_request_target",),
    "gh_actions_pwn_request_head_ref": ("pull_request_target",), "gh_actions_secrets_tojson": ("tojson",),
    "shai_hulud_c2_domain": (".getsession.", ".masscan.", "git-tanstack."),
    "npm_prepare_bun_payload": ('"prepare"', '"preinstall"', '"postinstall"'),
    "gh_actions_unpinned_action": ("uses:",), "gh_actions_unpinned_docker_action": ("uses:",),
    "gh_actions_write_all_permissions": ("write-all",), "gh_actions_secret_echoed_in_run": ("secrets.",),
    "webhook_url": ("://",), "private_ip": ("10.", "172.", "192.168."),
    "secret_in_logs_lead": ("console.", "logger.", "print"),
}
REQUIRED_LITERALS = {id(d): _LITERALS[d.id] for d in DETECTORS if d.pack == "leak" and d.id in _LITERALS}


def normalize_packs(packs: Optional[Iterable[str]] = None, profile: str = "launch-gate", surface: str = "local") -> Tuple[str, ...]:
    if packs:
        requested = tuple(dict.fromkeys(pack.strip().lower() for pack in packs if pack and pack.strip()))
    else:
        profile_map = EXTENSION_PROFILE_PACKS if surface == "extension" else WEB_PROFILE_PACKS if surface == "web" else PROFILE_PACKS
        requested = tuple(profile_map.get((profile or "launch-gate").strip().lower(), PROFILE_PACKS["launch-gate"]))

    invalid = [pack for pack in requested if pack not in DETECTOR_PACKS]
    if invalid:
        raise ValueError(f"Unknown detector pack(s): {', '.join(invalid)}")
    if surface in {"extension", "web"}:
        repo_only = [pack for pack in requested if pack in {"correctness", "housekeeping"}]
        if repo_only:
            raise ValueError(f"Repo-only detector pack(s): {', '.join(repo_only)}")
    return requested


def categories_for_packs(packs: Sequence[str]) -> Tuple[str, ...]:
    categories = set()
    for detector in DETECTORS:
        if detector.pack in packs:
            categories.update(detector.categories)
    return tuple(sorted(categories))


def detectors_for_categories(categories: Iterable[str], packs: Optional[Iterable[str]] = None, extension_only: bool = False) -> List[Detector]:
    requested = {category.strip().lower() for category in categories if category.strip()}
    requested_packs = set(normalize_packs(packs, profile="full")) if packs else set(DETECTOR_PACKS)
    detectors = [
        detector for detector in DETECTORS
        if detector.pack in requested_packs and (not extension_only or detector.extension)
    ]
    if not requested:
        return detectors
    return [detector for detector in detectors if requested.intersection(detector.categories)]


def detectors_for_packs(packs: Iterable[str], extension_only: bool = False) -> List[Detector]:
    requested_packs = set(normalize_packs(packs, profile="full"))
    return [
        detector for detector in DETECTORS
        if detector.pack in requested_packs and (not extension_only or detector.extension)
    ]
