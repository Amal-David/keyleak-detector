"""Side-effect-free discovery of the installed scanner's defensive capabilities."""

from . import __version__
from .bundles import BUNDLES, runnable_packs, unpopulated_packs
from .detectors import DETECTORS, DETECTOR_PACKS, PROFILE_PACKS
from .models import REPORT_SCHEMA_VERSION


def capability_catalog():
    """Describe registry coverage without equating registered rules with validation."""
    return {
        "schema_version": 1,
        "scanner_version": __version__,
        "discovery_only": True,
        "positioning": "Local evidence collection and remediation verification for security agents.",
        "portable_skill": {
            "name": "keyleak",
            "path": "skills/keyleak/SKILL.md",
            "installation_guide": "docs/AGENT_SKILLS.md",
            "hosts": ["claude-code", "codex", "omp"],
            "distribution": "Repository-distributed; install the skill separately from the CLI.",
        },
        "workflows": [
            {"id": "local-secrets", "command": "local", "network": False,
             "purpose": "Find credential patterns in local config, logs and source maps.",
             "skill": "keyleak-local-review"},
            {"id": "agent-assets", "command": "local", "include": "agent-assets", "network": False,
             "purpose": "Check skill instructions, agent rules and MCP configuration for credential patterns.",
             "skill": "keyleak-agent-assets"},
            {"id": "python-serialization", "command": "local", "include": "serialization", "network": False,
             "purpose": "Review Python generated credential holders and direct same-file serializers; leads only.",
             "skill": "keyleak-local-review"},
            {"id": "supply-chain", "command": "self-audit", "network": False,
             "purpose": "Review repository dependency and workflow hygiene.", "skill": "keyleak-local-review"},
            {"id": "artifact-secrets", "command": "archive", "network": False,
             "purpose": "Inspect bounded archive contents and produce an evidence envelope.",
             "skill": "keyleak-local-review"},
            {"id": "guard-stream", "command": "guard", "network": False,
             "purpose": "Read UTF-8 lines from standard input. Emit finding metadata, gaps and an EOF summary as JSONL.",
             "skill": "keyleak-local-review"},
            {"id": "inspect-local", "command": "inspect", "network": False,
             "purpose": "Check local files, release archives, mobile apps, wheels and JARs without execution.",
             "skill": "keyleak-local-review"},
            {"id": "inspect-npm", "command": "inspect", "network": True, "required_flags": ["--authorized"],
             "purpose": "Fetch one authorized public npm release and verify its integrity before static inspection.",
             "skill": None},
            {"id": "audit-plan", "command": "audit", "required_flags": ["--plan"], "network": False,
             "purpose": "Preview target classification, phases, bounds and skipped work without execution.",
             "skill": "keyleak-audit"},
            {"id": "browser-observation", "command": "browser-scan", "network": True,
             "purpose": "Observe an authorized page and browser-visible content; requires explicit scope review.",
             "skill": None},
            {"id": "site-observation", "command": "site-scan", "network": True,
             "purpose": "Bounded authorized crawling; host scope and egress need separate review.", "skill": None},
            {"id": "report-triage", "command": None, "network": False,
             "purpose": "Review existing redacted JSON/SARIF evidence, coverage and remediation.",
             "skill": "keyleak-report-triage"},
        ],
        "packs": [
            {"id": pack, "description": description,
             "registered_rule_count": sum(rule.pack == pack for rule in DETECTORS),
             "status": "registered" if any(rule.pack == pack for rule in DETECTORS) else "unpopulated"}
            for pack, description in DETECTOR_PACKS.items()
        ],
        "profiles": {key: list(value) for key, value in PROFILE_PACKS.items()},
        "rules": [
            {"id": rule.canonical_id, "pack": rule.pack, "severity": rule.severity,
             "validation_status": rule.validation_status, "categories": list(rule.categories),
             "extension_eligible": rule.extension, "description": rule.description}
            for rule in DETECTORS
        ],
        "bundles": [
            {"id": bundle.id, "runnable_packs": list(runnable_packs(bundle)),
             "unpopulated_packs": list(unpopulated_packs(bundle)),
             "declared_phases": list(bundle.phases),
             "execution_note": "Declared phases are not an execution guarantee; inspect the selected command and resulting coverage."}
            for bundle in BUNDLES.values()
        ],
        "report_contract": {
            "schema_version": REPORT_SCHEMA_VERSION,
            "documentation": "docs/REPORT_FORMAT.md",
            "formats": ["json", "sarif", "markdown", "html"],
            "coverage_statuses": ["complete", "incomplete", "unknown"],
            "fingerprints": "Cross-run fingerprints require a shared KEYLEAK_FINDING_FINGERPRINT_KEY; finding.id is report-local.",
            "exit_codes": {"0": "Command completed successfully. Plans and discovery do not scan; inspect coverage in scan reports.",
                           "1": "Command failed, or audit phases were incomplete.", "2": "Threshold reached or coverage incomplete (audit-only incompleteness uses 1)."},
            "interpretation": "A pattern match or correlated lead is not proof of exploitability. Inspect validation_status and coverage.",
        },
        "limitations": [
            "Registry counts do not include procedural checks and do not measure vulnerability-class coverage.",
            "Skill and agent asset checks detect credential patterns, not prompt-injection resistance or sandbox safety.",
            "Python serialization review does not trace JavaScript or cross-file flows.",
            "No autonomous exploitation or attack execution is provided by these discovery workflows.",
            "Network commands are not made safe or authorized by catalog discovery.",
        ],
    }
