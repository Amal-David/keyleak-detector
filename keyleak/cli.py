"""Command-line interface for KeyLeak Detector."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from typing import Any, Dict, List, Optional

import requests

from pathlib import Path

from . import __version__
from .detectors import DETECTOR_PACKS, normalize_packs
from .local_scanner import DEFAULT_INCLUDES, scan_path
from .models import ContextModel, ScanReport, coverage_is_incomplete
from .redaction import redact_url
from .reporting import (
    build_report,
    fail_threshold_met,
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    report_to_text,
)
from .offline_guard import install_socket_block, print_egress_banner
from .proxy import ProxyError, is_loopback_proxy, preflight, resolve_proxy
from .self_audit import run_self_audit
from .suppressions import apply_suppressions
from .install_policy import add_tool_install_flags


DEFAULT_SERVER = "http://127.0.0.1:5002"


def main(argv: Optional[List[str]] = None) -> int:
    """Dispatch CLI commands after enforcing configured credential and network boundaries."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if getattr(args, "provider_formats", False):
        from .detectors import require_provider_formats

        try:
            require_provider_formats()
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    if getattr(args, "context_model", False):
        from .context_model import weights

        try:
            weights()
        except (OSError, ValueError):
            print("The bundled context model is missing or unreadable.", file=sys.stderr)
            return 1

    if args.command == "audit" and any(
        getattr(args, name, "")
        for name in ("bearer", "cookie", "bearer_b", "cookie_b")
    ):
        print(
            "audit does not accept credentials on the command line; use a 0600 --auth-state file for single-user browser scans.",
            file=sys.stderr,
        )
        return 1

    if args.command == "capabilities":
        from .capabilities import capability_catalog
        catalog = capability_catalog()
        if args.json:
            print(json.dumps(catalog, indent=2, sort_keys=True))
        else:
            print(catalog["positioning"])
            for workflow in catalog["workflows"]:
                print(f"{workflow['id']}: {workflow['purpose']}")
            print("Use --json for rule, pack, bundle, skill, and report contracts.")
        return 0

    if args.command == "bundles":
        return _print_bundles()


    if args.command == "audit" and args.plan:
        from .audit import AuditError, plan_audit

        try:
            plan = plan_audit(_audit_options_from_args(args, proxy=args.proxy or None, offline=args.offline))
        except (AuditError, ValueError) as exc:
            print(f"audit plan failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0

    if args.command == "install-extension-host":
        from .extension_host_install import main as install_extension_host

        install_args = [
            item
            for extension_id in args.extension_id
            for item in ("--extension-id", extension_id)
        ]
        return install_extension_host(install_args)

    if getattr(args, "bundle", ""):
        if _apply_bundle_selection(args) != 0:
            return 1

    try:
        proxy = resolve_proxy(getattr(args, "proxy", "") or "")
    except ProxyError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    offline = getattr(args, "offline", False)
    if args.command == "php-check" and proxy:
        print("PHP checks do not support --proxy because the destination IP must be pinned directly.", file=sys.stderr)
        return 1
    if offline and args.command == "php-check":
        print("PHP URL assessment requires network access and cannot run with --offline.", file=sys.stderr)
        return 1
    if offline and proxy and not is_loopback_proxy(proxy):
        print(
            f"--offline allows only loopback proxies. Refusing {proxy!r}. "
            "Use a local proxy such as --proxy warp or --proxy tor.",
            file=sys.stderr,
        )
        return 1

    if offline:
        install_socket_block()
        print_egress_banner()

    if args.command == "guard":
        from .guard import guard_stream

        try:
            return guard_stream(sys.stdin.buffer, sys.stdout, context_model=args.context_model,
                                provider_formats=args.provider_formats, fail_on=args.fail_on)
        except OSError:
            print("Guard input or output failed. Coverage is incomplete.", file=sys.stderr)
            return 1

    if proxy and args.command not in {"database-audit", "inspect"}:
        try:
            preflight(proxy)
        except ProxyError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    if args.command == "inspect":
        from .archive_scanner import ArchiveScanError
        from .inspect import InspectionError, inspect_artifact

        try:
            report = inspect_artifact(args.target, authorized=args.authorized, offline=offline, proxy=proxy, fail_on=args.fail_on,
                                      context_model=args.context_model, provider_formats=args.provider_formats)
        except InspectionError as exc:
            print(f"Inspection failed: {exc}", file=sys.stderr)
            return 1
        except (ArchiveScanError, OSError, ValueError, RecursionError):
            print("Inspection failed: invalid or unreadable input.", file=sys.stderr)
            return 1
        # Test and example files in a shipped package are distributed to users too.
        args.no_default_suppressions = True
        return _emit_report(report, args)

    if args.command == "database-audit":
        from importlib.resources import files
        from .database_audit import audit_supabase_catalog, load_catalog

        if args.export_sql:
            print(files("keyleak").joinpath("supabase_catalog.sql").read_text(encoding="utf-8"), end="")
            return 0
        if not args.path:
            print("database-audit requires a catalog path or --export-sql", file=sys.stderr)
            return 1
        try:
            catalog_path = Path(args.path).expanduser()
            catalog_path = catalog_path.parent.resolve() / catalog_path.name
            findings, audit_status = audit_supabase_catalog(load_catalog(catalog_path), args.path)
        except (OSError, ValueError):
            print("Database metadata could not be read or was incomplete/invalid. Re-export with --export-sql.", file=sys.stderr)
            return 1
        report = build_report(args.path, findings, scan_mode="database-audit", packs=["baas"],
                              database_audits=[audit_status])
        if not any((args.json, args.html, args.sarif, args.markdown)):
            args.markdown = True
        return _emit_report(report, args)


    if args.command == "local":
        try:
            packs = normalize_packs(_split_optional_csv(args.packs), profile=args.launch_profile)
            if args.context_model and "leak" not in packs:
                raise ValueError(f"{args.context_model.flag} requires the leak pack")
            if args.provider_formats and "leak" not in packs:
                raise ValueError("--provider-formats requires the leak pack")
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if not Path(args.path).expanduser().exists():
            print(f"Path not found: {redact_url(args.path)}. To scan a running app, use `keyleak browser-scan <url>`.", file=sys.stderr)
        report = scan_path(
            args.path, includes=_split_includes(args.include), profile=args.launch_profile,
            packs=packs, scan_node_modules=args.scan_node_modules, scan_dist=args.scan_dist,
            scan_binaries=args.scan_binaries, context_model=args.context_model, provider_formats=args.provider_formats,
        )
        return _emit_report(report, args)

    if args.command in {"php-check", "incident-check"}:
        try:
            if args.command == "php-check":
                from .php_scanner import scan_php_url

                report = scan_php_url(args.url, proxy=proxy, offline=offline)
            else:
                from .incident_scanner import scan_incidents

                report = scan_incidents(args.path, ca_bundle=args.ca_bundle, railway=args.railway)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        # These limited assessments must retain their uncertainty and recovery guidance.
        args.suppressions_applied = True
        return _emit_report(report, args)

    if args.command == "audit":
        from .audit import AuditAuthorizationError, AuditError, run_audit

        try:
            report = run_audit(_audit_options_from_args(args, proxy=proxy, offline=offline))
        except AuditAuthorizationError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        except AuditError as exc:
            print(f"audit failed: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            print(f"audit failed: {exc.__class__.__name__}", file=sys.stderr)
            return 1
        args.suppressions_applied = True
        return _emit_report(report, args)

    if args.command == "scan":
        try:
            report = _scan_url(args)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        except requests.RequestException as exc:
            print(
                f"Unable to reach KeyLeak web scanner at {args.server}: {exc}\n"
                "Start it with `poetry run python app.py` or `docker compose up -d`.",
                file=sys.stderr,
            )
            return 1
        return _emit_report(report, args)

    if args.command == "self-audit":
        repo_root = Path(getattr(args, "path", ".") or ".").resolve()
        report = run_self_audit(repo_root)
        return _emit_report(report, args)

    if args.command == "explain":
        from .detectors import find_detector
        import json as _json

        canonical_id = args.detector_id
        if not canonical_id:
            print("explain requires a detector canonical_id (e.g. leak.openai_api_key)", file=sys.stderr)
            return 1
        detector = find_detector(canonical_id)
        if detector is None:
            print(f"unknown detector: {canonical_id}", file=sys.stderr)
            return 1
        card = detector.get_remediation().to_dict()
        if getattr(args, "json", False):
            print(_json.dumps(card, indent=2, sort_keys=True))
        else:
            lines = [
                f"# KeyLeak Remediation: {canonical_id}",
                "",
                f"**What leaked**: {card['what_leaked']}",
                "",
                f"**Why it matters**: {card['why_it_matters']}",
                "",
                "**Fix steps**:",
            ]
            for index, step in enumerate(card["fix_steps"] or ["(no steps documented)"], start=1):
                lines.append(f"  {index}. {step}")
            if card["verify_command"]:
                lines.extend(["", f"**Verify**: `{card['verify_command']}`"])
            print("\n".join(lines))
        return 0

    if args.command == "diff":
        from .diff import diff_reports, load_report

        try:
            baseline = load_report(Path(args.baseline_report))
            current = load_report(Path(args.current_report))
        except (OSError, ValueError, TypeError, AttributeError, KeyError, OverflowError):
            print("Could not load reports: unreadable, malformed, or unsupported JSON/SARIF report.", file=sys.stderr)
            return 1
        if not all(finding.fingerprint for finding in (*baseline.findings, *current.findings)):
            print("Some findings have no fingerprint, so they are matched by detector and file: "
                  "a key swapped for another in the same file is not reported. Set KEYLEAK_FINDING_FINGERPRINT_KEY for both scans to match exact keys.", file=sys.stderr)
        report = diff_reports(baseline, current)
        return _emit_report(report, args)

    if args.command == "feed":
        from .feeds import build_manifest, query_osv_malicious
        import json as _json

        if args.feed_command == "sync":
            try:
                entries = query_osv_malicious(ecosystem=args.ecosystem, proxy=proxy)
            except Exception as exc:
                print(f"feed sync failed: {exc}", file=sys.stderr)
                return 1
            document = build_manifest(entries)
            out_path = Path(args.out) if args.out else None
            if out_path:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(_json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
                print(f"Wrote {out_path} ({len(entries)} entries)")
            else:
                print(_json.dumps(document, indent=2, sort_keys=True))
            return 0
        print("Unknown feed command", file=sys.stderr)
        return 1

    if args.command == "archive":
        from .archive_scanner import scan_archive, ArchiveScanError
        import json as _json

        try:
            envelope = scan_archive(
                args.archive,
                as_of=args.as_of or None,
                profile=args.launch_profile,
                signer=args.signer,
                prev_hash=args.prev_hash,
                scan_binaries=args.scan_binaries,
                fail_on=args.fail_on,
            )
        except ArchiveScanError as exc:
            print(f"archive scan failed: {exc}", file=sys.stderr)
            return 1
        if args.out:
            Path(args.out).write_text(_json.dumps(envelope, indent=2, sort_keys=True), encoding="utf-8")
            print(f"Wrote {args.out}")
        else:
            print(_json.dumps(envelope, indent=2, sort_keys=True))
        from .reporting import fail_threshold_met
        from .models import ScanReport as _ScanReport
        report = _ScanReport.from_dict(envelope.get("report") or {})
        return 2 if (
            coverage_is_incomplete(report.extra.get("coverage"))
            or fail_threshold_met(report, args.fail_on)
        ) else 0

    if args.command == "watch":
        from .watch import cli_main as watch_main

        return watch_main(args)

    if args.command == "doctor":
        from .doctor import cli_main as doctor_main

        return doctor_main(args)

    if args.command == "demo":
        from .demo import cli_main as demo_main

        return demo_main(args)

    if args.command == "browser-scan":
        if "://" not in args.url:
            print(f"Add http:// or https:// to the address, for example https://{args.url}", file=sys.stderr)
            return 1
        try:
            from .browser_scanner import run_browser_scan
        except ImportError as exc:
            print(f"browser-scan requires Playwright: {exc}", file=sys.stderr)
            return 1
        try:
            extra_tables = _split_optional_csv(args.baas_tables)
            report = run_browser_scan(
                args.url,
                auth_state_path=args.auth_state or None,
                scan_budget_seconds=int(args.scan_budget),
                headless=not args.headed,
                baas_validate=args.baas_validate,
                baas_tables=extra_tables,
                proxy=proxy,
            )
        except KeyboardInterrupt:
            print("browser-scan stopped before it finished; no report was written.", file=sys.stderr)
            return 130
        except Exception as exc:
            print(f"browser-scan failed: {exc}", file=sys.stderr)
            return 1
        return _emit_report(report, args)

    if args.command == "site-scan":
        try:
            from .site_scanner import scan_site
        except ImportError as exc:
            print(f"site-scan requires Playwright: {exc}", file=sys.stderr)
            return 1
        try:
            extra_tables = _split_optional_csv(args.baas_tables)
            report = scan_site(
                args.domain,
                depth=int(args.depth),
                max_pages=int(args.max_pages),
                max_subdomains=int(args.max_subdomains),
                headless=not args.headed,
                baas_validate=args.baas_validate,
                baas_tables=extra_tables,
                scan_budget_seconds=int(args.scan_budget),
                launch_profile=args.launch_profile,
                offline=offline,
                proxy=proxy,
                auto_install=not args.no_auto_install,
            )
        except Exception as exc:
            print(f"site-scan failed: {exc}", file=sys.stderr)
            return 1
        return _emit_report(report, args)

    if args.command == "disclose":
        from .disclose import cli as disclose_cli

        return disclose_cli(args)

    if args.command == "allowlist-diff":
        from .allowlist_diff import audit_pr_diff

        try:
            base_text = ""
            if args.base_allowlist and args.base_allowlist != "/dev/null":
                base_text = Path(args.base_allowlist).read_text(encoding="utf-8")
            head_text = Path(args.head_allowlist).read_text(encoding="utf-8")
            changed = [
                Path(line.strip())
                for line in Path(args.changed_files).read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        except OSError as exc:
            print(f"Unable to read allowlist-diff inputs: {exc}", file=sys.stderr)
            return 1
        report = audit_pr_diff(Path(args.repo_root), base_text, head_text, changed)
        return _emit_report(report, args)

    parser.print_help()
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keyleak",
        description="Local runtime leak detector for modern web apps.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Refuse any outbound socket. Only loopback connections allowed.",
    )
    parser.add_argument(
        "--proxy",
        default="",
        metavar="URL",
        help=(
            "Route scan traffic through a proxy for privacy. Accepts http://, "
            "https://, socks5:// URLs, or the aliases 'warp' (Cloudflare WARP, "
            "socks5://127.0.0.1:40000) and 'tor' (socks5://127.0.0.1:9050). "
            "Must precede the subcommand. SOCKS5 needs `pip install requests[socks]`."
        ),
    )
    parser.add_argument(
        "--no-default-suppressions",
        action="store_true",
        help=(
            "Disable the built-in fixture-path suppressions "
            "(.env.example, /fixtures/, /tests/, docs/, etc.). "
            "Default is to suppress; use this flag to see EVERY finding."
        ),
    )
    parser.add_argument("--version", action="version", version=f"keyleak {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    php_check = subparsers.add_parser("php-check", help="Assess PHP banners over a direct connection (no proxy); never an exploit test.")
    php_check.add_argument("url")
    php_check.add_argument("--authorized", action="store_true", required=True,
                           help="Confirm you own or have permission to check this URL.")
    php_check.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    _add_format_flags(php_check)

    incidents = subparsers.add_parser("incident-check", help="Check selected manifests and an optional PEM bundle against the October 2026 incident snapshot.")
    incidents.add_argument("path")
    incidents.add_argument("--ca-bundle", default="", help="Explicit PEM trust bundle to inspect without modifying it.")
    incidents.add_argument("--railway", action="store_true", help="Include recovery guidance for operator-declared Railway usage.")
    incidents.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    _add_format_flags(incidents)

    capabilities = subparsers.add_parser("capabilities", help="Discover installed checks, skills, coverage limits and report contracts without scanning.")
    capabilities.add_argument("--json", action="store_true", help="Emit the versioned capability catalog.")

    subparsers.add_parser("bundles", help="List scan bundles (named groups of detector packs + scan phases).")

    extension_host = subparsers.add_parser(
        "install-extension-host",
        help="Install the one-time Chrome helper that starts the local Docker scanner.",
    )
    extension_host.add_argument(
        "--extension-id",
        action="append",
        default=[],
        help="Chrome extension ID to authorize when automatic discovery is unavailable.",
    )

    scan = subparsers.add_parser("scan", help="Scan a running web app through the local KeyLeak web scanner.")
    scan.add_argument("url")
    scan.add_argument("--server", default=DEFAULT_SERVER)
    scan.add_argument("--profile", default="browser", choices=["browser", "authenticated"])
    scan.add_argument("--launch-profile", default="launch-gate", choices=["launch-gate", "local-dev", "bug-bounty", "ci", "full"])
    scan.add_argument("--packs", default="", help=f"Comma-separated detector packs. Available: {', '.join(DETECTOR_PACKS)}")
    scan.add_argument("--bundle", default="", help="Scan bundle (named group of packs + phases). Run `keyleak bundles` to list. Selects the bundle's packs; overrides --packs.")
    scan.add_argument("--bearer", default="")
    scan.add_argument("--cookie", default="")
    scan.add_argument("--bearer-b", default="", help="Second throwaway user's bearer token for access-control comparison.")
    scan.add_argument("--cookie-b", default="", help="Second throwaway user's cookie for access-control comparison.")
    scan.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    scan.add_argument("--baseline", default="", help="Suppress findings already present in a previous KeyLeak JSON report.")
    scan.add_argument("--allowlist", default="", help="Suppress known findings from a JSON or line-based allowlist.")
    _add_format_flags(scan)

    local = subparsers.add_parser("local", help="Scan local files for secrets, MCP configs, source maps, and CI leaks.")
    local.add_argument("path", nargs="?", default=".", help="File or folder to scan. Defaults to the current folder.")
    local.add_argument("--include", default=",".join(DEFAULT_INCLUDES), help="Comma-separated file categories; serialization opts into Python credential-holder and serializer review.")
    local.add_argument("--scan-node-modules", action="store_true", help="Boundedly scan JavaScript/TypeScript sources inside node_modules for worm behavior and known fingerprints.")
    local.add_argument("--scan-dist", action="store_true", help="Include the root dist/ build output in the bounded local scan.")
    local.add_argument("--scan-binaries", action="store_true", help="Opt in to bounded printable-string scanning of recognized binary artifacts.")
    local.add_argument("--launch-profile", default="launch-gate", choices=["launch-gate", "local-dev", "bug-bounty", "ci", "full"])
    local.add_argument("--packs", default="", help=f"Comma-separated detector packs. Available: {', '.join(DETECTOR_PACKS)}")
    local.add_argument("--bundle", default="", help="Scan bundle (named group of packs). Run `keyleak bundles` to list. Selects the bundle's packs; overrides --packs.")
    local.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    local.add_argument("--baseline", default="", help="Suppress findings already present in a previous KeyLeak JSON report.")
    local.add_argument("--allowlist", default="", help="Suppress known findings from a JSON or line-based allowlist.")
    _add_format_flags(local)

    database_audit = subparsers.add_parser("database-audit", help="Read-only Supabase catalog audit with SQL fixes for review; Convex source checks run automatically in local scans.")
    database_audit.add_argument("path", nargs="?", help="Owner-exported catalog JSON. Local scans automatically read .keyleak/database-audit.json.")
    database_audit.add_argument("--export-sql", action="store_true", help="Print the read-only Supabase catalog collector without executing SQL.")
    database_audit.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    _add_format_flags(database_audit)

    audit = subparsers.add_parser(
        "audit",
        help="Agentic front door: plan, run, triage, and persist a redacted security audit.",
    )
    audit.add_argument("target", help="Local path, archive, URL, or domain to audit.")
    audit.add_argument("--intent", default="security-audit", choices=["ship", "security-audit", "bug-bounty"])
    audit.add_argument(
        "--assessment-mode",
        default="balanced",
        choices=["balanced", "blue-team", "red-team"],
        help="Frame the summary around defensive posture, attacker-perspective questions, or both; permissions do not change.",
    )
    audit.add_argument("--depth", default="", choices=["passive", "active", "exploit-validation"])
    audit.add_argument(
        "--authorized-scope",
        default="",
        help="Operator scope statement required with --attest-network-scope for active network audits; not technical authorization proof.",
    )
    audit.add_argument(
        "--attest-network-scope",
        action="store_true",
        help="Explicitly attest that the stated scope authorizes this network assessment; this is not independently verified.",
    )
    audit.add_argument("--plan", action="store_true", help="Print a redacted plan without running scanners, network checks, or installation.")
    audit.add_argument("--out-dir", default="", help="Write audit artifacts here; default .keyleak/audits/<timestamp>-<target>.")
    audit.add_argument("--launch-profile", default="", choices=["", "launch-gate", "local-dev", "bug-bounty", "ci", "full"])
    audit.add_argument("--crawl-depth", default="3", help="Link crawl depth for domain audits.")
    audit.add_argument("--max-pages", default="100", help="Maximum pages for domain audits.")
    audit.add_argument("--max-subdomains", default="50", help="Maximum subdomains for domain audits.")
    audit.add_argument("--scan-budget", default="30", help="Per-page timeout in seconds.")
    audit.add_argument(
        "--include-subdomains",
        action="store_true",
        help="Explicitly expand a domain target to its registrable domain and discovered subdomains. Default is the exact host only.",
    )
    audit.add_argument("--headed", action="store_true", help="Show browser windows.")
    audit.add_argument("--baas-validate", action="store_true", help="Enable active BaaS validation probes.")
    audit.add_argument("--auth-state", default="", help="Path to a 0600 Playwright storageState.json for an authenticated single-user scan.")
    audit.add_argument("--bearer", default="", help=argparse.SUPPRESS)
    audit.add_argument("--cookie", default="", help=argparse.SUPPRESS)
    audit.add_argument("--bearer-b", default="", help=argparse.SUPPRESS)
    audit.add_argument("--cookie-b", default="", help=argparse.SUPPRESS)
    audit.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    audit.add_argument("--baseline", default="", help="Suppress findings already present in a previous KeyLeak JSON report.")
    audit.add_argument("--allowlist", default="", help="Suppress known findings from a JSON or line-based allowlist.")
    _add_audit_format_flags(audit)

    self_audit = subparsers.add_parser(
        "self-audit",
        help="Audit KeyLeak's own repo for supply-chain hygiene (tag pins, dangerous triggers, lockfile, CODEOWNERS).",
    )
    self_audit.add_argument("path", nargs="?", default=".")
    self_audit.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    self_audit.add_argument("--baseline", default="")
    self_audit.add_argument("--allowlist", default="")
    _add_format_flags(self_audit)

    explain = subparsers.add_parser(
        "explain",
        help="Print the structured Remediation card for a detector.",
    )
    explain.add_argument("detector_id", help="canonical id, e.g. leak.openai_api_key")
    explain.add_argument("--json", action="store_true", help="Emit the card as JSON.")

    diff_cmd = subparsers.add_parser(
        "diff",
        help="Surface findings new in <current> relative to <baseline>.",
    )
    diff_cmd.add_argument("baseline_report", help="Path to baseline JSON or SARIF report.")
    diff_cmd.add_argument("current_report", help="Path to current JSON or SARIF report.")
    diff_cmd.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    diff_cmd.add_argument("--baseline", default="")
    diff_cmd.add_argument("--allowlist", default="")
    _add_format_flags(diff_cmd)

    feed = subparsers.add_parser(
        "feed",
        help="Manage the signed IOC feed.",
    )
    feed_sub = feed.add_subparsers(dest="feed_command")
    feed_sync = feed_sub.add_parser("sync", help="Pull OSV.dev MAL- advisories and emit a signed manifest.")
    feed_sync.add_argument("--ecosystem", default="npm", help="OSV ecosystem to query (npm, PyPI, Maven, ...).")
    feed_sync.add_argument("--out", default="", help="Write the manifest here. Default: keyleak/data/ioc_feed.json.")

    guard = subparsers.add_parser("guard", help="Read UTF-8 lines from stdin and emit local JSONL alerts without input text.")
    guard.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"],
                       help="Exit 2 at EOF on this severity or higher, or on incomplete coverage.")

    inspect = subparsers.add_parser("inspect", help="Statically check local files, release packages or an authorized npm release.")
    inspect.add_argument("target", help="Local file, folder, archive (including APK, wheel or JAR) or npm:[@scope/]name[@version].")
    inspect.add_argument("--authorized", action="store_true", help="Confirm permission to inspect an npm release.")
    for command in (local, inspect, guard):
        models = command.add_mutually_exclusive_group()
        models.add_argument(ContextModel.V4.flag, action="store_const", const=ContextModel.V4, default=False,
                            help="Flag possible credentials in text with the bundled offline v4 classifier.")
        models.add_argument(ContextModel.HYBRID.flag, dest="context_model", action="store_const", const=ContextModel.HYBRID,
                            help="Use programmed weights for clear text bindings and v4 for uncertain cases.")
        command.add_argument("--provider-formats", action="store_true",
                             help="Use Redact Secret's local format checks (formats extra). With either model, "
                                  "limit model leads to passwords, phrases and short authentication codes.")
    inspect.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    _add_format_flags(inspect)

    archive = subparsers.add_parser(
        "archive",
        help="Scan a deployment archive (tar/zip/dir) and emit a chain-of-custody envelope.",
    )
    archive.add_argument("archive", help="Path to a .tar.gz / .zip / directory.")
    archive.add_argument("--as-of", default="", help="Optional deploy timestamp to embed in the envelope.")
    archive.add_argument("--launch-profile", default="ci", choices=["launch-gate", "local-dev", "bug-bounty", "ci", "full"])
    archive.add_argument("--signer", default="anonymous")
    archive.add_argument("--prev-hash", default="", help="self_hash of the previous envelope in the chain.")
    archive.add_argument("--scan-binaries", action="store_true", help="Also scan recognized binary artifacts in the archive.")
    archive.add_argument("--out", default="", help="Write the envelope to this file instead of stdout.")
    archive.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])

    watch_cmd = subparsers.add_parser(
        "watch",
        help="Debounced incremental scan on file save; emits SARIF for VS Code.",
    )
    watch_cmd.add_argument("path", nargs="?", default=".")
    watch_cmd.add_argument("--out", default="", help="Path to SARIF output; default .keyleak/findings.sarif.")
    watch_cmd.add_argument("--interval", default="0.5", help="Poll interval in seconds.")
    watch_cmd.add_argument("--iterations", default="0", help="Cap iterations (0 = forever).")

    doctor = subparsers.add_parser(
        "doctor",
        help="Run env checks (Python, Playwright, mitmproxy, Node, network, allowlist).",
    )
    doctor.add_argument("--json", action="store_true")

    site_scan = subparsers.add_parser(
        "site-scan",
        help=(
            "Full Site Scan: enumerate subdomains (crt.sh + DNS) and crawl every page of a "
            "domain for secrets and BaaS misconfigurations. Authorized targets only."
        ),
    )
    site_scan.add_argument("domain", help="Domain or URL to scan (e.g., example.com)")
    site_scan.add_argument("--depth", default="3", help="Link crawl depth per host (default: 3).")
    site_scan.add_argument("--max-pages", default="100", help="Maximum pages to scan (default: 100).")
    site_scan.add_argument("--max-subdomains", default="50", help="Maximum subdomains to scan (default: 50).")
    add_tool_install_flags(site_scan)
    site_scan.add_argument("--launch-profile", default="launch-gate", choices=["launch-gate", "local-dev", "bug-bounty", "ci", "full"])
    site_scan.add_argument("--scan-budget", default="30", help="Per-page timeout in seconds.")
    site_scan.add_argument("--headed", action="store_true", help="Show browser windows.")
    site_scan.add_argument("--baas-validate", action="store_true", help="Enable active BaaS validation probes.")
    site_scan.add_argument("--baas-tables", default="", help="Extra table names to probe.")
    site_scan.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    site_scan.add_argument("--baseline", default="")
    site_scan.add_argument("--allowlist", default="")
    _add_format_flags(site_scan)

    demo = subparsers.add_parser(
        "demo",
        help="Scan the bundled vulnerable fixture and print a remediation report.",
    )
    demo.add_argument("--path", default="", help="Override the fixture path.")
    demo.add_argument("--markdown", action="store_true")

    browser_scan = subparsers.add_parser(
        "browser-scan",
        help="Headless Playwright runner that injects the analyzer and scans live SPAs.",
    )
    browser_scan.add_argument("url")
    browser_scan.add_argument("--auth-state", default="", help="Path to Playwright storageState.json for authenticated scans.")
    browser_scan.add_argument("--scan-budget", default="30", help="Per-page timeout in seconds.")
    browser_scan.add_argument("--headed", action="store_true", help="Show the browser window (debugging).")
    browser_scan.add_argument("--baas-validate", action="store_true", help="Enable active BaaS (Supabase/Firebase) validation probes against detected endpoints.")
    browser_scan.add_argument("--baas-tables", default="", help="Comma-separated extra table names to probe during BaaS validation.")
    browser_scan.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    browser_scan.add_argument("--baseline", default="")
    browser_scan.add_argument("--allowlist", default="")
    _add_format_flags(browser_scan)

    disclose = subparsers.add_parser(
        "disclose",
        help="Emit a signed disclosure packet for a third-party-credential finding.",
    )
    disclose.add_argument("finding_id", help="Finding.id from a KeyLeak JSON report.")
    disclose.add_argument("--from-report", required=True, help="Path to keyleak JSON report.")
    disclose.add_argument("--out", default="", help="Write to this file instead of stdout.")
    disclose.add_argument("--reporter", default="anonymous", help="Reporter handle to embed in the packet.")
    disclose.add_argument(
        "--signature-mode",
        default="hmac-sha256",
        choices=["none", "hmac-sha256", "cosign"],
        help="hmac-sha256 requires KEYLEAK_DISCLOSE_KEY; cosign requires the cosign binary.",
    )

    allowlist_diff = subparsers.add_parser(
        "allowlist-diff",
        help="Provenance gate: detect a PR that ships a payload and an allowlist entry suppressing it in the same diff.",
    )
    allowlist_diff.add_argument("--repo-root", default=".")
    allowlist_diff.add_argument("--base-allowlist", required=True)
    allowlist_diff.add_argument("--head-allowlist", required=True)
    allowlist_diff.add_argument("--changed-files", required=True)
    allowlist_diff.add_argument("--fail-on", default="critical", choices=["low", "medium", "high", "critical"])
    allowlist_diff.add_argument("--baseline", default="")
    allowlist_diff.add_argument("--allowlist", default="")
    _add_format_flags(allowlist_diff)

    return parser


def _scan_url(args: argparse.Namespace):
    payload = _scan_request_payload(args)
    response = requests.post(
        f"{args.server.rstrip('/')}/scan",
        json=payload,
        timeout=900,
    )
    response.raise_for_status()
    data = response.json()
    if isinstance(data.get("report"), dict):
        return ScanReport.from_dict(data["report"])
    return build_report(
        args.url,
        data.get("findings", []),
        scan_mode=data.get("scan_mode", args.profile),
        attack_vectors=data.get("attack_vectors"),
    )


def _scan_request_payload(args: argparse.Namespace) -> Dict[str, Any]:
    bearer = (args.bearer or "").strip()
    cookie = (args.cookie or "").strip()
    bearer_b = (getattr(args, "bearer_b", "") or "").strip()
    cookie_b = (getattr(args, "cookie_b", "") or "").strip()
    auth_config: Dict[str, Any] = {"mode": "none"}
    scan_mode = "basic"
    if bearer or cookie or args.profile == "authenticated":
        scan_mode = "extensive"
        auth_config = {
            "mode": "both" if bearer and cookie else "bearer" if bearer else "cookie" if cookie else "none",
            "bearer_token": bearer,
            "cookie": cookie,
        }
    payload = {
        "url": args.url,
        "scan_mode": scan_mode,
        "auth_config": auth_config,
        "launch_profile": getattr(args, "launch_profile", "launch-gate"),
        "packs": normalize_packs(
            _split_optional_csv(getattr(args, "packs", "")),
            profile=getattr(args, "launch_profile", "launch-gate"),
            surface="web",
        ),
    }
    if bearer_b or cookie_b:
        payload["comparison_auth_config"] = {
            "mode": "both" if bearer_b and cookie_b else "bearer" if bearer_b else "cookie",
            "bearer_token": bearer_b,
            "cookie": cookie_b,
        }
    return payload


def _emit_report(report, args: argparse.Namespace) -> int:
    """Apply suppression policy, serialize results, and fail on threshold or incomplete coverage."""
    if not getattr(args, "suppressions_applied", False):
        try:
            report = apply_suppressions(
                report,
                baseline_path=getattr(args, "baseline", ""),
                allowlist_path=getattr(args, "allowlist", ""),
                apply_defaults=not getattr(args, "no_default_suppressions", False),
            )
        except (OSError, ValueError) as exc:
            print(f"Unable to load suppression file: {redact_url(exc)}", file=sys.stderr)
            return 1

    if getattr(args, "command", "") == "local" and "scan_manifest" in report.extra:
        command = shlex.split(report.retest_command)
        policy = {"fail_on": args.fail_on}
        command.extend(["--fail-on", args.fail_on])
        for name in ("baseline", "allowlist"):
            value = getattr(args, name, "")
            if value:
                value = redact_url(Path(value).expanduser().resolve())
                command.extend(["--" + name, value])
                policy[name] = value
        for name in ("offline", "no_default_suppressions"):
            if getattr(args, name, False):
                command.insert(1, "--" + name.replace("_", "-"))
                policy[name] = True
        report.retest_command = shlex.join(command)
        report.extra["scan_manifest"]["cli_policy"] = policy

    elif getattr(args, "command", "") == "audit":
        report.retest_command += f" --fail-on {args.fail_on}"

    if getattr(args, "json", False):
        print(format_json(report))
    elif getattr(args, "sarif", False):
        print(format_sarif(report))
    elif getattr(args, "markdown", False):
        print(format_markdown(report))
    elif getattr(args, "html", False):
        print(format_html(report))
    else:
        print(report_to_text(report))

    coverage_incomplete = report.coverage_status == "incomplete"
    if fail_threshold_met(report, args.fail_on):
        return 2
    if coverage_incomplete:
        # Preserve audit's historical phase-failure status. Threshold failures
        # and explicit file-coverage gaps still use the shared gate status 2.
        file_coverage_incomplete = "coverage" in report.extra and coverage_is_incomplete(report.extra["coverage"])
        if getattr(args, "command", "") == "audit" and not file_coverage_incomplete:
            return 1
        return 2
    return 0


def _add_format_flags(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true", help="Emit KeyLeak JSON report.")
    group.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")
    group.add_argument("--markdown", action="store_true", help="Emit Markdown report.")
    group.add_argument("--html", action="store_true", help="Emit self-contained HTML report.")


def _add_audit_format_flags(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true", help="Emit KeyLeak JSON report.")
    group.add_argument("--markdown", action="store_true", help="Emit Markdown report.")
    group.add_argument("--html", action="store_true", help="Emit self-contained HTML report.")


def _audit_options_from_args(args: argparse.Namespace, *, proxy: Optional[str], offline: bool):
    from .audit import AuditOptions

    return AuditOptions(
        target=args.target,
        intent=args.intent,
        assessment_mode=args.assessment_mode,
        depth=args.depth or None,
        authorized_scope=args.authorized_scope,
        network_attested=args.attest_network_scope,
        out_dir=args.out_dir,
        launch_profile=args.launch_profile,
        max_pages=int(args.max_pages),
        max_subdomains=int(args.max_subdomains),
        crawl_depth=int(args.crawl_depth),
        scan_budget_seconds=int(args.scan_budget),
        headless=not args.headed,
        baas_validate=args.baas_validate,
        auth_state_path=args.auth_state,
        offline=offline,
        proxy=proxy,
        include_subdomains=args.include_subdomains,
        baseline_path=args.baseline,
        allowlist_path=args.allowlist,
        apply_default_suppressions=not getattr(args, "no_default_suppressions", False),
    )


def _print_bundles() -> int:
    from .bundles import BUNDLES, runnable_packs, unpopulated_packs
    print("Scan bundles  (keyleak scan --bundle <id>  /  keyleak local --bundle <id>):\n")
    for bundle in BUNDLES.values():
        kind = "probing" if bundle.is_probing else "navigation" if bundle.sends_requests else "passive"
        runnable = runnable_packs(bundle)
        status = "" if runnable else "  (NO runnable detectors yet)"
        print(f"  {bundle.id:<9} {bundle.title}  [{kind}]{status}")
        print(f"            {bundle.description}")
        print(f"            packs:  {', '.join(bundle.packs)}")
        print(f"            phases: {', '.join(bundle.phases)}")
        empties = unpopulated_packs(bundle)
        if empties:
            print(f"            note: packs not yet populated (later milestones): {', '.join(empties)}")
        print()
    return 0


def _apply_bundle_selection(args: argparse.Namespace) -> int:
    """Resolve --bundle into args.packs (the bundle's runtime packs).

    Honesty contract (audit W4): a bundle must either run what it advertises or
    say loudly that it does not. So we (a) HARD-FAIL a bundle with no runnable
    detectors instead of running an empty scan that "passes", and (b) emit an
    unmistakable WARNING naming the active phases this command does NOT execute,
    so a passive-only run is never mistaken for active coverage.
    """
    from .bundles import (
        NAVIGATION_PHASES, PROBING_PHASES, REPO_ONLY_PACKS,
        resolve_bundle, runnable_packs, unpopulated_packs,
    )
    try:
        bundle = resolve_bundle(args.bundle)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not runnable_packs(bundle):
        print(
            f"[bundle] ERROR: bundle {bundle.id!r} has NO runnable detectors yet — "
            f"its packs ({', '.join(bundle.packs)}) land in later milestones. Refusing "
            f"to run a scan that would find nothing. Pick another bundle (`keyleak bundles`).",
            file=sys.stderr,
        )
        return 1

    runtime_packs = [pack for pack in bundle.packs if pack not in REPO_ONLY_PACKS]
    args.packs = ",".join(runtime_packs)
    print(f"[bundle] {bundle.id}: packs={','.join(runtime_packs)} phases={','.join(bundle.phases)}", file=sys.stderr)

    empties = unpopulated_packs(bundle)
    if empties:
        print(f"[bundle] note: packs not yet populated (skipped; land in later milestones): {', '.join(empties)}", file=sys.stderr)

    not_run = [p for p in bundle.phases if p in NAVIGATION_PHASES or p in PROBING_PHASES]
    if not_run:
        print(
            f"[bundle] WARNING: this command runs PASSIVE detection only. The bundle's "
            f"active phases are NOT executed here: {', '.join(not_run)}. "
            f"Use `site-scan` (crawl/subdomain) or `browser-scan --baas-validate` (BaaS probes) "
            f"to run them; do not read this passive result as active coverage.",
            file=sys.stderr,
        )
    return 0


def _split_includes(value: str):
    return [part.strip() for part in value.split(",") if part.strip()]


def _split_optional_csv(value: str):
    if not value:
        return None
    return [part.strip() for part in value.split(",") if part.strip()]


if __name__ == "__main__":
    raise SystemExit(main())
