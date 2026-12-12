# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Command Line Interface for Axoltek Report v2 & Compliance Crosswalk Engine."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from axoltek.report.model import build_report_model, save_report_model
from axoltek.report.renderer import build_report_v2
from axoltek.report.auditor_pack import build_auditor_pack


def add_auditor_pack_arguments(parser: argparse.ArgumentParser) -> None:
    """Options of the ``auditor-pack`` subcommand (also used by ``python -m axoltek.report.auditor_pack``)."""
    parser.add_argument("engagement_dir", help="Path to engagement directory")
    parser.add_argument("--out", help="Custom output zip path (default: <engagement>/report/auditor-evidence-pack.zip)")
    parser.add_argument("--dir", default=None,
                        help="Also write the pack unzipped into this new or empty folder (inside the engagement "
                             "only <engagement>/report/auditor-pack*/ is allowed)")
    parser.add_argument("--frameworks", default=None,
                        help="Comma list of framework keys for the control evidence matrix and readiness sheets, "
                             "e.g. ISO-27001-2022,PCI-DSS-4.0.1 (default: scope.json reporting.frameworks, the "
                             "org profile, or ISO 27001 + SOC 2 + PCI DSS + NIST CSF)")
    parser.add_argument("--lang", default="en",
                        help="Pack language for README, banners and headings (en, es, fr, de, it, pt, ja, ko, "
                             "zh-Hans, zh-Hant); control ids and attributions stay English")
    parser.add_argument("--include-evidence", action="store_true",
                        help="Copy verified evidence files into evidence/ (may contain personal data; masked "
                             "unless reporting.credentialDisclosure is 'full')")
    parser.add_argument("--include-authorization-doc", action="store_true",
                        help="Include the signed authorisation document when its local path is recorded")
    parser.add_argument("--sign", action="store_true",
                        help="Sign 00-pack-manifest.json with an Ed25519 key (needs --signing-key)")
    parser.add_argument("--signing-key", default=None,
                        help="Ed25519 private key PEM for --sign (passphrase from AXOLTEK_KEY_PASSPHRASE "
                             "or --passphrase-stdin)")
    parser.add_argument("--passphrase-stdin", action="store_true",
                        help="Read the signing key passphrase from stdin")


def run_auditor_pack(args: argparse.Namespace) -> int:
    """Build the pack from parsed ``auditor-pack`` arguments; returns a process exit code."""
    eng = Path(args.engagement_dir)
    if not eng.is_dir():
        print(f"Error: Engagement directory not found: {eng}", file=sys.stderr)
        return 1
    if getattr(args, "sign", False) and not getattr(args, "signing_key", None):
        print("Error: --sign needs --signing-key <Ed25519 private key PEM>", file=sys.stderr)
        return 2
    passphrase = None
    if getattr(args, "sign", False):
        from axoltek.trust.keys import read_passphrase
        passphrase = read_passphrase(getattr(args, "passphrase_stdin", False))
    try:
        res = build_auditor_pack(
            eng, None, out=args.out, out_dir=getattr(args, "dir", None),
            frameworks=getattr(args, "frameworks", None) or None, lang=getattr(args, "lang", "en") or "en",
            include_evidence=getattr(args, "include_evidence", False),
            include_authorization_doc=getattr(args, "include_authorization_doc", False),
            sign=getattr(args, "sign", False), signing_key=getattr(args, "signing_key", None),
            signing_key_passphrase=passphrase)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # never echo a passphrase; type + message only
        print(f"Error building auditor pack: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"Auditor evidence pack created: {res['zip']}")
    if res.get("dir"):
        print(f"Auditor evidence pack folder: {res['dir']}")
    print(f"Pack SHA-256: {res['pack_sha256']}" + (" (signed)" if res.get("signed") else ""))
    return 0


def _frameworks_arg(value: Optional[str]) -> List[str]:
    """Validate ``--frameworks`` against the loaded catalogues (exact key match; never a path)."""
    from axoltek.report.renderer import validate_frameworks
    return validate_frameworks(value) if value else []


def main() -> None:
    parser = argparse.ArgumentParser(description="Axoltek Report v2 & Compliance Crosswalk CLI")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # Subcommand: render
    render_parser = subparsers.add_parser("render", help="Render posture-report.html and posture-report.md")
    render_parser.add_argument("engagement_dir", help="Path to engagement directory")
    render_parser.add_argument("--html-out", help="Custom output path for posture-report.html")
    render_parser.add_argument("--md-out", help="Custom output path for posture-report.md")
    render_parser.add_argument("--demo-mode", action="store_true", help="Include synthetic demo findings")
    render_parser.add_argument("--lang", default="en", help="Report chrome language (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant)")
    render_parser.add_argument("--variant", default=None,
                               help="Also render audience variants from the same model: board, regulator, insurer, "
                                    "itadmin, auditor, a comma list, or all (default: none; the standard outputs "
                                    "are unchanged)")
    render_parser.add_argument("--frameworks", default=None,
                               help="Comma list of framework keys for the gap views, e.g. "
                                    "ISO-27001-2022,PCI-DSS-4.0.1 (overrides scope.json reporting.frameworks; "
                                    "keys must match a loaded control catalogue)")
    render_parser.add_argument("--no-lifecycle-write", action="store_true",
                               help="Read lifecycle/triage.json but do not update it (dry runs)")

    # Subcommand: model
    model_parser = subparsers.add_parser("model", help="Generate report-model.json facts core")
    model_parser.add_argument("engagement_dir", help="Path to engagement directory")
    model_parser.add_argument("--out", help="Custom output path for report-model.json")
    model_parser.add_argument("--demo-mode", action="store_true", help="Include synthetic demo findings")

    # Subcommand: auditor-pack
    pack_parser = subparsers.add_parser("auditor-pack", help="Build auditor evidence pack zip (axoltek.auditor-pack/2)")
    add_auditor_pack_arguments(pack_parser)

    args = parser.parse_args()

    eng = Path(args.engagement_dir)
    if not eng.exists():
        print(f"Error: Engagement directory not found: {eng}", file=sys.stderr)
        sys.exit(1)

    if args.subcommand == "render":
        variants = []
        if getattr(args, "variant", None):
            from axoltek.report.renderer import parse_report_variants
            try:
                variants = parse_report_variants(args.variant)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(2)
        try:
            frameworks = _frameworks_arg(getattr(args, "frameworks", None))
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(2)
        kw = {"frameworks": frameworks} if frameworks else {}
        html, md, rem = build_report_v2(
            engagement_dir=eng,
            out_html=args.html_out,
            out_md=args.md_out,
            demo_mode=args.demo_mode,
            lang=getattr(args, "lang", "en"),
            persist_lifecycle=not getattr(args, "no_lifecycle_write", False),
            **kw,
        )
        print(f"Report v2 HTML: {html}")
        print(f"Report v2 Markdown: {md}")
        print(f"Remediation report: {rem}")
        if variants:
            from axoltek.report.renderer import build_report_variants
            for vp in build_report_variants(eng, variants, demo_mode=args.demo_mode,
                                            lang=getattr(args, "lang", "en"), **kw):
                print(f"Report variant: {vp}")

    elif args.subcommand == "model":
        m = build_report_model(eng, demo_mode=args.demo_mode)
        out_p = Path(args.out) if args.out else eng / "report" / "report-model.json"
        save_report_model(m, out_p)
        print(f"Report model saved: {out_p}")

    elif args.subcommand == "auditor-pack":
        # report_model=None: use report/report-model.json if present, else build it (no lifecycle write).
        code = run_auditor_pack(args)
        if code:
            sys.exit(code)


if __name__ == "__main__":
    main()

