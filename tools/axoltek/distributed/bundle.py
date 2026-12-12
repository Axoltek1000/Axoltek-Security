# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Collector evidence bundle: export (collector side) and verify (aggregator side).

A bundle is a single .tgz holding one collector's finished engagement artifacts plus a signed
`manifest.json`. The manifest pins `scopeSha256`, `chainHeadSha256` (SHA-256 of the evidence
chain's last line) and `bundleSha256` (a content digest over every payload file). Signing the
manifest with the collector's Ed25519 key therefore authenticates the whole chain and every file
transitively — one signature covers all evidence.

Trust is pinned, not TOFU: the aggregator verifies the signature against the public key it already
holds for that collectorId. An unknown collector, a bad signature, a content-digest mismatch, a
broken chain, or a head/scope mismatch ⇒ the bundle is rejected and never merged.

Reuses axoltek.trust.keys (the same Ed25519 layer as the runner's operator-signature gate) and
axoltek.distributed.chain_verify. Pure stdlib + cryptography.
"""

from __future__ import annotations

import hashlib
import json
import tarfile
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.distributed.chain_verify import chain_head_sha256, verify_chain

BUNDLE_SCHEMA = "axoltek.collector-bundle/1"

# Payload dirs/files copied into a bundle (everything build_report_model + auditors read).
_PAYLOAD_DIRS = ["evidence", "assets", "findings"]
_PAYLOAD_FILES = ["scope.json", "activity-log.md", "approvals.json", "scope-proposals.json"]
_MANIFEST_NAME = "manifest.json"
_SIG_NAME = "manifest.json.sig"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


def _collect_payload(engagement_dir: Path) -> List[Tuple[str, Path]]:
    """Return [(arcname, abspath), ...] for every payload file, arcname using forward slashes."""
    out: List[Tuple[str, Path]] = []
    for d in _PAYLOAD_DIRS:
        base = engagement_dir / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file():
                out.append((p.relative_to(engagement_dir).as_posix(), p))
    for fn in _PAYLOAD_FILES:
        p = engagement_dir / fn
        if p.is_file():
            out.append((fn, p))
    return out


def _content_digest(payload: List[Tuple[str, Path]]) -> str:
    """Order-independent digest over {arcname: filehash}; excludes manifest + sig by construction."""
    mapping = {arc: _sha256_file(p) for arc, p in payload}
    canonical = json.dumps(mapping, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest().lower()


def build_manifest(engagement_dir: Union[str, Path], collector_id: str, site: str = "") -> Dict[str, Any]:
    """Build the bundle manifest dict (unsigned) for a finished engagement directory."""
    engagement_dir = Path(engagement_dir)
    scope_path = engagement_dir / "scope.json"
    scope_data: Dict[str, Any] = {}
    scope_sha = None
    if scope_path.exists():
        scope_sha = _sha256_file(scope_path)
        try:
            scope_data = json.loads(scope_path.read_text(encoding="utf-8-sig"))
        except Exception:
            scope_data = {}

    manifest_jsonl = engagement_dir / "evidence" / "evidence-manifest.jsonl"
    head = chain_head_sha256(manifest_jsonl)
    payload = _collect_payload(engagement_dir)

    return {
        "schema": BUNDLE_SCHEMA,
        "collectorId": collector_id,
        "site": site,
        "engagementId": scope_data.get("engagementId", scope_data.get("engagement", "ENG-ADHOC")),
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "scopeSha256": scope_sha,
        "chainHeadSha256": head,
        "evidenceEntryCount": _count_chain_entries(manifest_jsonl),
        "fileCount": len(payload),
        "bundleSha256": _content_digest(payload),
    }


def _count_chain_entries(manifest_jsonl: Path) -> int:
    if not manifest_jsonl.exists():
        return 0
    return len([ln for ln in manifest_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()])


def export_bundle(
    engagement_dir: Union[str, Path],
    collector_id: str,
    out_dir: Union[str, Path],
    site: str = "",
    private_key_path: Optional[Union[str, Path]] = None,
    passphrase: Optional[str] = None,
) -> Path:
    """Package a finished engagement into a signed collector bundle .tgz. Returns the bundle path.

    If private_key_path is given, manifest.json is Ed25519-signed into manifest.json.sig (both are
    placed inside the tgz). Without a key the bundle is unsigned — the aggregator will reject it
    unless it is explicitly configured to accept unsigned bundles (never the default).
    """
    engagement_dir = Path(engagement_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest = build_manifest(engagement_dir, collector_id, site)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        manifest_path = tdp / _MANIFEST_NAME
        # Deterministic manifest bytes so the signature verifies against the exact file.
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

        sig_path: Optional[Path] = None
        if private_key_path is not None:
            from axoltek.trust.keys import load_private_key, sign_control_file
            priv = load_private_key(private_key_path, passphrase=passphrase)
            sig_path = sign_control_file(manifest_path, priv, signer=f"collector:{collector_id}")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        eng_id = manifest["engagementId"]
        bundle_path = out_dir / f"collector-{collector_id}-{eng_id}-{stamp}.tgz"

        with tarfile.open(bundle_path, "w:gz") as tar:
            tar.add(manifest_path, arcname=_MANIFEST_NAME)
            if sig_path is not None:
                tar.add(sig_path, arcname=_SIG_NAME)
            for arc, p in _collect_payload(engagement_dir):
                tar.add(p, arcname=arc)

    return bundle_path


@dataclass
class BundleVerifyResult:
    ok: bool
    collector_id: Optional[str]
    manifest: Optional[Dict[str, Any]]
    extracted_dir: Optional[Path]
    errors: List[str] = field(default_factory=list)
    chain: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "collectorId": self.collector_id,
            "errors": self.errors,
            "chain": self.chain,
            "manifest": self.manifest,
        }


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract a tar refusing absolute paths and parent-dir traversal (zip-slip/tar-slip defense).

    Only regular files and directories are allowed. Containment is a path-boundary check
    (Path.is_relative_to), not a string prefix, so a sibling such as ``<dest>_evil`` is refused.
    There is no unfiltered fallback: an interpreter without tarfile's ``filter`` support is refused.
    """
    dest = dest.resolve()
    members = tar.getmembers()
    for member in members:
        if not (member.isfile() or member.isdir()):
            raise ValueError(f"refusing non-regular member in bundle: {member.name}")
        target = (dest / member.name).resolve()
        if target != dest and not target.is_relative_to(dest):
            raise ValueError(f"refusing path traversal in bundle: {member.name}")
    if not hasattr(tarfile, "data_filter"):
        raise RuntimeError("this Python lacks tarfile extraction filters; upgrade to a patched "
                           "release (3.12+ or a 2023+ security backport) to ingest bundles")
    # filter="data" is defence-in-depth on top of the explicit checks above.
    tar.extractall(dest, members=members, filter="data")


def verify_bundle(
    bundle_path: Union[str, Path],
    trust_map: Dict[str, Union[str, Path]],
    extract_dir: Union[str, Path],
    allow_unsigned: bool = False,
) -> BundleVerifyResult:
    """Extract and fully verify one bundle. Does NOT merge; merge is aggregate.ingest_bundles.

    Checks, in order (fail-closed, first failure wins for signature/identity):
      1. manifest.json present + schema;
      2. collectorId pinned in trust_map;
      3. Ed25519 signature over manifest.json valid for that collector's public key;
      4. bundleSha256 content digest recomputed matches (no file added/changed/removed);
      5. evidence chain links + seq + per-file hashes intact;
      6. chain head matches manifest.chainHeadSha256; scopeSha256 matches scope.json.
    """
    bundle_path = Path(bundle_path)
    extract_dir = Path(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)
    errors: List[str] = []

    try:
        with tarfile.open(bundle_path, "r:gz") as tar:
            _safe_extract(tar, extract_dir)
    except Exception as exc:
        return BundleVerifyResult(False, None, None, None, [f"cannot extract bundle: {exc}"])

    manifest_path = extract_dir / _MANIFEST_NAME
    if not manifest_path.exists():
        return BundleVerifyResult(False, None, None, extract_dir, ["manifest.json missing from bundle"])
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return BundleVerifyResult(False, None, None, extract_dir, [f"manifest.json invalid JSON: {exc}"])

    if str(manifest.get("schema")) != BUNDLE_SCHEMA:
        errors.append(f"manifest schema '{manifest.get('schema')}' != '{BUNDLE_SCHEMA}'")
    cid = str(manifest.get("collectorId", "")).strip()
    if not cid:
        errors.append("manifest has no collectorId")
    if errors:
        return BundleVerifyResult(False, cid or None, manifest, extract_dir, errors)

    # 2 + 3: pinned-key signature
    sig_path = extract_dir / _SIG_NAME
    if cid not in trust_map:
        errors.append(f"collectorId '{cid}' is not pinned in the aggregator trust map (rejected)")
    elif not sig_path.exists():
        if not allow_unsigned:
            errors.append("bundle is unsigned (manifest.json.sig missing) and unsigned bundles are not allowed")
    else:
        from axoltek.trust.keys import load_public_key, verify_control_file
        try:
            pub = load_public_key(trust_map[cid])
            valid, reason = verify_control_file(manifest_path, pub, sig_path)
            if not valid:
                errors.append(f"signature verification failed for collector '{cid}': {reason}")
        except Exception as exc:
            errors.append(f"could not verify signature for collector '{cid}': {exc}")
    if errors:
        return BundleVerifyResult(False, cid, manifest, extract_dir, errors)

    # 4: content digest (detects any added/removed/modified payload file)
    payload = _collect_payload(extract_dir)
    actual_digest = _content_digest(payload)
    if actual_digest != str(manifest.get("bundleSha256", "")).lower():
        errors.append("bundleSha256 mismatch — bundle contents differ from the signed manifest")

    # 5: evidence chain
    chain_manifest = extract_dir / "evidence" / "evidence-manifest.jsonl"
    chain_res = verify_chain(chain_manifest, engagement_root=extract_dir, check_files=True)
    if not chain_res.intact:
        errors.append("evidence chain is NOT intact")

    # 6: head + scope pins
    if chain_res.chain_head_sha256 != manifest.get("chainHeadSha256"):
        errors.append("chain head does not match the signed chainHeadSha256")
    scope_path = extract_dir / "scope.json"
    if scope_path.exists():
        if _sha256_file(scope_path) != str(manifest.get("scopeSha256", "")).lower():
            errors.append("scope.json does not match the signed scopeSha256")

    ok = not errors
    return BundleVerifyResult(ok, cid, manifest, extract_dir, errors, chain_res.to_dict())


if __name__ == "__main__":
    import argparse
    import sys
    import tempfile as _tempfile

    ap = argparse.ArgumentParser(description="Collector bundle export / verify.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pe = sub.add_parser("export", help="package a finished engagement into a signed bundle .tgz")
    pe.add_argument("--engagement", required=True)
    pe.add_argument("--collector-id", required=True)
    pe.add_argument("--out", required=True, help="output directory for the .tgz")
    pe.add_argument("--site", default="")
    pe.add_argument("--key", help="Ed25519 private key PEM (omit to export unsigned — not recommended)")
    pe.add_argument("--passphrase-stdin", action="store_true",
                    help="read the key passphrase from stdin (default: $AXOLTEK_KEY_PASSPHRASE, "
                         "else an interactive prompt for an encrypted key on a terminal)")

    pv = sub.add_parser("verify", help="verify a bundle against one pinned public key")
    pv.add_argument("--bundle", required=True)
    pv.add_argument("--collector-id", required=True)
    pv.add_argument("--pubkey", required=True)
    pv.add_argument("--allow-unsigned", action="store_true")

    args = ap.parse_args()
    if args.cmd == "export":
        # CWE-214: the passphrase never comes from argv (visible to other processes and logs).
        passphrase = None
        if args.key:
            from axoltek.trust.keys import read_passphrase
            passphrase = read_passphrase(args.passphrase_stdin)
            encrypted = b"ENCRYPTED" in Path(args.key).read_bytes()
            if passphrase is None and encrypted and not args.passphrase_stdin and sys.stdin.isatty():
                import getpass
                passphrase = getpass.getpass("Collector key passphrase (blank for none): ") or None
        path = export_bundle(args.engagement, args.collector_id, args.out, site=args.site,
                             private_key_path=args.key, passphrase=passphrase)
        print(json.dumps({"bundle": str(path), "signed": bool(args.key)}, indent=2))
        sys.exit(0)
    else:
        with _tempfile.TemporaryDirectory() as td:
            res = verify_bundle(args.bundle, {args.collector_id: args.pubkey},
                                td, allow_unsigned=args.allow_unsigned)
            print(json.dumps(res.to_dict(), indent=2))
            sys.exit(0 if res.ok else 1)
