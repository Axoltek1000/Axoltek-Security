# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Rebuild the PUBLIC sample report from the fictional ``examples/sample-engagement`` folder.

The sample is shipped with the product, so its rebuild must be reproducible and must never pick up
anything from the computer it runs on:

* it renders a throwaway COPY of the sample (the pipeline writes attack-graph / detection / mask-map
  files into the engagement folder, and those tracked sample files must not drift);
* the clock is frozen (``--now``), so dates, ages, SLA due dates and the header are identical on
  every run;
* the machine / account name is replaced by fixed example values before the pipeline reads it
  (the mask map otherwise adds ``COMPUTERNAME``);
* no language model is reachable (``OLLAMA_HOST`` points at a closed loopback port) and the
  optional machine-translation switches are removed;
* only ``report/`` outputs are copied back (posture report HTML + Markdown, remediation plan,
  report-model.json), and optionally the posture HTML to ``docs/samples/``.

It never reads or writes the real ``engagement/`` folder.

Usage (from the repository root, with ``tools`` on ``PYTHONPATH``)::

    python -m axoltek.report.sample_build [--now 2026-12-11T00:00:00+00:00] [--docs-dir docs/samples]
"""
from __future__ import annotations

import argparse
import datetime as _real_dt
import importlib
import os
import pkgutil
import re
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import Dict, Iterable, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[3]
SAMPLE_DIR = REPO_ROOT / "examples" / "sample-engagement"
DEFAULT_NOW = "2026-12-11T00:00:00+00:00"

#: report/ files copied back into the sample (everything else in the copy is discarded).
REPORT_OUTPUTS = ("posture-report.html", "posture-report.md", "remediation-report.html", "report-model.json")
DOCS_HTML_NAME = "axoltek-sample-posture-report.html"

#: Fixed, obviously fictional identity for the build (never the real machine or account).
SAMPLE_ENV = {
    "COMPUTERNAME": "EXAMPLE-PC",
    "USERNAME": "example-user",
    "USERDOMAIN": "EXAMPLE",
    "OLLAMA_HOST": "http://127.0.0.1:9",
    "PYTHONDONTWRITEBYTECODE": "1",
}
#: Opt-in switches that would call a language model or the network; removed for the build.
SAMPLE_ENV_REMOVE = ("AXOLTEK_LLM_BODY_TRANSLATE", "AXOLTEK_CLOUD_TRANSLATE", "AXOLTEK_REMEDIATION_LLM",
                     "AXOLTEK_TRANSLATE_MODEL")

#: Packages whose modules read the clock while a report is built.
_CLOCK_PACKAGES = ("axoltek.report", "axoltek.lifecycle", "axoltek.intel", "axoltek.governance",
                   "axoltek.graph", "axoltek.detections", "axoltek.compromise", "axoltek.guard")


# ------------------------------------------------------------------ frozen clock
class _FrozenMeta(type):
    def __instancecheck__(cls, obj):  # real datetimes made elsewhere still count as datetimes
        return isinstance(obj, _real_dt.datetime)

    def __subclasscheck__(cls, sub):
        return issubclass(sub, _real_dt.datetime)


def frozen_datetime_class(now: _real_dt.datetime) -> type:
    """A ``datetime`` subclass whose ``now()`` / ``utcnow()`` / ``today()`` always return ``now``."""
    if now.tzinfo is None:
        now = now.replace(tzinfo=_real_dt.timezone.utc)

    class FrozenDateTime(_real_dt.datetime, metaclass=_FrozenMeta):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz) if tz is not None else now.astimezone(_real_dt.timezone.utc).replace(tzinfo=None)

        @classmethod
        def utcnow(cls):
            return now.astimezone(_real_dt.timezone.utc).replace(tzinfo=None)

        @classmethod
        def today(cls):
            return cls.utcnow()

    return FrozenDateTime


def _import_clock_modules(packages: Iterable[str] = _CLOCK_PACKAGES) -> None:
    for pkg_name in packages:
        try:
            pkg = importlib.import_module(pkg_name)
        except Exception:
            continue
        for info in pkgutil.walk_packages(getattr(pkg, "__path__", []), prefix=pkg_name + "."):
            if ".tests" in info.name:
                continue
            try:
                importlib.import_module(info.name)
            except Exception:
                continue


def freeze_clock(now: _real_dt.datetime) -> List[tuple]:
    """Point every loaded ``axoltek.*`` module's ``datetime`` at a frozen clock. Returns undo records."""
    _import_clock_modules()
    frozen = frozen_datetime_class(now)
    proxy = types.ModuleType("datetime")
    proxy.__dict__.update({k: v for k, v in vars(_real_dt).items() if not k.startswith("__")})
    proxy.datetime = frozen
    real_mod, real_cls = _real_dt, _real_dt.datetime
    undo = []
    for name, mod in list(sys.modules.items()):
        if not name.startswith("axoltek") or mod is None or name == __name__:
            continue
        for attr, val in list(vars(mod).items()):
            if val is real_cls:
                undo.append((mod, attr, val))
                setattr(mod, attr, frozen)
            elif val is real_mod:
                undo.append((mod, attr, val))
                setattr(mod, attr, proxy)
    return undo


def unfreeze_clock(undo: List[tuple]) -> None:
    for mod, attr, val in undo:
        setattr(mod, attr, val)


# ------------------------------------------------------------------ build
def _parse_now(value: str) -> _real_dt.datetime:
    dt = _real_dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=_real_dt.timezone.utc)


def build_sample(sample_dir: Path = SAMPLE_DIR, now: str = DEFAULT_NOW,
                 docs_dir: Optional[Path] = None, out_dir: Optional[Path] = None) -> Dict[str, Path]:
    """Render the sample on a temporary copy and copy the report outputs back. Returns written paths."""
    sample_dir = Path(sample_dir).resolve()
    if not (sample_dir / "scope.json").exists():
        raise SystemExit(f"not a sample engagement folder: {sample_dir}")
    if (REPO_ROOT / "engagement").resolve() in [sample_dir, *sample_dir.parents]:
        raise SystemExit("refusing to build from the real engagement/ folder")
    out_dir = Path(out_dir).resolve() if out_dir else sample_dir / "report"

    saved_env = {k: os.environ.get(k) for k in (*SAMPLE_ENV, *SAMPLE_ENV_REMOVE)}
    os.environ.update(SAMPLE_ENV)
    for k in SAMPLE_ENV_REMOVE:
        os.environ.pop(k, None)
    undo = freeze_clock(_parse_now(now))
    work = Path(tempfile.mkdtemp(prefix="axoltek-sample-"))
    written: Dict[str, Path] = {}
    try:
        eng = work / "sample-engagement"
        shutil.copytree(sample_dir, eng)
        from axoltek.report.renderer import build_report_v2
        build_report_v2(eng, lang="en", demo_mode=False, persist_lifecycle=False)
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in REPORT_OUTPUTS:
            data = (eng / "report" / name).read_bytes()
            # The temporary path must never leak into a shipped file.
            for needle in (str(work), str(work).replace("\\", "/"), str(work).replace("\\", "\\\\")):
                if needle.encode("utf-8") in data:
                    raise SystemExit(f"temporary build path found in {name}; not copying")
            (out_dir / name).write_bytes(data)
            written[name] = out_dir / name
        if docs_dir:
            docs = Path(docs_dir).resolve()
            docs.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(out_dir / "posture-report.html", docs / DOCS_HTML_NAME)
            written[DOCS_HTML_NAME] = docs / DOCS_HTML_NAME
    finally:
        unfreeze_clock(undo)
        shutil.rmtree(work, ignore_errors=True)
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return written


# ------------------------------------------------------------------ privacy gate
#: Addresses a public sample may contain: the fictional internal range, RFC 5737 documentation
#: ranges, loopback and the cloud metadata address named in findings.
ALLOWED_NETS = ("10.50.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                "127.0.0.0/8", "169.254.169.254/32", "0.0.0.0/32")
_IPV4 = re.compile(rb"(?<![0-9A-Za-z.\-])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![0-9A-Za-z\-]|\.\d)")


#: The fixed, public account names of GitHub-hosted runners (Linux / macOS "runner", Windows "runneradmin").
#: They are no one's personal name, and "runner" is an ordinary word in the report text ("the assisted/HITL
#: runner"), so on GitHub Actions only they are not treated as identity values. The home folder still is.
_GITHUB_RUNNER_ACCOUNTS = frozenset({"runner", "runneradmin"})


def _local_identity_needles() -> List[str]:
    """This computer's own names (kept in memory only, never written): they must not be in a sample file."""
    out = []
    on_github_runner = os.environ.get("GITHUB_ACTIONS") == "true"
    for key in ("COMPUTERNAME", "USERNAME", "USERDOMAIN", "LOGNAME", "USER"):
        v = (os.environ.get(key) or "").strip()
        if on_github_runner and v.lower() in _GITHUB_RUNNER_ACCOUNTS:
            continue
        if len(v) >= 3 and v not in SAMPLE_ENV.values():
            out.append(v)
    try:
        out.append(str(Path.home()))
    except Exception:
        pass
    return sorted(set(out), key=len, reverse=True)


def _pdf_text_and_metadata(path: Path, problems: List[str]) -> Optional[str]:
    """Decoded text of every page plus the metadata of ``path``; ``None`` (with a problem) if not checkable."""
    try:
        import pymupdf  # type: ignore
    except ImportError:
        problems.append(f"{path.name}: PDF text not checked (PyMuPDF is not installed; "
                        "run the scan with `uv run --with pymupdf`)")
        return None
    try:
        doc = pymupdf.open(path)
        meta = doc.metadata or {}
        xml = doc.get_xml_metadata() or ""
        has_files = doc.embfile_count() > 0
        text = "\n".join(page.get_text() for page in doc)
        doc.close()
    except Exception as exc:  # pragma: no cover - a corrupt file
        problems.append(f"{path.name}: PDF could not be read ({type(exc).__name__})")
        return None
    if xml.strip():
        problems.append(f"{path.name}: PDF still carries XMP metadata (run --scrub-pdf)")
    if has_files:
        problems.append(f"{path.name}: PDF has embedded files")
    if meta.get("creationDate") or meta.get("modDate") or "chrom" in (
            (meta.get("creator") or "") + (meta.get("producer") or "")).lower():
        problems.append(f"{path.name}: PDF metadata not cleaned (browser name or dates; run --scrub-pdf)")
    return text + "\n" + "\n".join(f"{k}: {v}" for k, v in meta.items()) + "\n" + xml


def privacy_scan(paths: Iterable[Path], extra_needles: Iterable[str] = ()) -> List[str]:
    """Problems found in ``paths`` (empty list = clean). Messages never echo a matched local name.

    Flags any IPv4 address outside :data:`ALLOWED_NETS` (text files and the text layer of binary
    files) and any occurrence of this computer's own machine / account name or home folder.
    """
    import ipaddress
    allowed = [ipaddress.ip_network(n) for n in ALLOWED_NETS]
    needles = [n for n in (*_local_identity_needles(), *extra_needles) if n]
    problems: List[str] = []
    for p in paths:
        p = Path(p)
        try:
            data = p.read_bytes()
        except OSError as exc:
            problems.append(f"{p.name}: unreadable ({exc})")
            continue
        if p.suffix.lower() == ".pdf":
            # PDF bytes are compressed and glyph-encoded: scan the decoded text layer and metadata instead.
            layer = _pdf_text_and_metadata(p, problems)
            if layer is None:
                continue
            data = layer.encode("utf-8")
        bad = set()
        for m in _IPV4.finditer(data):
            raw = m.group(1).decode("ascii")
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue   # e.g. a version string such as 1.300.2.4
            if not any(ip in n for n in allowed):
                bad.add(raw)
        if bad:
            problems.append(f"{p.name}: {len(bad)} address(es) outside the sample ranges: {', '.join(sorted(bad)[:10])}")
        low = data.lower()
        for i, n in enumerate(needles):
            for form in {n, n.replace("\\", "/"), n.replace("\\", "\\\\")}:
                if form.lower().encode("utf-8") in low:
                    problems.append(f"{p.name}: contains local identity value #{i + 1} (not shown)")
                    break
    return problems


def scrub_pdf(path: Path, title: str = "Axoltek sample security posture report (fictional data)") -> None:
    """Replace the browser's PDF metadata (creator string, dates, XMP) with fixed neutral values.

    Needs PyMuPDF (``uv run --with pymupdf ...``); the build script runs it that way."""
    import pymupdf  # type: ignore
    path = Path(path)
    doc = pymupdf.open(path)
    doc.set_metadata({"title": title, "author": "Axoltek (axoltek.net)", "subject": "Sample report built from made-up data",
                      "keywords": "", "creator": "Axoltek sample report build", "producer": "Axoltek",
                      "creationDate": "", "modDate": "", "trapped": ""})
    try:
        doc.del_xml_metadata()
    except Exception:
        pass
    tmp = path.with_suffix(".tmp.pdf")
    doc.save(tmp, garbage=4, deflate=True, clean=True, no_new_id=True)
    doc.close()
    os.replace(tmp, path)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Rebuild the public sample report (fictional data only).")
    ap.add_argument("--sample-dir", default=str(SAMPLE_DIR), help="sample engagement folder (default: examples/sample-engagement)")
    ap.add_argument("--now", default=DEFAULT_NOW, help=f"frozen report clock, ISO 8601 (default {DEFAULT_NOW})")
    ap.add_argument("--docs-dir", default=None, help="also copy the posture report here (e.g. docs/samples)")
    ap.add_argument("--out-dir", default=None, help="write the report files here instead of <sample>/report")
    ap.add_argument("--scan", nargs="+", metavar="FILE", help="only run the privacy scan on these files")
    ap.add_argument("--scrub-pdf", metavar="PDF", help="only replace the metadata of this PDF (needs PyMuPDF)")
    args = ap.parse_args(argv)
    if args.scrub_pdf:
        scrub_pdf(Path(args.scrub_pdf))
        print(f"scrubbed PDF metadata: {args.scrub_pdf}")
        return 0
    if args.scan:
        problems = privacy_scan([Path(p) for p in args.scan])
        for msg in problems:
            print(f"PRIVACY  {msg}")
        print(f"privacy scan: {len(args.scan)} file(s), {len(problems)} problem(s)")
        return 1 if problems else 0
    written = build_sample(Path(args.sample_dir), args.now,
                           Path(args.docs_dir) if args.docs_dir else None,
                           Path(args.out_dir) if args.out_dir else None)
    for name, path in written.items():
        print(f"wrote {name}: {path}")
    problems = privacy_scan(written.values())
    for msg in problems:
        print(f"PRIVACY  {msg}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
