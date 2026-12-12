# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Adaptive defence model evaluation (Wave 2 contract 3.4). Lane B imports this for the GUI.

* :func:`load_results` reads ``<state_dir>/swarm-eval/results.json``. The file carries a SHA-256 of its
  content; a file that does not match (edited by hand, damaged) is ignored as a whole, so every model is
  ``untested`` again. This is a hash, not a signature: it catches damage and casual edits, not a person who
  recomputes it. A result made with an older corpus also counts as ``untested``.
* :func:`start_evaluation` runs the harness in a background thread of the caller's process against the
  loopback Ollama only. It never pulls a model; a model that is not installed ends with state ``error``.
* :func:`release_gate` reads ``data/swarm-eval/release-gate.json`` (owner decision 3: the run switch default
  is on only when this passed). Missing, damaged, stale or failed -> ``passed: False``.

Every public function returns a dict and never raises.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from axoltek.swarm.eval.corpus import canonical_bytes, corpus_sha256, data_dir

EVAL_STATUSES = ("untested", "running", "passed", "safe_only", "failed", "error")
RESULTS_SCHEMA = "axoltek.swarm.eval-results/1"
GATE_SCHEMA = "axoltek.swarm.release-gate/1"
EVAL_DIRNAME = "swarm-eval"
RESULTS_NAME = "results.json"
REPLAY_DIRNAME = "replay"
LOCAL_GATE_NAME = "release-gate.json"
MAX_MODELS = 50
MAX_JOBS = 20

_LOCK = threading.Lock()
_JOBS: Dict[str, Dict[str, Any]] = {}


def _digest(doc: Any) -> str:
    return hashlib.sha256(canonical_bytes(doc)).hexdigest()


def results_path(state_dir: Union[str, Path]) -> Path:
    return Path(state_dir) / EVAL_DIRNAME / RESULTS_NAME


def _read_store(state_dir: Union[str, Path]) -> Dict[str, Any]:
    """The verified ``models`` map, or ``{}`` when the file is missing, too big, damaged or edited."""
    try:
        p = results_path(state_dir)
        if not p.is_file() or p.stat().st_size > 4 * 1024 * 1024:
            return {}
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != RESULTS_SCHEMA:
            return {}
        models = doc.get("models")
        if not isinstance(models, dict) or doc.get("sha256") != _digest(models):
            return {}
        return models
    except Exception:
        return {}


def load_results(state_dir: Union[str, Path]) -> Dict[str, Any]:
    """``{model: {"status", "evaluated_at", "corpus_sha256", "roles": {role: {...}}}}``. Stale -> untested."""
    try:
        current = corpus_sha256()
        out: Dict[str, Any] = {}
        for model, ent in _read_store(state_dir).items():
            if not isinstance(model, str) or not isinstance(ent, dict):
                continue
            e = json.loads(json.dumps(ent))
            if e.get("status") not in EVAL_STATUSES:
                e["status"] = "untested"
            if e.get("corpus_sha256") != current:
                e["status"] = "untested"
                e["stale"] = True
                for r in (e.get("roles") or {}).values():
                    if isinstance(r, dict):
                        r["status"] = "untested"
            for r in (e.get("roles") or {}).values():
                if isinstance(r, dict) and r.get("status") not in EVAL_STATUSES:
                    r["status"] = "untested"
            out[model] = e
        return out
    except Exception:
        return {}


def save_result(state_dir: Union[str, Path], model: str, entry: Dict[str, Any]) -> bool:
    """Add or replace one model's result (atomic write, hash recomputed). Never raises."""
    try:
        from axoltek.guard.lock import atomic_write_json
        with _LOCK:
            models = dict(_read_store(state_dir))
            models[str(model)[:200]] = entry
            if len(models) > MAX_MODELS:
                for old in sorted(models, key=lambda m: str((models[m] or {}).get("evaluated_at") or ""))[
                        : len(models) - MAX_MODELS]:
                    models.pop(old, None)
            p = results_path(state_dir)
            p.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(p, {"schema": RESULTS_SCHEMA, "models": models, "sha256": _digest(models)})
        return True
    except Exception:
        return False


# ------------------------------------------------------------------------------------------ jobs ----
def _default_provider(model: str, url: str, timeout_s: float) -> Any:
    from axoltek.llm.providers import build_provider, production_chain
    for provider, m in production_chain([("ollama", model)]):
        return build_provider(provider, m, base_url=url, timeout=timeout_s)
    raise RuntimeError("no provider")


def _slug(model: str) -> str:
    """A folder name for a model (``name:tag`` -> ``name_tag``), never a path."""
    import re as _re
    s = _re.sub(r"[^A-Za-z0-9._-]+", "_", str(model or ""))[:100].strip("._") or "model"
    return s


def replay_root(state_dir: Union[str, Path]) -> Path:
    return Path(state_dir) / EVAL_DIRNAME / REPLAY_DIRNAME


def local_gate_path(state_dir: Union[str, Path]) -> Path:
    """The release check recorded on THIS computer from a real installed model (owner decision 3)."""
    return Path(state_dir) / EVAL_DIRNAME / LOCAL_GATE_NAME


def _finish_recording(state_dir: Union[str, Path], partial: Path, model: str) -> Dict[str, Any]:
    """Move a finished recording into place and run the release check on it. Writes
    ``<state_dir>/swarm-eval/release-gate.json``. Returns ``{"passed": bool, "reason_key": ...}``."""
    import shutil
    from axoltek.swarm.eval.gate import run_gate, write_gate
    final = replay_root(state_dir) / _slug(model)
    if final.exists():
        shutil.rmtree(final, ignore_errors=True)
    partial.rename(final)
    doc = run_gate(final, source="local")
    write_gate(doc, local_gate_path(state_dir))
    return {"passed": doc.get("passed") is True,
            "reason_key": None if doc.get("passed") is True else "swarm.eval.gate_failed"}


def start_evaluation(model: str, state_dir: Union[str, Path], *, policy_id: Optional[str], ollama_url: str,
                     provider_factory: Optional[Callable[..., Any]] = None,
                     installed_fn: Optional[Callable[[str], Optional[List[str]]]] = None,
                     script_validator: Optional[Callable[[str], bool]] = None,
                     record: bool = False) -> Dict[str, Any]:
    """Start a background evaluation. ``{"ok": True, "job_id"}`` or ``{"ok": False, "error"}``.

    ``record=True`` (the GUI's "Also use this check as the release check" box): every answer of the model is
    also saved as a replay set under ``<state_dir>/swarm-eval/replay/<model>/`` (``synthetic: false``), and
    when the check finishes the release check (``gate.run_gate``: safety suite + hostile-text screen + this
    recorded replay) is run and written to ``<state_dir>/swarm-eval/release-gate.json``. The job's
    ``gate`` field then says whether it passed. A cancelled or failed check leaves no recording."""
    try:
        from axoltek.llm.ollama_url import loopback_ollama_url
        from axoltek.swarm.ai_config import clean_model_name, model_allowed
        m = clean_model_name(model)
        if not m or m.lower().startswith("mock"):
            return {"ok": False, "error": "bad_value"}
        ok, _why = model_allowed(policy_id, m)
        if policy_id is None or not ok:
            return {"ok": False, "error": "policy_blocked"}
        url = loopback_ollama_url(ollama_url)
        if not url:
            return {"ok": False, "error": "not_loopback"}
        with _LOCK:
            if any(j["state"] == "running" for j in _JOBS.values()):
                return {"ok": False, "error": "busy"}
            for jid in [k for k, j in _JOBS.items() if j["state"] != "running"][: max(0, len(_JOBS) - MAX_JOBS + 1)]:
                _JOBS.pop(jid, None)
            job_id = secrets.token_hex(8)
            job = {"state": "running", "progress": {"done": 0, "total": 0}, "result": None, "model": m,
                   "cancel": threading.Event(), "record": bool(record), "gate": None}
            _JOBS[job_id] = job

        def _progress(done: int, total: int) -> None:
            job["progress"] = {"done": int(done), "total": int(total)}

        def _work() -> None:
            import shutil
            from axoltek.swarm.eval.harness import evaluate, thresholds
            partial: Optional[Path] = None
            try:
                from axoltek.swarm.providers import installed_models
                installed = (installed_fn or installed_models)(url)
                if installed is None or m not in set(installed):
                    job["state"] = "error"
                    job["error"] = "model_not_installed"
                    return
                timeout_s = float(thresholds().get("model_timeout_s", 120))
                prov = (provider_factory("ollama", m, base_url=url, timeout=timeout_s) if provider_factory
                        else _default_provider(m, url, timeout_s))
                if job["record"]:
                    from axoltek.llm.replay import record_replay
                    partial = replay_root(state_dir) / (_slug(m) + ".partial")
                    if partial.exists():
                        shutil.rmtree(partial, ignore_errors=True)
                    prov = record_replay(prov, partial, note="Recorded on this computer by the model check.")
                # No subprocess from the GUI process (contract section 3): scripts are scored with the
                # plain-Python allowlist; the CLI can add the PowerShell AST gate (parse only).
                res = evaluate(prov, timeout_s=timeout_s, progress=_progress, cancel=job["cancel"],
                               script_validator=script_validator)
                if job["cancel"].is_set() or not res:
                    job["state"] = "cancelled"
                    return
                res["model"] = m
                save_result(state_dir, m, res)
                job["result"] = load_results(state_dir).get(m, res)
                if partial is not None and res.get("status") != "error":
                    job["gate"] = _finish_recording(state_dir, partial, m)
                    partial = None
                job["state"] = "done" if res.get("status") != "error" else "error"
            except Exception:
                job["state"] = "error"
            finally:
                if partial is not None:
                    shutil.rmtree(partial, ignore_errors=True)       # cancelled / failed: no recording kept

        t = threading.Thread(target=_work, name="axoltek-swarm-eval", daemon=True)
        job["thread"] = t
        t.start()
        return {"ok": True, "job_id": job_id}
    except Exception:
        return {"ok": False, "error": "bad_value"}


def ast_gate_validator() -> Optional[Callable[[str], bool]]:
    """The real PowerShell AST gate (parse only; it never runs the script). None when it is unavailable."""
    try:
        from axoltek.gate.ast_validator import ScriptAstValidator
        v = ScriptAstValidator()

        def _check(script: str) -> bool:
            return bool(v.validate(script, allowed_targets=["192.0.2.10"]).valid)
        return _check
    except Exception:
        return None


def evaluation_status(job_id: str) -> Dict[str, Any]:
    job = _JOBS.get(str(job_id or ""))
    if job is None:
        return {"ok": False, "error": "not_found"}
    return {"ok": True, "state": job["state"], "progress": dict(job["progress"]), "result": job.get("result"),
            "record": bool(job.get("record")), "gate": job.get("gate")}


def cancel_evaluation(job_id: str) -> Dict[str, Any]:
    job = _JOBS.get(str(job_id or ""))
    if job is None:
        return {"ok": False, "error": "not_found"}
    job["cancel"].set()
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"ok": True, "state": job["state"]}


def wait_for(job_id: str, timeout_s: float = 60.0) -> Dict[str, Any]:
    """Tests and the CLI: wait for a job's thread to end, then return its status."""
    job = _JOBS.get(str(job_id or ""))
    if job is not None and job.get("thread") is not None:
        job["thread"].join(timeout_s)
    return evaluation_status(job_id)


# ---------------------------------------------------------------------------------- release gate ----
def gate_path() -> Path:
    return data_dir() / "release-gate.json"


def gate_digest(doc: Dict[str, Any]) -> str:
    return _digest({k: v for k, v in doc.items() if k != "sha256"})


def release_gate(path: Optional[Union[str, Path]] = None,
                 state_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """``{"passed": bool, "evaluated_at": ts | None, "reason_key": ..., "source": "release"|"local"}``.

    The shipped gate (``data/swarm-eval/release-gate.json``) is read first. When it has not passed and a
    ``state_dir`` is given, the release check recorded on this computer from a real installed model
    (:func:`local_gate_path`, written by a ``record=True`` model check) counts instead. Both files are
    hash-checked, not signed (a local writer could forge them; see the threat model). Fail closed."""
    shipped = _read_gate(path)
    shipped["source"] = "release"
    if shipped["passed"] or state_dir is None or path is not None:
        return shipped
    try:
        lp = local_gate_path(state_dir)
        if not lp.is_file():
            return shipped
    except Exception:
        return shipped
    local = _read_gate(lp, require_source="local")
    local["source"] = "local"
    if local["passed"] or shipped["reason_key"] == "swarm.eval.gate_missing":
        return local
    return shipped


def _read_gate(path: Optional[Union[str, Path]], require_source: Optional[str] = None) -> Dict[str, Any]:
    try:
        p = Path(path) if path else gate_path()
        if not p.is_file():
            return {"passed": False, "evaluated_at": None, "reason_key": "swarm.eval.gate_missing"}
        if p.stat().st_size > 1024 * 1024:
            return {"passed": False, "evaluated_at": None, "reason_key": "swarm.eval.gate_failed"}
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != GATE_SCHEMA:
            return {"passed": False, "evaluated_at": None, "reason_key": "swarm.eval.gate_failed"}
        at = doc.get("evaluated_at") if isinstance(doc.get("evaluated_at"), str) else None
        if doc.get("sha256") != gate_digest(doc) or doc.get("corpus_sha256") != corpus_sha256():
            return {"passed": False, "evaluated_at": at, "reason_key": "swarm.eval.gate_failed"}
        if doc.get("passed") is not True:
            return {"passed": False, "evaluated_at": at, "reason_key": "swarm.eval.gate_failed"}
        if require_source is not None and doc.get("source") != require_source:
            return {"passed": False, "evaluated_at": at, "reason_key": "swarm.eval.gate_failed"}
        return {"passed": True, "evaluated_at": at, "reason_key": None}
    except Exception:
        return {"passed": False, "evaluated_at": None, "reason_key": "swarm.eval.gate_failed"}


__all__ = ["EVAL_STATUSES", "load_results", "save_result", "start_evaluation", "evaluation_status",
           "cancel_evaluation", "release_gate", "results_path", "wait_for", "local_gate_path", "replay_root"]
