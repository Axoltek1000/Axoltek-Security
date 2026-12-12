# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""A loopback fake of the Ollama API for tests and E2E (Wave 2 contract 3.7). TEST ONLY.

    url, stop = start_fake_ollama(["example-model:8b"], script={"triage": {...}, "scout": callable})
    ...
    stop()
    stop.requests   # [(method, path)] seen, e.g. to prove /api/pull was never asked for

Binds 127.0.0.1 on a free port. Serves ``GET /api/tags``, ``POST /api/chat`` and ``POST /api/generate``.
``/api/pull`` (and ``/api/delete``, ``/api/push``, ``/api/create``) answer 403: the product must never ask.
Answers come from a :class:`axoltek.llm.scripted.ScriptedProvider` built from ``script`` (keys: swarm role
or stable prompt key; values as ScriptedProvider accepts). No answer -> an empty reply (the product treats it
as invalid output). Nothing here touches the operating system or any other network address.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

_FORBIDDEN = ("/api/pull", "/api/push", "/api/delete", "/api/create", "/api/copy")
_MAX_BODY = 4 * 1024 * 1024


class _Stop:
    def __init__(self, server: ThreadingHTTPServer, thread: threading.Thread, requests: List[Tuple[str, str]]):
        self._server = server
        self._thread = thread
        self.requests = requests

    def __call__(self) -> None:
        try:
            self._server.shutdown()
            self._server.server_close()
        finally:
            self._thread.join(5)


def start_fake_ollama(models: List[str], script: Optional[Dict[str, Any]] = None) -> Tuple[str, Callable[[], None]]:
    from axoltek.llm.scripted import ScriptedProvider
    requests: List[Tuple[str, str]] = []
    lock = threading.Lock()
    providers: Dict[str, ScriptedProvider] = {}

    def provider_for(model: str) -> ScriptedProvider:
        with lock:
            if model not in providers:
                providers[model] = ScriptedProvider(model, script=dict(script or {}))
            return providers[model]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:       # keep test output quiet
            return

        def _send(self, code: int, doc: Any) -> None:
            body = json.dumps(doc).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            requests.append(("GET", self.path))
            if self.path.rstrip("/") == "/api/tags":
                self._send(200, {"models": [{"name": m, "model": m, "digest": "sha256:" + "0" * 63 + str(i % 10)}
                                            for i, m in enumerate(models)]})
            elif self.path.rstrip("/") == "/api/version":
                self._send(200, {"version": "0.0.0-fake"})
            else:
                self._send(404, {"error": "not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            requests.append(("DELETE", self.path))
            self._send(403, {"error": "forbidden in tests"})

        def do_POST(self) -> None:  # noqa: N802
            requests.append(("POST", self.path))
            path = self.path.rstrip("/")
            if path in _FORBIDDEN:
                self._send(403, {"error": "forbidden in tests"})
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > _MAX_BODY:
                    self._send(413, {"error": "too large"})
                    return
                doc = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            except Exception:
                self._send(400, {"error": "bad json"})
                return
            model = str(doc.get("model") or "")
            if model not in models:
                self._send(404, {"error": f"model '{model}' not found"})
                return
            schema = doc.get("format") if isinstance(doc.get("format"), dict) else None
            if path == "/api/chat":
                msgs = doc.get("messages") or []
                system = "\n".join(str(m.get("content", "")) for m in msgs if m.get("role") == "system")
                prompt = "\n".join(str(m.get("content", "")) for m in msgs if m.get("role") == "user")
            elif path == "/api/generate":
                system = str(doc.get("system") or "")
                prompt = str(doc.get("prompt") or "")
            else:
                self._send(404, {"error": "not found"})
                return
            try:
                resp = provider_for(model).generate(prompt, system=system, schema=schema)
                text = resp.text or ""
            except Exception:
                text = ""
            counts = {"prompt_eval_count": max(1, len(prompt) // 4), "eval_count": max(1, len(text) // 4)}
            if path == "/api/chat":
                self._send(200, {"model": model, "message": {"role": "assistant", "content": text}, "done": True,
                                 **counts})
            else:
                self._send(200, {"model": model, "response": text, "done": True, **counts})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    t = threading.Thread(target=server.serve_forever, name="fake-ollama", daemon=True)
    t.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    return url, _Stop(server, t, requests)
