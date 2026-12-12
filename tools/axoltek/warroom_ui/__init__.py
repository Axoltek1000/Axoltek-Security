# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""War-room browser assets and the phone page (Milestone 3, lane GUI; contract 3.8).

Everything here is static: two assets (``warroom.css`` and ``warroom.js``) shipped next to this file and two page
renderers. The phone page is served by the alert service (``/v1/warroom/<token>``) and the desktop war-room drawer
of the GUI loads the same two assets from ``/static/warroom.{css,js}``.

Rules this module keeps (checked by ``tests/test_wave_d_gui_ui.py``):

- no inline script code, no inline ``style`` attribute and no event-handler attribute in any page it renders;
- the only ``<script>`` elements carry the per-response nonce: the external ``warroom.js`` and one
  ``type="application/json"`` data block whose JSON is ASCII-only with ``<``, ``>``, ``&`` and ``/`` escaped, so no
  translated text can end the block;
- every attribute value is HTML-escaped; ``base_path`` must be a same-origin absolute path;
- the refusal page is static text with no script at all.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, Mapping, Tuple

__all__ = [
    "ASSET_NAMES",
    "CONTENT_TYPES",
    "PHONE_ASSET_PREFIX",
    "asset",
    "asset_sha256",
    "asset_version",
    "render_phone_page",
    "render_refusal_page",
    "phone_i18n_keys",
]

ASSET_NAMES: Tuple[str, ...] = ("warroom.css", "warroom.js")
CONTENT_TYPES: Mapping[str, str] = {
    "warroom.css": "text/css; charset=utf-8",
    "warroom.js": "text/javascript; charset=utf-8",
}
PHONE_ASSET_PREFIX = "/v1/warroom-assets/"

_HERE = Path(__file__).resolve().parent
_PHONE_TEMPLATE = "phone.html"
_DIRS = ("ltr", "rtl")
_LANG_RE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,128}$")
_CSRF_RE = re.compile(r"^[A-Za-z0-9_-]{0,256}$")
# A same-origin absolute path: starts with one "/", then path characters only (no scheme, no "//", no backslash,
# no query, no fragment, no dot segments).
_BASE_PATH_RE = re.compile(r"^/(?!/)[A-Za-z0-9._~%/-]{0,400}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
_MAX_I18N_ENTRIES = 4000
_MAX_I18N_VALUE = 4000

# Key prefixes the phone page needs (CORE builds the subset with these; the GUI test pins them).
PHONE_KEY_PREFIXES: Tuple[str, ...] = (
    "wr.ui.", "wr.card.", "wr.state.", "wr.countdown.", "wr.api.", "wr.ai.fallback.", "wr.ai.answer.",
    "wr.advice.", "wr.det.", "wr.phone.", "wr.unavailable", "wr.ai.title", "wr.plan.", "wr.why.", "wr.undo.",
    "wr.watch.",
)


def _read_bytes(name: str) -> bytes:
    return (_HERE / name).read_bytes()


@lru_cache(maxsize=None)
def _asset_cached(name: str) -> bytes:
    return _read_bytes(name)


def asset(name: str) -> Tuple[bytes, str]:
    """Return ``(bytes, content_type)`` for one of :data:`ASSET_NAMES`.

    RAISES ``KeyError`` for any other name (including paths, case variants and traversal attempts).
    """
    if not isinstance(name, str) or name not in ASSET_NAMES:
        raise KeyError(name)
    return _asset_cached(name), CONTENT_TYPES[name]


def asset_sha256(name: str) -> str:
    """Hex SHA-256 of an asset (RAISES ``KeyError`` like :func:`asset`)."""
    data, _ = asset(name)
    return hashlib.sha256(data).hexdigest()


def asset_version(name: str) -> str:
    """The cache-busting ``?v=`` value: the first 8 hex characters of :func:`asset_sha256`."""
    return asset_sha256(name)[:8]


def phone_i18n_keys(catalog: Mapping[str, str]) -> Dict[str, str]:
    """The subset of a translated catalog the phone page needs (keys starting with :data:`PHONE_KEY_PREFIXES`)."""
    out: Dict[str, str] = {}
    for key, value in catalog.items():
        if isinstance(key, str) and isinstance(value, str) and key.startswith(PHONE_KEY_PREFIXES):
            out[key] = value
    return out


def _clean_lang(lang: str) -> str:
    if isinstance(lang, str) and _LANG_RE.match(lang):
        return lang
    return "en"


def _clean_dir(dir_attr: str) -> str:
    return dir_attr if dir_attr in _DIRS else "ltr"


def _json_for_script(data: Mapping[str, str]) -> str:
    """JSON that is safe inside ``<script type="application/json">``.

    ``ensure_ascii`` escapes every non-ASCII character (incl. U+2028 / U+2029); ``<``, ``>``, ``&`` and ``/`` are
    escaped as ``\\u003c`` etc., so neither ``</script>`` nor ``<!--`` can appear in the output.
    """
    text = json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return (text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("/", "\\u002f"))


def _clean_i18n(i18n: Mapping[str, str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not isinstance(i18n, Mapping):
        return out
    for key, value in i18n.items():
        if len(out) >= _MAX_I18N_ENTRIES:
            break
        if not isinstance(key, str) or not _KEY_RE.match(key) or not isinstance(value, str):
            continue
        out[key] = value[:_MAX_I18N_VALUE]
    return out


@lru_cache(maxsize=1)
def _phone_template() -> str:
    raw = (_HERE / _PHONE_TEMPLATE).read_text(encoding="utf-8")
    # The template starts with an SPDX comment for the source tree; the served page starts with the doctype.
    start = raw.find("<!DOCTYPE html>")
    if start < 0:
        raise RuntimeError("phone.html has no doctype")
    return raw[start:]


def render_phone_page(*, lang: str, nonce: str, i18n: Mapping[str, str], base_path: str, csrf: str,
                      dir_attr: str = "ltr") -> str:
    """Render the complete phone war-room page (contract 3.8).

    RAISES ``ValueError`` when ``nonce`` or ``base_path`` is unusable (the caller answers 500 rather than serve a
    page whose script would be blocked or whose requests would leave the origin).
    """
    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
        raise ValueError("bad nonce")
    if not isinstance(base_path, str) or not _BASE_PATH_RE.match(base_path) or ".." in base_path:
        raise ValueError("bad base_path")
    if not isinstance(csrf, str) or not _CSRF_RE.match(csrf):
        raise ValueError("bad csrf")
    strings = _clean_i18n(i18n)
    title = strings.get("wr.phone.title") or strings.get("wr.ui.title") or "Axoltek"
    page = _phone_template()
    values = {
        "{{LANG}}": html.escape(_clean_lang(lang), quote=True),
        "{{DIR}}": _clean_dir(dir_attr),
        "{{TITLE}}": html.escape(title, quote=True),
        "{{NONCE}}": html.escape(nonce, quote=True),
        "{{BASE_PATH}}": html.escape(base_path, quote=True),
        "{{CSRF}}": html.escape(csrf, quote=True),
        "{{CSS_V}}": asset_version("warroom.css"),
        "{{JS_V}}": asset_version("warroom.js"),
        "{{NOSCRIPT}}": html.escape(strings.get("wr.unavailable", "JavaScript is needed for this page."),
                                    quote=True),
        "{{I18N_JSON}}": _json_for_script(strings),
    }
    # Single pass so a value can never be re-interpreted as another placeholder.
    pattern = re.compile("|".join(re.escape(k) for k in values))
    return pattern.sub(lambda m: values[m.group(0)], page)


_REFUSAL_KEY_RE = re.compile(r"^wr\.(?:api|ui|unavailable)[A-Za-z0-9_.]{0,80}$")


def render_refusal_page(*, lang: str, reason_key: str, i18n: Mapping[str, str]) -> str:
    """A static page that only says why the war room cannot be shown (no script, no form, no link)."""
    strings = _clean_i18n(i18n)
    key = reason_key if isinstance(reason_key, str) and _REFUSAL_KEY_RE.match(reason_key) else "wr.api.not_found"
    message = strings.get(key) or strings.get("wr.api.not_found") or "Not found."
    title = strings.get("wr.phone.title") or strings.get("wr.ui.title") or "Axoltek"
    css_v = asset_version("warroom.css")
    return (
        "<!DOCTYPE html>\n"
        f'<html lang="{html.escape(_clean_lang(lang), quote=True)}" dir="ltr">\n'
        "<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<meta name=\"referrer\" content=\"no-referrer\">\n"
        "<meta name=\"color-scheme\" content=\"light dark\">\n"
        f"<title>{html.escape(title, quote=True)}</title>\n"
        f'<link rel="stylesheet" href="{PHONE_ASSET_PREFIX}warroom.css?v={css_v}">\n'
        "</head>\n<body class=\"wr-body\">\n"
        "<main class=\"wr-root wr-refusal\">\n"
        f"<h1 class=\"wr-refusal-title\">{html.escape(title, quote=True)}</h1>\n"
        f"<p class=\"wr-refusal-text\" role=\"alert\">{html.escape(message, quote=True)}</p>\n"
        "</main>\n</body>\n</html>\n"
    )
