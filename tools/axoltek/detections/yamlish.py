# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Minimal, dependency-free YAML subset loader for the Axoltek Sigma rule packs.

PyYAML is not a project dependency, so the agentic Sigma pack (``data/detections/agentic``)
is written in a strict YAML subset that this loader understands:

  * block mappings (``key: value`` / ``key:`` followed by an indented block);
  * block sequences (``- item``) of scalars or of single-line ``key: value`` mappings;
  * scalars: plain, single- or double-quoted strings, ints, floats, ``true/false``,
    ``null/~``; inline flow lists ``[a, b]``;
  * folded / literal block scalars (``>``, ``>-``, ``|``, ``|-``);
  * ``#`` comments and multiple documents separated by ``---``.

Anything outside that subset raises :class:`YamlishError` instead of guessing. The loader
never constructs Python objects from tags and never executes anything; rule files are data.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple


class YamlishError(ValueError):
    """Raised when a document uses YAML features outside the supported subset."""


_INT_RE = re.compile(r"^[-+]?\d+$")
_FLOAT_RE = re.compile(r"^[-+]?\d+\.\d+$")


def _strip_comment(line: str) -> str:
    """Remove a trailing ``# comment`` that is not inside quotes."""
    out = []
    quote: Optional[str] = None
    prev = " "
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"') and prev in (" ", ":", "-", "[", ","):
                quote = ch
                out.append(ch)
            elif ch == "#" and prev in (" ", "\t"):
                break
            else:
                out.append(ch)
        prev = ch
    return "".join(out).rstrip()


def _split_flow(inner: str) -> List[str]:
    parts: List[str] = []
    buf = []
    quote: Optional[str] = None
    for ch in inner:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "":
        return None
    if s.startswith("[") and s.endswith("]"):
        return [parse_scalar(p) for p in _split_flow(s[1:-1])]
    if s.startswith("{"):
        raise YamlishError(f"flow mappings are not supported: {s[:40]}")
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == s[-1] == '"':
        body = s[1:-1]
        return (body.replace('\\"', '"').replace("\\\\", "\\")
                .replace("\\n", "\n").replace("\\t", "\t"))
    if s[0] in ("&", "*", "!", "|", ">", "%", "@", "`"):
        raise YamlishError(f"unsupported YAML construct: {s[:40]}")
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT_RE.match(s):
        try:
            return int(s)
        except ValueError:
            return s
    if _FLOAT_RE.match(s):
        try:
            return float(s)
        except ValueError:
            return s
    return s


def _split_key(text: str) -> Tuple[str, str]:
    """Split ``key: rest`` respecting quoted keys."""
    if text.startswith(("'", '"')):
        q = text[0]
        end = text.find(q, 1)
        if end < 0:
            raise YamlishError(f"unterminated quoted key: {text[:40]}")
        key = text[1:end]
        rest = text[end + 1:]
        if not rest.startswith(":"):
            raise YamlishError(f"expected ':' after quoted key: {text[:40]}")
        return key, rest[1:].strip()
    m = re.match(r"^([^:]+?):(?:\s+(.*)|$)", text)
    if not m:
        raise YamlishError(f"expected 'key: value': {text[:60]}")
    return m.group(1).strip(), (m.group(2) or "").strip()


class _Lines:
    def __init__(self, raw_lines: List[str]):
        # (indent, content, raw) for every non-blank line; raw kept for block scalars
        self.items: List[Tuple[int, str, str]] = []
        for raw in raw_lines:
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raise YamlishError("tab indentation is not allowed")
            stripped = _strip_comment(raw)
            if not stripped.strip():
                self.items.append((-1, "", raw))
                continue
            indent = len(stripped) - len(stripped.lstrip(" "))
            self.items.append((indent, stripped.strip(), raw))
        self.pos = 0

    def skip_blank(self) -> None:
        while self.pos < len(self.items) and self.items[self.pos][0] < 0:
            self.pos += 1

    def peek(self) -> Optional[Tuple[int, str, str]]:
        self.skip_blank()
        if self.pos >= len(self.items):
            return None
        return self.items[self.pos]


def _block_scalar(lines: _Lines, indicator: str, parent_indent: int) -> str:
    folded = indicator.startswith(">")
    keep_trailing = not indicator.endswith("-")
    collected: List[str] = []
    block_indent: Optional[int] = None
    while lines.pos < len(lines.items):
        indent, _content, raw = lines.items[lines.pos]
        if indent < 0:
            collected.append("")
            lines.pos += 1
            continue
        if indent <= parent_indent:
            break
        if block_indent is None:
            block_indent = indent
        collected.append(raw.rstrip("\r\n")[block_indent:])
        lines.pos += 1
    while collected and collected[-1] == "":
        collected.pop()
    if folded:
        text = ""
        for ln in collected:
            if ln == "":
                text += "\n"
            elif text and not text.endswith("\n"):
                text += " " + ln
            else:
                text += ln
    else:
        text = "\n".join(collected)
    return text + ("\n" if keep_trailing and text else "")


def _parse_block(lines: _Lines, indent: int) -> Any:
    first = lines.peek()
    if first is None or first[0] < indent:
        return None
    if first[1].startswith("- ") or first[1] == "-":
        return _parse_seq(lines, first[0])
    return _parse_map(lines, first[0])


def _parse_value(lines: _Lines, rest: str, indent: int) -> Any:
    if rest in (">", ">-", "|", "|-", ">+", "|+"):
        return _block_scalar(lines, rest, indent)
    if rest == "":
        nxt = lines.peek()
        if nxt is None or nxt[0] <= indent:
            # A sequence may sit at the same indent as its parent key.
            if nxt is not None and nxt[0] == indent and (nxt[1].startswith("- ") or nxt[1] == "-"):
                return _parse_seq(lines, indent)
            return None
        return _parse_block(lines, nxt[0])
    return parse_scalar(rest)


def _parse_map(lines: _Lines, indent: int) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    while True:
        cur = lines.peek()
        if cur is None or cur[0] < indent:
            break
        if cur[0] > indent:
            raise YamlishError(f"unexpected indentation: {cur[1][:60]}")
        if cur[1].startswith("- "):
            break
        key, rest = _split_key(cur[1])
        lines.pos += 1
        if key in result:
            raise YamlishError(f"duplicate key: {key}")
        result[key] = _parse_value(lines, rest, indent)
    return result


def _parse_seq(lines: _Lines, indent: int) -> List[Any]:
    result: List[Any] = []
    while True:
        cur = lines.peek()
        if cur is None or cur[0] < indent:
            break
        if cur[0] > indent or not (cur[1].startswith("- ") or cur[1] == "-"):
            break
        body = cur[1][2:].strip() if cur[1] != "-" else ""
        lines.pos += 1
        if body == "":
            result.append(_parse_block(lines, indent + 1))
            continue
        # "- key: value" starts an inline mapping item
        if re.match(r"^[A-Za-z0-9_.|'\"-]+:(\s|$)", body) and not body.startswith(("'", '"')) or \
                re.match(r"^(['\"]).+?\1:(\s|$)", body):
            key, rest = _split_key(body)
            item: Dict[str, Any] = {key: _parse_value(lines, rest, indent + 2)}
            nxt = lines.peek()
            if nxt is not None and nxt[0] == indent + 2 and not nxt[1].startswith("- "):
                more = _parse_map(lines, indent + 2)
                for k, v in more.items():
                    if k in item:
                        raise YamlishError(f"duplicate key: {k}")
                    item[k] = v
            result.append(item)
        else:
            result.append(parse_scalar(body))
    return result


def load_all(text: str) -> List[Any]:
    """Parse every ``---``-separated document in *text*."""
    if text.startswith("﻿"):
        text = text[1:]
    docs_raw: List[List[str]] = [[]]
    for raw in text.splitlines():
        if raw.rstrip() == "---":
            docs_raw.append([])
            continue
        if raw.startswith("%"):
            raise YamlishError("YAML directives are not supported")
        docs_raw[-1].append(raw)
    docs: List[Any] = []
    for chunk in docs_raw:
        lines = _Lines(chunk)
        if lines.peek() is None:
            continue
        doc = _parse_block(lines, 0)
        if lines.peek() is not None:
            leftover = lines.peek()
            raise YamlishError(f"could not parse line: {leftover[1][:60] if leftover else ''}")
        docs.append(doc)
    return docs


def load(text: str) -> Any:
    """Parse a single-document YAML subset string."""
    docs = load_all(text)
    if not docs:
        return None
    if len(docs) > 1:
        raise YamlishError("expected a single YAML document")
    return docs[0]
