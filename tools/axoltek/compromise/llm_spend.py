# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""LLMJacking / AI-spend anomaly importer (roadmap D-6).

Imports provider usage exports that an administrator has downloaded (CSV or JSON) from
OpenAI, Anthropic, Azure OpenAI (cost-management export), Amazon Bedrock (invocation logs
or cost exports) and LiteLLM spend logs, normalises them to :class:`UsageRecord`, then flags:

  * **spend spikes**: a day whose spend exceeds ``max(spike_factor x median, mean + 3 sd)`` of
    the baseline days and an absolute floor;
  * **new keys** first seen in the recent window (not present in the baseline);
  * **new models** and **new regions** first seen in the recent window;
  * **key churn**: many short-lived keys appearing in the recent window (rate-limit evasion
    through rotating service accounts).

Offline import only. Reading provider billing APIs needs admin-scoped keys (open question 11)
and is deliberately not implemented. Key identifiers are reduced to a masked suffix before
they are stored. Output: ``<engagement>/findings/llm-spend-anomalies.json``.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import statistics
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

_ALIASES = {
    "timestamp": ("timestamp", "date", "day", "start_time", "starttime", "time", "usage_date",
                  "usagedate", "created_at", "bucket_start", "start_date", "datetime"),
    "key_id": ("api_key_id", "api_key", "apikey", "api_key_name", "key_id", "key", "key_name",
               "api_key_redacted", "hashed_api_key", "token", "identity_arn", "identity.arn"),
    "model": ("model", "model_id", "modelid", "snapshot_id", "model_name", "metername", "meter_name",
              "deployment"),
    "region": ("region", "resourcelocation", "resource_location", "location", "aws_region", "awsregion"),
    "cost": ("cost_usd", "cost", "amount", "amount_usd", "spend", "costinbillingcurrency",
             "cost_in_billing_currency", "pretaxcost", "total_cost", "usd"),
    "input_tokens": ("input_tokens", "n_context_tokens_total", "prompt_tokens", "usage_input_tokens",
                     "inputtokencount", "input.inputtokencount", "uncached_input_tokens"),
    "output_tokens": ("output_tokens", "n_generated_tokens_total", "completion_tokens",
                      "usage_output_tokens", "outputtokencount", "output.outputtokencount"),
    "requests": ("n_requests", "requests", "num_requests", "request_count", "num_model_requests"),
    "principal": ("user", "user_id", "project_id", "project", "workspace", "workspace_id",
                  "resourcegroup", "resource_group", "team_id", "end_user"),
}
_PROVIDER_HINTS = (
    ("litellm", ("spend", "api_key", "request_id")),
    ("bedrock", ("modelid", "identity")),
    ("azure_openai", ("costinbillingcurrency", "metername", "resourcelocation")),
    ("anthropic", ("usage_input_tokens", "workspace")),
    ("openai", ("n_context_tokens_total", "snapshot_id", "api_key_id", "n_requests")),
)


@dataclass
class UsageRecord:
    timestamp: str
    day: str
    provider: str
    key_id: str
    model: str
    region: str
    cost: float
    input_tokens: int
    output_tokens: int
    requests: int
    principal: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def mask_key(value: Any) -> str:
    """Keep only a recognisable suffix of an API key / key id (never the full secret)."""
    s = str(value or "").strip()
    if not s:
        return "unknown-key"
    digest = hashlib.sha256(s.encode("utf-8")).hexdigest()[:8]
    if s.startswith("arn:"):
        tail = s.split(":")[-1]
        return "arn:..." + tail[-24:] + "#" + digest
    if len(s) <= 8:
        return s
    # short suffix for recognition + digest so two keys sharing a suffix never collide
    return "..." + s[-4:] + "#" + digest


def _flatten(d: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in d.items():
        key = f"{prefix}{k}".lower()
        if isinstance(v, dict):
            out.update(_flatten(v, key + "."))
        else:
            out[key] = v
            out.setdefault(str(k).lower(), v)
    return out


def _pick(row: Dict[str, Any], field: str) -> Any:
    for alias in _ALIASES[field]:
        if alias in row and row[alias] not in (None, ""):
            return row[alias]
    return None


def _num(v: Any) -> float:
    if v in (None, ""):
        return 0.0
    try:
        return float(str(v).replace("$", "").replace(",", "").strip())
    except ValueError:
        return 0.0


def _ts(v: Any) -> Optional[datetime]:
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        try:
            return datetime.fromtimestamp(float(v) / (1000.0 if v > 1e11 else 1.0), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(v).strip()
    if s.isdigit():
        return _ts(int(s))
    s2 = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
    for cand in (s2, s2.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(cand)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    for fmt in ("%m/%d/%Y", "%d/%m/%Y", "%Y/%m/%d", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _guess_provider(keys: Iterable[str], hint: str = "") -> str:
    if hint:
        return hint
    ks = set(keys)
    for name, markers in _PROVIDER_HINTS:
        if sum(1 for m in markers if any(k == m or k.startswith(m + ".") for k in ks)) >= 2:
            return name
    return "unknown"


def _rows(text: str) -> List[Dict[str, Any]]:
    t = text.strip()
    if not t:
        return []
    if t[0] in "[{":
        try:
            data = json.loads(t)
        except ValueError:
            data = []
            for line in t.splitlines():
                if not line.strip().startswith("{"):
                    continue
                try:
                    data.append(json.loads(line))
                except ValueError:
                    continue  # skip a malformed JSON Lines row instead of aborting the import
        if isinstance(data, dict):
            for k in ("data", "value", "records", "items", "results", "usage"):
                if isinstance(data.get(k), list):
                    data = data[k]
                    break
            else:
                data = [data]
        rows = []
        for r in data if isinstance(data, list) else []:
            if isinstance(r, dict) and isinstance(r.get("results"), list) and r.get("start_time") is not None:
                for sub in r["results"]:  # OpenAI usage API bucket export
                    if isinstance(sub, dict):
                        rows.append(dict(sub, start_time=r.get("start_time")))
            elif isinstance(r, dict):
                rows.append(r)
        return rows
    return [dict(r) for r in csv.DictReader(io.StringIO(t))]


def import_usage(path: Union[str, Path], provider: str = "") -> List[UsageRecord]:
    """Import one usage export. ``provider`` overrides auto-detection."""
    p = Path(path)
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8-sig", errors="ignore")
    out: List[UsageRecord] = []
    for raw in _rows(text):
        row = _flatten({str(k).strip(): v for k, v in raw.items() if k is not None})
        row = {k.replace(" ", "_"): v for k, v in row.items()}
        ts = _ts(_pick(row, "timestamp"))
        if ts is None:
            continue
        prov = _guess_provider(row.keys(), provider)
        cost = _num(_pick(row, "cost"))
        out.append(UsageRecord(
            timestamp=ts.isoformat(), day=ts.date().isoformat(), provider=prov,
            key_id=mask_key(_pick(row, "key_id")), model=str(_pick(row, "model") or "unknown"),
            region=str(_pick(row, "region") or "unknown").lower(), cost=round(cost, 6),
            input_tokens=int(_num(_pick(row, "input_tokens"))), output_tokens=int(_num(_pick(row, "output_tokens"))),
            requests=int(_num(_pick(row, "requests"))) or 1, principal=str(_pick(row, "principal") or "")))
    return out


def analyse_spend(records: List[UsageRecord], recent_days: int = 7, spike_factor: float = 3.0,
                  min_spike_usd: float = 50.0, churn_threshold: int = 5,
                  as_of: Optional[Union[str, datetime]] = None) -> Dict[str, Any]:
    """Compare the most recent *recent_days* to the preceding baseline and flag anomalies."""
    if not records:
        return {"generated_at": datetime.now(timezone.utc).isoformat(), "status": "not_assessed",
                "items": [], "summary": {"records": 0}}
    days = sorted({r.day for r in records})
    end = (as_of if isinstance(as_of, datetime) else _ts(as_of)) if as_of else _ts(days[-1])
    cutoff = (end - timedelta(days=recent_days - 1)).date().isoformat()
    base = [r for r in records if r.day < cutoff]
    recent = [r for r in records if r.day >= cutoff]
    items: List[Dict[str, Any]] = []

    def daily(rs: List[UsageRecord]) -> Dict[str, float]:
        d: Dict[str, float] = {}
        for r in rs:
            d[r.day] = d.get(r.day, 0.0) + r.cost
        return d

    base_daily = daily(base)
    recent_daily = daily(recent)
    base_vals = list(base_daily.values())
    if base_vals:
        med = statistics.median(base_vals)
        mean = statistics.fmean(base_vals)
        sd = statistics.pstdev(base_vals) if len(base_vals) > 1 else 0.0
        threshold = max(med * spike_factor, mean + 3 * sd, min_spike_usd)
    else:
        med = mean = sd = 0.0
        threshold = None
    for day, spend in sorted(recent_daily.items()):
        if threshold is not None and spend > threshold:
            items.append({"check_id": "D6-spend-spike", "title": "AI spend spike", "severity": "High",
                          "day": day, "spend": round(spend, 2), "baseline_median": round(med, 2),
                          "threshold": round(threshold, 2), "counter_ids": ["C13"], "mandiant_layer": 4})
    base_keys = {r.key_id for r in base}
    base_models = {(r.provider, r.model) for r in base}
    base_regions = {(r.provider, r.region) for r in base}
    if base:
        new_keys: Dict[str, Dict[str, Any]] = {}
        for r in recent:
            if r.key_id not in base_keys:
                k = new_keys.setdefault(r.key_id, {"key_id": r.key_id, "provider": r.provider, "first_seen": r.timestamp,
                                                   "last_seen": r.timestamp, "spend": 0.0, "days": set()})
                k["spend"] += r.cost
                k["first_seen"] = min(k["first_seen"], r.timestamp)
                k["last_seen"] = max(k["last_seen"], r.timestamp)
                k["days"].add(r.day)
        for k in new_keys.values():
            items.append({"check_id": "D6-new-key", "title": "New API key in use", "severity": "Medium",
                          "key_id": k["key_id"], "provider": k["provider"], "first_seen": k["first_seen"],
                          "spend": round(k["spend"], 2), "counter_ids": ["C13"], "mandiant_layer": 4})
        short_lived = [k for k in new_keys.values() if len(k["days"]) <= 1]
        if len(short_lived) >= churn_threshold:
            items.append({"check_id": "D6-key-churn", "title": "Short-lived API key churn (possible rate-limit evasion)",
                          "severity": "High", "short_lived_keys": len(short_lived),
                          "keys": sorted(k["key_id"] for k in short_lived)[:50],
                          "counter_ids": ["C13", "C16"], "mandiant_layer": 4})
        for pm in sorted({(r.provider, r.model) for r in recent} - base_models):
            items.append({"check_id": "D6-new-model", "title": "New model in use", "severity": "Low",
                          "provider": pm[0], "model": pm[1], "counter_ids": ["C13"], "mandiant_layer": 4})
        for pr in sorted({(r.provider, r.region) for r in recent} - base_regions):
            if pr[1] == "unknown":
                continue
            items.append({"check_id": "D6-new-region", "title": "New region in use", "severity": "Medium",
                          "provider": pr[0], "region": pr[1], "counter_ids": ["C13"], "mandiant_layer": 4})
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "assessed" if base else "insufficient_baseline",
        "window": {"baseline_from": days[0], "recent_from": cutoff, "to": days[-1]},
        "summary": {"records": len(records), "baseline_days": len(base_daily), "recent_days": len(recent_daily),
                    "baseline_daily_median": round(med, 2), "recent_spend": round(sum(recent_daily.values()), 2),
                    "anomalies": len(items)},
        "items": items,
    }


def write_spend_findings(result: Dict[str, Any], engagement_dir: Union[str, Path]) -> Path:
    out = Path(engagement_dir) / "findings" / "llm-spend-anomalies.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return out
