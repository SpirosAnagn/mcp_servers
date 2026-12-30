"""Read-only MCP server for triaging FortiAppSec Cloud WAF *Block* events and false positives.

Only GET requests to an allowlist of read endpoints are ever issued. No tool changes WAF
configuration; `propose_exception` only *returns* the request body a human would send.

Configuration (environment variables):
  FORTIAPPSEC_API_KEY   (required) API key secret generated in the FortiAppSec GUI
  FORTIAPPSEC_BASE_URL  (optional) default https://api.appsec.fortinet.com/v2 (must be https)
"""
import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from dotenv import load_dotenv
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

load_dotenv(Path(__file__).with_name(".env"), override=False)

BASE_URL = os.environ.get("FORTIAPPSEC_BASE_URL", "https://api.appsec.fortinet.com/v2").rstrip("/")
if not BASE_URL.startswith("https://"):
    raise RuntimeError("FORTIAPPSEC_BASE_URL must start with https://")

REGIONS = {"cloud_us-east-1", "cloud_eu-central-1", "onpremise_us-east-1", "onpremise_eu-central-1"}
LOG_ID_RE = re.compile(r"^[0-9A-Za-z-]{8,64}$")
SIGNATURE_ID_RE = re.compile(r"^[0-9A-Za-z_-]{1,32}$")
EP_ID_RE = re.compile(r"^[0-9A-Za-z_-]{1,64}$")
INCIDENT_ID_RE = re.compile(r"^[0-9A-Za-z_-]{1,64}$")
MODULE_RE = re.compile(r"^[a-z_]{1,32}$")
TIME_RANGE_RE = re.compile(r"^\d{1,4}[mhd]$")
ISO_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?([+-]\d{4}|Z)?$")

# GET-only allowlist. Every request must match one of these (after path parameters are
# substituted and URL-encoded).
ALLOWED_PATHS = [
    re.compile(r"^/ta/alogs/storage_regions$"),
    re.compile(r"^/ta/alogs/[a-z_0-9-]+/filter_options$"),
    re.compile(r"^/ta/alogs/[a-z_0-9-]+/logs$"),
    re.compile(r"^/ta/alogs/[a-z_0-9-]+/logs/[0-9A-Za-z%-]+$"),
    re.compile(r"^/ta/alogs/[a-z_0-9-]+/logs/[0-9A-Za-z%-]+/[a-z_]+$"),
    re.compile(r"^/ta/incidents$"),
    re.compile(r"^/ta/incidents/[0-9A-Za-z_%-]+$"),
    re.compile(r"^/ta/incidents/[0-9A-Za-z_%-]+/aggs$"),
    re.compile(r"^/ta/incidents/[0-9A-Za-z_%-]+/timeline$"),
    re.compile(r"^/general/misc/waf_signature_info$"),
    re.compile(r"^/waf/apps$"),
    re.compile(r"^/waf/apps/[0-9A-Za-z_%-]+/blocked_ip$"),
    re.compile(r"^/waf/apps/[0-9A-Za-z_%-]+/signature_exception$"),
    re.compile(r"^/waf/apps/[0-9A-Za-z_%-]+/known_attacks$"),
]

SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "proxy-authorization", "x-csrf-token", "x-xsrf-token", "password", "passwd", "secret",
}
PACKET_MAX_CHARS = 4000

# Compact field set returned by list_blocks (full records are available via get_block_justification).
LIST_FIELDS = [
    "_id", "date_time", "app_name", "ep_id", "src_ip", "srccountry", "http_url", "threat_level",
    "signature_id", "msg", "ml_ad_arg_key", "ml_ad_arg_value", "more_actions", "platform", "device",
]

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)

mcp = MCPServer(
    "fortiappsec-blocks",
    instructions=(
        "Read-only triage of FortiAppSec Cloud WAF Block events. Typical flow for a 'why was I "
        "blocked' request: list_blocks (filter by http_host/src_ip/time) -> get_block_justification "
        "-> get_signature_trigger / describe_signature -> get_signature_exceptions -> "
        "propose_exception. If nothing shows in attack logs, check get_period_blocked_ips. "
        "Use top_values or list_incidents for an overview instead of paging through logs."
    ),
)


# --------------------------------------------------------------------------- HTTP


def _get(path: str, params: dict | None = None) -> Any:
    """Single choke point for HTTP: GET only, allowlisted paths only."""
    if not any(p.match(path) for p in ALLOWED_PATHS):
        raise ValueError(f"Path not allowed: {path}")
    key = os.environ.get("FORTIAPPSEC_API_KEY", "").strip()
    if not key:
        raise RuntimeError("FORTIAPPSEC_API_KEY environment variable is not set")
    if not key.lower().startswith("basic "):
        key = f"Basic {key}"
    try:
        resp = httpx.get(
            BASE_URL + path,
            params=params,
            headers={
                "Authorization": key,
                "Accept": "application/json",
                "User-Agent": "fortiappsec-blocks-mcp/0.2 (read-only)",
            },
            timeout=30,
            follow_redirects=False,
        )
    except httpx.HTTPError as e:
        raise RuntimeError(f"FortiAppSec API request failed: {type(e).__name__}: {e}") from e
    if resp.status_code >= 400:
        raise RuntimeError(f"FortiAppSec API error {resp.status_code}: {resp.text[:500]}")
    try:
        return resp.json()
    except ValueError:
        raise RuntimeError(
            f"FortiAppSec API returned non-JSON ({resp.headers.get('content-type')}): {resp.text[:300]}"
        ) from None


# --------------------------------------------------------------------------- validation helpers


def _check_region(region: str) -> str:
    if region not in REGIONS:
        raise ValueError(f"region must be one of {sorted(REGIONS)}")
    return region


def _check(value: str, pattern: re.Pattern, what: str) -> str:
    value = str(value).strip()
    if not pattern.match(value):
        raise ValueError(f"invalid {what}: {value!r}")
    return value


def _check_time_range(tr: str) -> str:
    return _check(tr, TIME_RANGE_RE, "time_range (expected e.g. 1h, 24h, 7d)")


def _check_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise ValueError(f"invalid IP address: {ip!r}") from None


def _page_size(page: int, size: int, max_size: int = 100) -> tuple[int, int]:
    return max(1, int(page)), max(1, min(int(size), max_size))


# --------------------------------------------------------------------------- filters


def _alog_filters(
    *,
    blocks_only: bool = True,
    app_name: str | None = None,
    http_host: str | None = None,
    http_url: str | None = None,
    src_ip: str | None = None,
    source_country: str | None = None,
    signature_id: str | None = None,
    main_type: str | None = None,
    msg_contains: str | None = None,
    exclude_signature_ids: list[str] | None = None,
    exclude_src_ips: list[str] | None = None,
    from_time: str | None = None,
    to_time: str | None = None,
) -> list[dict]:
    """Build the attack-log `filter` array (see /ta/alogs/{region}/logs docs)."""

    def f(fid: str, values: list[str], *, not_: bool = False, range_: bool = False) -> dict:
        return {"id": fid, "logic": {"RANGE": int(range_), "NOT": int(not_)}, "value": values}

    flt: list[dict] = []
    if blocks_only:
        flt.append(f("action", ["Block"]))
    if app_name:
        flt.append(f("app_name", [app_name]))
    if http_host:
        flt.append(f("http_host", [http_host]))
    if http_url:
        flt.append(f("http_url", [http_url]))
    if src_ip:
        flt.append(f("src_ip", [_check_ip(src_ip)]))
    if source_country:
        flt.append(f("srccountry", [source_country]))
    if signature_id:
        flt.append(f("signature_id", [_check(signature_id, SIGNATURE_ID_RE, "signature_id")]))
    if main_type:
        flt.append(f("main_type", [main_type]))
    if msg_contains:
        flt.append(f("msg", [msg_contains]))
    if exclude_signature_ids:
        flt.append(f("signature_id", [_check(s, SIGNATURE_ID_RE, "signature_id") for s in exclude_signature_ids], not_=True))
    if exclude_src_ips:
        flt.append(f("src_ip", [_check_ip(ip) for ip in exclude_src_ips], not_=True))
    if from_time or to_time:
        if not (from_time and to_time):
            raise ValueError("from_time and to_time must be given together (ISO 8601, e.g. 2025-07-21T19:00:00.000+0000)")
        flt.append(f("date_time", [_check(from_time, ISO_TIME_RE, "from_time"), _check(to_time, ISO_TIME_RE, "to_time")], range_=True))
    return flt


def _filter_param(flt: list[dict]) -> str:
    return json.dumps(flt, separators=(",", ":"))


# --------------------------------------------------------------------------- packet redaction


def _redact(obj: Any, redacted: list[str], path: str = "") -> Any:
    """Recursively mask credential-bearing keys / header lines in the packet structure."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS:
                redacted.append(f"{path}{k}")
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact(v, redacted, f"{path}{k}.")
        return out
    if isinstance(obj, list):
        return [_redact(v, redacted, f"{path}[{i}].") for i, v in enumerate(obj)]
    if isinstance(obj, str) and "\n" in obj:
        lines = []
        for line in obj.splitlines():
            name, sep, _ = line.partition(":")
            if sep and name.strip().lower() in SENSITIVE_KEYS:
                redacted.append(f"{path}{name.strip()}")
                lines.append(f"{name.strip()}: [REDACTED]")
            else:
                lines.append(line)
        return "\n".join(lines)
    return obj


def _redact_packet(packet: Any, max_chars: int = PACKET_MAX_CHARS) -> dict:
    """Mask credentials and cap the size before the packet reaches the LLM."""
    if not packet:
        return {"packet": None, "redacted_fields": [], "truncated": False}
    redacted: list[str] = []
    cleaned = _redact(packet, redacted)
    text = cleaned if isinstance(cleaned, str) else json.dumps(cleaned, ensure_ascii=False)
    truncated = len(text) > max_chars
    if truncated:
        text = text[:max_chars] + "\n...[truncated]"
    return {
        "packet": text if truncated or isinstance(cleaned, str) else cleaned,
        "redacted_fields": sorted(set(redacted)),
        "truncated": truncated,
    }


# --------------------------------------------------------------------------- tools: attack logs


@mcp.tool(annotations=READ_ONLY)
def list_storage_regions() -> dict:
    """List the storage regions that hold attack logs for your applications."""
    data = _get("/ta/alogs/storage_regions")
    return {"regions": data if isinstance(data, list) else data}


@mcp.tool(annotations=READ_ONLY)
def list_blocks(
    region: str,
    time_range: str = "24h",
    page: int = 1,
    size: int = 50,
    app_name: str | None = None,
    http_host: str | None = None,
    http_url: str | None = None,
    src_ip: str | None = None,
    source_country: str | None = None,
    signature_id: str | None = None,
    main_type: str | None = None,
    msg_contains: str | None = None,
    exclude_signature_ids: list[str] | None = None,
    exclude_src_ips: list[str] | None = None,
    from_time: str | None = None,
    to_time: str | None = None,
) -> dict:
    """List WAF events whose action is Block (read-only), compact fields only.

    Each hit has _id, date_time, app_name, ep_id, src_ip, srccountry, http_url, threat_level,
    signature_id, msg and more_actions. Use get_block_justification(_id) for the full record.

    region: one of cloud_us-east-1, cloud_eu-central-1, onpremise_us-east-1, onpremise_eu-central-1
    time_range: e.g. 1h, 24h, 7d (ignored by the API when from_time/to_time are given)
    http_host / http_url: the Host header / request path the user reports as blocked
    src_ip: the client IP the user reports (exact match)
    main_type: e.g. "Known Attacks", "Anomaly Detection", "Bot Mitigation"
    msg_contains: text in the WAF message
    exclude_signature_ids / exclude_src_ips: NOT filters, useful to hide known noise
    from_time / to_time: ISO 8601 range, e.g. 2025-07-21T19:00:00.000+0000 (both required)
    size: page size, max 100. The API returns at most 10000 logs per filter.
    """
    _check_region(region)
    page, size = _page_size(page, size)
    flt = _alog_filters(
        app_name=app_name, http_host=http_host, http_url=http_url, src_ip=src_ip,
        source_country=source_country, signature_id=signature_id, main_type=main_type,
        msg_contains=msg_contains, exclude_signature_ids=exclude_signature_ids,
        exclude_src_ips=exclude_src_ips, from_time=from_time, to_time=to_time,
    )
    data = _get(
        f"/ta/alogs/{region}/logs",
        {"time_range": _check_time_range(time_range), "page": page, "size": size, "filter": _filter_param(flt)},
    )
    raw = data.get("hits", []) or []
    hits = [h for h in raw if str(h.get("action", "")).lower() == "block"]
    return {
        "total": data.get("total"),
        "page": page,
        "size": size,
        "returned": len(hits),
        "filtered_out_non_block": len(raw) - len(hits),
        "hits": [{k: h[k] for k in LIST_FIELDS if k in h} for h in hits],
    }


@mcp.tool(annotations=READ_ONLY)
def get_block_justification(region: str, log_id: str, include_packet: bool = False) -> dict:
    """Explain why a request was blocked (read-only).

    Returns the WAF message, violation main/sub type, signature id, CVE, OWASP Top 10 category,
    and the request URL/host/method/agent.

    log_id: the `_id` of a block returned by list_blocks.
    include_packet: also return the request packet. Credential fields (Authorization, Cookie,
        API keys, passwords) are masked and the output is capped at 4000 chars, but the packet
        may still contain user-submitted data (form fields, query strings). Use only when the
        headers/body are needed to judge the block.
    """
    _check_region(region)
    log_id = _check(log_id, LOG_ID_RE, "log_id")
    d = _get(f"/ta/alogs/{region}/logs/{quote(log_id, safe='')}")
    if str(d.get("action", "")).lower() != "block":
        return {"note": f"This log is not a Block (action={d.get('action')!r}).", "action": d.get("action")}
    keys = [
        "action", "date_time", "app_name", "ep_id", "src_ip", "srccountry", "src_port", "http_host",
        "http_method", "http_url", "http_agent", "http_refer", "msg", "msg_id", "main_type",
        "sub_type", "signature_id", "signature_cve_id", "owasp_top10", "threat_level",
        "ml_ad_arg_key", "ml_ad_arg_value", "more_actions",
    ]
    out = {k: d[k] for k in keys if k in d}
    out["justification"] = " | ".join(
        str(x) for x in (d.get("msg"), d.get("main_type"), d.get("sub_type")) if x
    )
    if include_packet:
        out.update(_redact_packet(d.get("packet")))
    return out


@mcp.tool(annotations=READ_ONLY)
def get_signature_trigger(
    region: str, log_id: str, signature_id: str, module_name: str = "signature_exception"
) -> dict:
    """What exactly triggered a signature: parameter names, cookie names, headers, URL (read-only).

    This is the key false-positive check: it returns `params`, `cookies`, `http_headers`, `url`,
    `host`, `signature_name` and `template` of the signature match, i.e. the data needed to
    decide whether the request was legitimate and to scope an exception narrowly.
    Cloud attack logs only (not onpremise_* regions).

    module_name: API module name; signature_exception (default) works for Known Attacks
        signature blocks.
    """
    _check_region(region)
    log_id = _check(log_id, LOG_ID_RE, "log_id")
    signature_id = _check(signature_id, SIGNATURE_ID_RE, "signature_id")
    module_name = _check(module_name, MODULE_RE, "module_name")
    return _get(
        f"/ta/alogs/{region}/logs/{quote(log_id, safe='')}/{module_name}",
        {"signature_id": signature_id},
    )


@mcp.tool(annotations=READ_ONLY)
def describe_signature(
    signature_id: str | None = None,
    cve_number: str | None = None,
    keywords: str | None = None,
    attack_category: str | None = None,
    sensitivity_level: str | None = None,
) -> dict:
    """Look up a WAF signature: description, attack category, sensitivity level, CVE (read-only).

    Give at least one of signature_id, cve_number, keywords, attack_category.
    attack_category: e.g. "Cross Site Scripting", "Generic Attacks", "SQL Injection".
    """
    params = {
        k: v for k, v in {
            "signature_id": signature_id and _check(signature_id, SIGNATURE_ID_RE, "signature_id"),
            "cve_number": cve_number,
            "keywords": keywords,
            "attack_category": attack_category,
            "sensitivity_level": sensitivity_level,
        }.items() if v
    }
    if not params:
        raise ValueError("give at least one of signature_id, cve_number, keywords, attack_category")
    return _get("/general/misc/waf_signature_info", params)


@mcp.tool(annotations=READ_ONLY)
def top_values(
    region: str,
    key: str,
    time_range: str = "24h",
    blocks_only: bool = True,
    app_name: str | None = None,
    http_host: str | None = None,
    http_url: str | None = None,
    src_ip: str | None = None,
    signature_id: str | None = None,
    main_type: str | None = None,
) -> dict:
    """Top 5 most frequent values of a log field under the given filters (read-only).

    Cheap overview without paging through logs. Examples: key=signature_id to see what blocks
    most, key=http_url for the noisiest endpoints, key=src_ip with signature_id=X to see whether
    a suspected false positive affects one client or many.

    key: one of action, log_id, main_type, sub_type, threat_level, srccountry, src_ip, msg,
        src_port, signature_id, signature_cve_id, owasp_top10, service, http_url, http_host,
        http_method, http_version, http_refer, http_agent, login_user, app_name, device_id,
        policy_name
    """
    _check_region(region)
    key = _check(key, re.compile(r"^[a-z_0-9]{1,32}$"), "key")
    flt = _alog_filters(
        blocks_only=blocks_only, app_name=app_name, http_host=http_host, http_url=http_url,
        src_ip=src_ip, signature_id=signature_id, main_type=main_type,
    )
    return _get(
        f"/ta/alogs/{region}/filter_options",
        {"key": key, "time_range": _check_time_range(time_range), "filter": _filter_param(flt)},
    )


# --------------------------------------------------------------------------- tools: incidents


@mcp.tool(annotations=READ_ONLY)
def list_incidents(
    time_range: str = "24h",
    page: int = 1,
    size: int = 20,
    action: str | None = "block",
    risk: str | None = None,
    source_country: str | None = None,
    acknowledged: bool | None = None,
) -> dict:
    """List Threat Analytics incidents: attacks already grouped by FortiAppSec (read-only).

    Each incident has app_name, hosts, attack_types, src_ips, http_urls, block_count,
    blocked %, risk, false_positive flag. Good starting point for "what is hitting us".

    time_range: 24h, 240h (10 days) or 720h (30 days)
    action: block, monitor or None for all
    risk: e.g. Low, Moderate, High, Critical
    """
    if time_range not in {"24h", "240h", "720h"}:
        raise ValueError("time_range must be 24h, 240h or 720h")
    page, size = _page_size(page, size)

    def f(fid: str, values: list[str], kind: str = "string") -> dict:
        return {"id": fid, "logic": {"is": {kind: True}, "search": "string"}, "value": values}

    flt: list[dict] = []
    if action:
        if action not in {"block", "monitor"}:
            raise ValueError("action must be block, monitor or None")
        flt.append(f("action", [action], "enum"))
    if risk:
        flt.append(f("risk", [risk]))
    if source_country:
        flt.append(f("srccountry", [source_country], "enum"))
    if acknowledged is not None:
        flt.append(f("acknowledged", [str(acknowledged).lower()]))
    return _get(
        "/ta/incidents",
        {"time_range": time_range, "page": page, "size": size, "filter": _filter_param(flt)},
    )


@mcp.tool(annotations=READ_ONLY)
def get_incident(incident_id: str, with_sample_logs: bool = False, group_by: str | None = None) -> dict:
    """Incident detail (read-only), optionally with sample attack logs or an aggregation.

    incident_id: e.g. us-east-1_4_120 (from list_incidents)
    with_sample_logs: also fetch sample attack logs of the incident
    group_by: one of app, attack_type, srccountry, http_host, src_ip, http_url,
        signature_cve_id, owasp_top10
    """
    incident_id = _check(incident_id, INCIDENT_ID_RE, "incident_id")
    enc = quote(incident_id, safe="")
    out = {"incident": _get(f"/ta/incidents/{enc}")}
    if with_sample_logs:
        out["sample_logs"] = _get(f"/ta/incidents/{enc}/aggs", {"name": "logs"})
    if group_by:
        allowed = {"app", "attack_type", "srccountry", "http_host", "src_ip", "http_url", "signature_cve_id", "owasp_top10"}
        if group_by not in allowed:
            raise ValueError(f"group_by must be one of {sorted(allowed)}")
        out[f"by_{group_by}"] = _get(f"/ta/incidents/{enc}/aggs", {"name": group_by})
    return out


# --------------------------------------------------------------------------- tools: application config


@mcp.tool(annotations=READ_ONLY)
def list_apps(
    app_name: str | None = None,
    domain_name: str | None = None,
    ep_id: str | None = None,
    cursor: str | None = None,
    size: int = 30,
) -> dict:
    """List WAF applications with ep_id, app_name, domain_name, block_mode, template (read-only).

    Needed to map a hostname to the ep_id used by get_period_blocked_ips and
    get_signature_exceptions. Attack-log hits already carry ep_id.
    """
    flt = []
    for fid, val in (("app_name", app_name), ("domain_name", domain_name), ("ep_id", ep_id)):
        if val:
            flt.append({"id": fid, "logic": {}, "value": [val]})
    params: dict[str, Any] = {"size": size if size in (10, 20, 30) else 30}
    if flt:
        params["filter"] = _filter_param(flt)
    if cursor:
        params["cursor"] = cursor
        params["forward"] = "true"
    data = _get("/waf/apps", params)
    apps = data.get("app_list") or data.get("result") or data.get("apps") or data
    keep = ["ep_id", "app_name", "domain_name", "extra_domains", "block_mode", "template_name", "platform", "region"]
    if isinstance(apps, list):
        apps = [{k: a[k] for k in keep if k in a} for a in apps if isinstance(a, dict)]
    return {"apps": apps, "next_cursor": data.get("next_cursor") if isinstance(data, dict) else None}


@mcp.tool(annotations=READ_ONLY)
def get_period_blocked_ips(ep_id: str, ip: str | None = None) -> dict:
    """IPs currently period-blocked for an application, with reason and expiry (read-only).

    Check this when a user says "I'm blocked" but no attack log matches: period blocks come
    from DDoS Prevention, Request Limits, Bot Mitigation etc. and expire on their own.
    """
    ep_id = _check(ep_id, EP_ID_RE, "ep_id")
    data = _get(f"/waf/apps/{quote(ep_id, safe='')}/blocked_ip")
    entries = data.get("detail") if isinstance(data, dict) else data
    if ip and isinstance(entries, list):
        ip = _check_ip(ip)
        entries = [e for e in entries if e.get("ip") == ip]
    return {"ep_id": ep_id, "blocked_ips": entries}


@mcp.tool(annotations=READ_ONLY)
def get_signature_exceptions(ep_id: str, signature_id: str | None = None) -> dict:
    """Existing signature exceptions and Known Attacks settings for an application (read-only).

    Returns the Known Attacks status/action/sensitivity, the signature exception rules
    (sig_except_rules) and syntax-based exception rules (stx_except_rules), optionally only
    those matching signature_id. Use before proposing a new exception to avoid duplicates.
    """
    ep_id = _check(ep_id, EP_ID_RE, "ep_id")
    enc = quote(ep_id, safe="")
    ka = _get(f"/waf/apps/{enc}/known_attacks")
    cfg = (ka.get("result") or {}).get("configs") or {}
    sig_rules = cfg.get("sig_except_rules") or []
    stx_rules = cfg.get("stx_except_rules") or []
    if signature_id:
        signature_id = _check(signature_id, SIGNATURE_ID_RE, "signature_id")
        sig_rules = [r for r in sig_rules if str(r.get("sig_id")) == signature_id]
    out = {
        "ep_id": ep_id,
        "uses_template": (ka.get("result") or {}).get("template"),
        "known_attacks": {k: cfg.get(k) for k in ("status", "action", "sensitivity_level") if k in cfg},
        "signature_exceptions": sig_rules,
        "syntax_exceptions": stx_rules,
    }
    if signature_id:  # this endpoint requires a signature id
        try:
            out["signature_exception_endpoint"] = _get(f"/waf/apps/{enc}/signature_exception", {"signatureid": signature_id})
        except RuntimeError as e:
            out["signature_exception_endpoint_error"] = str(e)
    return out


# --------------------------------------------------------------------------- tools: proposal (no write)


@mcp.tool(annotations=READ_ONLY)
def propose_exception(
    region: str,
    log_id: str,
    signature_id: str,
    module_name: str = "signature_exception",
    scope_to_url: bool = True,
    scope_to_parameter: bool = True,
    scope_to_cookie: bool = False,
    apply_to_template: bool = False,
) -> dict:
    """Draft a narrowly scoped signature exception for a block, WITHOUT applying it.

    Combines get_signature_trigger (what matched) and, when the log carries an ep_id,
    get_signature_exceptions (what already exists). Returns the exact PUT request body the
    FortiAppSec API expects plus a human checklist. Nothing is sent; a human applies it in the
    GUI or via their own PUT.

    scope_to_url / scope_to_parameter / scope_to_cookie: which matched values to restrict the
        exception to. "parameter" covers the URL/body parameter, JSON element or HTTP header
        named in the WAF message. Narrower is safer; an exception with only the signature id
        disables that signature for the whole application.
    apply_to_template: draft the exception at template level (affects every app bound to it).
    """
    _check_region(region)
    log_id = _check(log_id, LOG_ID_RE, "log_id")
    signature_id = _check(signature_id, SIGNATURE_ID_RE, "signature_id")
    module_name = _check(module_name, MODULE_RE, "module_name")
    enc = quote(log_id, safe="")

    log = _get(f"/ta/alogs/{region}/logs/{enc}")
    trig = _get(f"/ta/alogs/{region}/logs/{enc}/{module_name}", {"signature_id": signature_id})

    url = trig.get("url")
    if isinstance(url, dict):
        url = url.get("value") or url.get("url") or next(iter(url.values()), None)
    url = url or log.get("http_url")
    params = trig.get("params") or []
    cookies = trig.get("cookies") or []
    headers = trig.get("http_headers") or []

    # The WAF message names the element that matched, e.g.
    # "JSON Element(content) triggered signature ID ...", "Parameter(q) triggered ...",
    # "Cookie(sid) ...", "HTTP Header(User-Agent) ...". Use it to pick the right scope field.
    msg = str(log.get("msg") or "")
    m = re.search(r"(JSON Element|Parameter|Cookie|HTTP Header|Argument)\s*\(([^)]+)\)", msg, re.I)
    where, elem = (m.group(1).lower(), m.group(2).strip()) if m else (None, None)

    rule: dict[str, Any] = {
        "signature_id": signature_id,
        "signature_name": trig.get("signature_name"),
    }
    warnings: list[str] = []
    if scope_to_url and url:
        rule["url"] = {"operator": "STRING_MATCH", "status": "enable", "value": url}
    if scope_to_parameter:
        if where == "json element" and elem:
            rule["json"] = {"operator": "STRING_MATCH", "status": "enable", "value": elem}
        elif where == "http header" and elem:
            rule["http_header"] = {"operator": "STRING_MATCH", "status": "enable", "value": elem}
        elif where == "cookie" and elem:
            rule["cookie"] = {"operator": "STRING_MATCH", "status": "enable", "value": elem}
        elif elem and where in ("parameter", "argument"):
            rule["parameter"] = {"operator": "STRING_MATCH", "status": "enable", "value": elem}
        elif len(params) == 1:
            rule["parameter"] = {"operator": "STRING_MATCH", "status": "enable", "value": params[0]}
        elif len(params) > 1:
            rule["parameter"] = {"operator": "REGEXP_MATCH", "status": "enable", "value": "^(" + "|".join(re.escape(p) for p in params) + ")$"}
            warnings.append(f"{len(params)} parameters matched; consider one exception per parameter instead of a regex.")
        else:
            warnings.append("No parameter/JSON/header name found in the API data or WAF message; exception is not scoped to an element.")
    if scope_to_cookie and cookies and "cookie" not in rule:
        rule["cookie"] = {"operator": "STRING_MATCH", "status": "enable", "value": cookies[0]}
    if not any(k in rule for k in ("url", "parameter", "json", "http_header", "cookie")):
        warnings.append("UNSCOPED: this would disable the signature for the whole application.")

    body: dict[str, Any] = {"exception rule": rule}
    if apply_to_template:
        body["template"] = trig.get("template") or "<template_id>"
        warnings.append("Template-level exception: applies to EVERY application bound to this template.")

    out: dict[str, Any] = {
        "block": {k: log.get(k) for k in ("date_time", "app_name", "ep_id", "http_host", "http_method", "http_url", "src_ip", "msg", "main_type", "sub_type", "threat_level") if k in log},
        "trigger": {
            "signature_name": trig.get("signature_name"), "matched_element": {"where": where, "name": elem},
            "params": params, "cookies": cookies, "http_headers": headers, "url": url,
            "host": trig.get("host"), "template": trig.get("template"),
        },
        "proposed_request": {
            "method": "PUT",
            "path": f"/ta/alogs/{region}/logs/{log_id}/{module_name}",
            "body": body,
            "note": "Not sent by this server. Apply in the FortiAppSec GUI (attack log > Add exception) or with your own PUT.",
        },
        "warnings": warnings,
        "checklist": [
            "Is the matched parameter value legitimate input for this URL (see get_block_justification include_packet=True)?",
            "Does top_values(key=src_ip, signature_id=...) show many distinct clients (FP) or one (attack)?",
            "Is there already an exception for this signature (see existing_exceptions)?",
            "Prefer parameter+URL scope; avoid template-level unless intended.",
        ],
    }
    ep_id = log.get("ep_id")
    if ep_id:
        try:
            ex = get_signature_exceptions(str(ep_id), signature_id)
            out["existing_exceptions"] = ex.get("signature_exceptions")
            out["known_attacks"] = ex.get("known_attacks")
        except (RuntimeError, ValueError) as e:
            out["existing_exceptions_error"] = str(e)
    return out


if __name__ == "__main__":
    mcp.run()
