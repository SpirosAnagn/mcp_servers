"""Read-only MCP server for triaging FortiAppSec Cloud WAF *Block* events and false positives.

Only GET requests to an allowlist of read endpoints are ever issued. No tool changes WAF
configuration; `propose_exception` only *returns* the request body a human would send.

Configuration (environment variables):
  FORTIAPPSEC_API_KEY   (required) API key secret generated in the FortiAppSec GUI
  FORTIAPPSEC_BASE_URL  (optional) default https://api.appsec.fortinet.com/v2 (must be https)
"""
import ipaddress
import json
import logging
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

# httpx logs every request URL at INFO; the query string holds filters with client IPs and hosts.
logging.getLogger("httpx").setLevel(logging.WARNING)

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

# Module configuration endpoints that may be read (GET /waf/apps/{ep_id}/{module} and
# /waf/template/{template_id}/{module}). Explicit on purpose: api_gateway, mobile_api_protection
# and the settings/connector endpoints return secrets and must never be added here.
CONFIG_MODULES = {
    "known_attacks", "information_leakage", "anomaly_detection", "cookie_security",
    "file_protection", "parameter_validation", "http_header_security", "csrf_protection",
    "mitb_protection", "request_limits", "url_access", "ip_protection", "known_bots",
    "threshold_detection", "ml_bot_detection", "biometrics_based_detection", "bot_deception",
    "ddos_prevention", "custom_rule", "web_socket_security", "cors_protection",
    "account_takeover", "graphql_protection", "ml_api_protection", "rewriting_requests",
    "global_trust_list_parameter",
}
APP_ONLY_MODULES = {"global_trust_list_parameter"}  # no template-level endpoint
BOT_MODULES = {"known_bots", "threshold_detection", "ml_bot_detection", "biometrics_based_detection", "bot_deception"}
BOT_URL_LIST_MODULES = {"ml_bot_detection": 127, "biometrics_based_detection": 255, "bot_deception": 255}
TRAFFIC_DIMENSIONS = {"ip": "src", "agent": "http_agent", "url": "http_url", "method": "http_method", "retcode": "http_retcode"}
TEMPLATE_ID_RE = re.compile(r"^[0-9A-Za-z_-]{1,64}$")
_MODULE_ALT = "|".join(sorted(CONFIG_MODULES))

# GET-only allowlist. Every request must match one of these (after path parameters are
# substituted and URL-encoded). GET is not automatically read-only in this API (e.g.
# /gslb/dnssec/regenerate), so never replace these with a wildcard.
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
    re.compile(rf"^/waf/apps/[0-9A-Za-z_%-]+/(?:{_MODULE_ALT}|modules)$"),
    re.compile(r"^/waf/apps/[0-9A-Za-z_%-]+/traffic_summary/(?:ip|agent|url|method|retcode)_statistics$"),
    re.compile(r"^/waf/template$"),
    re.compile(rf"^/waf/template/[0-9A-Za-z_%-]+/(?:{_MODULE_ALT}|modules)$"),
]

SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "proxy-authorization", "x-csrf-token", "x-xsrf-token", "password", "passwd", "secret",
}
# Parameter / JSON element names whose value is a credential.
SENSITIVE_NAME_RE = re.compile(
    r"password|passwd|^pwd$|secret|api[_-]?key|(access|refresh|id)[_-]?token|^code$|code_verifier|assertion"
    r"|captcha|verificationtoken|csrf|xsrf", re.I
)
BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?")
QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:password|passwd|pwd|secret|client_secret|api_?key|access_token|refresh_token|id_token)=)[^&\s#]+"
)
# Raw bodies arrive as one string, so fields are found by shape and masked by name:
# a multipart part (name="x" ... blank line ... value up to the next boundary) ...
MULTIPART_FIELD_RE = re.compile(
    r"(name=(?:\"|&quot;)([^\"&\r\n;]{1,100})(?:\"|&quot;)[^\r\n]*(?:\r?\n[^\r\n]+)*?\r?\n\r?\n)(.*?)(?=\r?\n-{2,}|\Z)",
    re.S,
)
# ... and a urlencoded pair (name=value) in a body or query string.
# (";" also precedes a name when the API HTML-encodes the separator as "&amp;")
FORM_PAIR_RE = re.compile(r"(?:(?<=[?&\s;])|^)([A-Za-z0-9_.\-\[\]%]{1,80})=([^&\s#]+)")
# Any long unbroken base64url-like run is an opaque token (auth code, JWE, protected state,
# session id) wherever it appears: in packet.pattern (which holds the WHOLE matched value),
# in a raw body whose field name was cut off, or inside a cookie name. Its content is never
# needed to judge an event; its length and whether it contains "--" are.
LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-.~]{64,}")
# In a name the dotted prefix is kept (.AspNetCore.OpenIdConnect.Nonce.<token>).
NAME_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{64,}")
PACKET_MAX_CHARS = 4000
PATTERN_MAX_CHARS = 500          # packet.pattern: the text the WAF matched
EXCERPT_BEFORE, EXCERPT_AFTER = 300, 900
EXCERPT_MAX, EXCERPT_TOTAL_CHARS = 3, 3000
MSG_ELEMENT_RE = re.compile(r"\b(Parameter|JSON Element|Cookie|HTTP Header)\((.*?)\) triggered", re.S)
LOGS_DEEP_PAGING_LIMIT = 10000   # the logs API has no cursor and refuses page*size beyond this
SUMMARY_MAX_PER_TYPE = 30000     # reached by continuing with an older time window
SUMMARY_MAX_TOTAL = 60000
APPS_MAX_PAGES = 100             # /waf/apps is cursor-paged, 30 per page
EXCEPTION_RULE_LIMIT = 100       # sig_except_rules / stx_except_rules maxItems
EXCEPTION_VALUE_MAXLEN = 64      # url / name maxLength in the known_attacks schema
BOT_EXCEPTION_RULE_LIMIT = 128   # exception_list maxItems in the bot modules
BOT_URL_LIST_LIMIT = {"ml_bot_detection": 30, "biometrics_based_detection": 12, "bot_deception": 12}

SYNTAX_SQL = "SQL Injection (Syntax Based Detection)"
SYNTAX_XSS = "Cross Site Scripting (Syntax Based Detection)"
SYNTAX_ATTACKS = {
    "Stacked Queries SQL Injection": SYNTAX_SQL,
    "Embedded Queries SQL Injection": SYNTAX_SQL,
    "Condition Based Boolean Injection": SYNTAX_SQL,
    "Arithmetic Operation Based Boolean Injection": SYNTAX_SQL,
    "Line Comments": SYNTAX_SQL,
    "SQL Function Based Boolean Injection": SYNTAX_SQL,
    "HTML Tag Based XSS Injection": SYNTAX_XSS,
    "HTML Attribute Based XSS Injection": SYNTAX_XSS,
    "HTML CSS Based XSS Injection": SYNTAX_XSS,
    "Javascript Function Based XSS Injection": SYNTAX_XSS,
    "Javascript Variable Based XSS Injection": SYNTAX_XSS,
}

# Compact field set returned by list_blocks (full records are available via get_block_justification).
LIST_FIELDS = [
    "_id", "date_time", "action", "app_name", "ep_id", "src_ip", "srccountry", "http_url", "threat_level",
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
        "Use top_values or list_incidents for an overview instead of paging through logs. "
        "For a false-positive sweep across applications use summarize_events, then "
        "get_block_justification(include_packet=True) on the sample_log_id of each group. "
        "For applications in monitor mode use list_events(action='Monitor'). "
        "get_module_config / get_module_status / list_templates read the current WAF settings "
        "(app or template level); traffic_summary shows the normal traffic of an app. "
        "propose_syntax_exception and propose_bot_exception draft non-signature exceptions. "
        "Nothing is ever applied by this server."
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
                "User-Agent": "fortiappsec-blocks-mcp/0.3 (read-only)",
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
    action: str | None = None,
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
    if action:
        flt.append(f("action", [action]))
    elif blocks_only:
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


def _norm_key(k: Any) -> str:
    """The API returns header names with a trailing colon ("Authorization:", "Cookie:")."""
    return str(k).strip().rstrip(":").strip().lower()


def _is_sensitive_name(name: Any) -> bool:
    n = _norm_key(name)
    return n in SENSITIVE_KEYS or bool(SENSITIVE_NAME_RE.search(n))


def _mask(v: Any) -> str:
    if not isinstance(v, str):
        return "[REDACTED]"
    # "--" inside an opaque value is what the Line Comments syntax check fires on.
    return f"[REDACTED len={len(v)}{' contains --' if '--' in v else ''}]"


def _scrub_fields(record: dict, fields: tuple[str, ...] = ("msg", "http_url", "http_refer", "ml_ad_arg_value")) -> dict:
    """Scrub the free-text log fields that can echo request data (query strings, argument values)."""
    for f in fields:
        if isinstance(record.get(f), str):
            record[f] = _scrub_str(record[f], [], "")
    return record


def _scrub_str(s: str, redacted: list[str], path: str) -> str:
    """Mask credential header lines, bearer/basic tokens, JWTs and secrets in query strings."""
    lines = []
    for line in s.splitlines() or [s]:
        name, sep, _ = line.partition(":")
        if sep and _norm_key(name) in SENSITIVE_KEYS:
            redacted.append(f"{path}{name.strip()}")
            lines.append(f"{name.strip()}: [REDACTED]")
        else:
            lines.append(line)
    out = "\n".join(lines)
    for rx, repl, label in (
        (BEARER_RE, lambda m: f"{m.group(1)} [REDACTED]", "bearer"),
        (JWT_RE, lambda m: f"[JWT len={len(m.group(0))}]", "jwt"),
        (QUERY_SECRET_RE, lambda m: f"{m.group(1)}[REDACTED]", "query-secret"),
    ):
        out, n = rx.subn(repl, out)
        if n:
            redacted.append(f"{path}<{label}>")

    def multipart(m: re.Match) -> str:
        if not _is_sensitive_name(m.group(2)):
            return m.group(0)
        redacted.append(f"{path}<multipart {m.group(2)}>")
        return f"{m.group(1)}{_mask(m.group(3))}"

    def pair(m: re.Match) -> str:
        if not _is_sensitive_name(m.group(1)) or m.group(2).startswith("[REDACTED"):
            return m.group(0)
        redacted.append(f"{path}<form {m.group(1)}>")
        return f"{m.group(1)}={_mask(m.group(2))}"

    out = MULTIPART_FIELD_RE.sub(multipart, out)
    out = FORM_PAIR_RE.sub(pair, out)
    out, n = LONG_TOKEN_RE.subn(_token_note, out)
    if n:
        redacted.append(f"{path}<token>")
    return out


def _token_note(m: re.Match) -> str:
    """Replace an opaque token by what matters for triage: its length and SQL-comment markers."""
    v = m.group(0)
    return f"[TOKEN len={len(v)}{' contains --' if '--' in v else ''}]"


def _redact(obj: Any, redacted: list[str], path: str = "") -> Any:
    """Recursively mask credential-bearing keys / header lines in the packet structure.

    Names (header, cookie, parameter) are kept because they are needed to scope exceptions;
    only the values are masked.
    """
    if isinstance(obj, dict):
        # {"key": "<name>", "value": "<value>"} pairs (packet.args / packet.cookies)
        pair_name = obj.get("key", obj.get("name"))
        if isinstance(pair_name, str) and "value" in obj and _is_sensitive_name(pair_name):
            redacted.append(f"{path}{pair_name}")
            return {**obj, "value": _mask(obj["value"])}
        out = {}
        for k, v in obj.items():
            nk = _norm_key(k)
            if _is_sensitive_name(nk):
                redacted.append(f"{path}{k}")
                out[k] = _mask(v)
            elif nk == "cookies" and isinstance(v, list):
                items = []
                for i, c in enumerate(v):
                    # Cookie names are kept, except a random token embedded in the name
                    # (e.g. .AspNetCore.OpenIdConnect.Nonce.<protected data>).
                    if isinstance(c, dict):
                        cname = NAME_TOKEN_RE.sub(_token_note, str(c.get("key", c.get("name", i))))
                        redacted.append(f"{path}cookies.{cname}")
                        items.append({ck: (_mask(cv) if ck not in ("key", "name") else cname) for ck, cv in c.items()})
                    elif isinstance(c, str):
                        cname, _, _ = c.partition("=")
                        cname = NAME_TOKEN_RE.sub(_token_note, cname.strip())
                        redacted.append(f"{path}cookies.{cname}")
                        items.append(f"{cname}=[REDACTED]")
                    else:
                        items.append(c)
                out[k] = items
            else:
                safe_k = NAME_TOKEN_RE.sub(_token_note, k) if isinstance(k, str) else k
                out[safe_k] = _redact(v, redacted, f"{path}{safe_k}.")
        return out
    if isinstance(obj, list):
        return [_redact(v, redacted, f"{path}[{i}].") for i, v in enumerate(obj)]
    if isinstance(obj, str):
        return _scrub_str(obj, redacted, path)
    return obj


def _excerpts(text: str, terms: list[str], skip_before: int) -> list[dict]:
    """Windows of the (already redacted) packet text around each focus term.

    Only occurrences that the truncated packet does not already show are returned.
    """
    out: list[dict] = []
    budget = EXCERPT_TOTAL_CHARS
    seen: list[tuple[int, int]] = []
    for term in terms:
        term = (term or "").strip()
        if len(term) < 2 or budget <= 0:
            continue
        # json.dumps escaped the text, so look for the escaped form as well.
        variants = {term, json.dumps(term, ensure_ascii=False)[1:-1]}
        pos = min((p for p in (text.find(v, skip_before) for v in variants) if p >= 0), default=-1)
        if pos < 0:
            continue
        start, end = max(0, pos - EXCERPT_BEFORE), min(len(text), pos + EXCERPT_AFTER)
        if any(s <= pos < e for s, e in seen):
            continue
        seen.append((start, end))
        chunk = text[start:end][:budget]
        budget -= len(chunk)
        out.append({"term": term[:60], "offset": pos, "text": chunk})
        if len(out) >= EXCERPT_MAX:
            break
    return out


def _redact_packet(packet: Any, max_chars: int = PACKET_MAX_CHARS, focus: list[str] | None = None) -> dict:
    """Mask credentials and cap the size before the packet reaches the LLM.

    focus: terms (parameter name, matched pattern) to locate in the part of the packet that
    the size cap cuts off; the windows around them are returned as `match_excerpts`.
    """
    if not packet:
        return {"packet": None, "redacted_fields": [], "truncated": False}
    if isinstance(packet, str):
        # Some logs carry the packet as a JSON string: parse it so that header, cookie and
        # parameter values are masked by name instead of by pattern only.
        try:
            parsed = json.loads(packet)
            if isinstance(parsed, (dict, list)):
                packet = parsed
        except ValueError:
            pass
    redacted: list[str] = []
    cleaned = _redact(packet, redacted)
    full = cleaned if isinstance(cleaned, str) else json.dumps(cleaned, ensure_ascii=False)
    truncated = len(full) > max_chars
    out: dict[str, Any] = {
        "packet": (full[:max_chars] + "\n...[truncated]") if truncated else cleaned,
        "redacted_fields": sorted({NAME_TOKEN_RE.sub(_token_note, r) for r in redacted}),
        "truncated": truncated,
        "packet_chars": len(full),
    }
    terms = list(focus or [])
    if isinstance(cleaned, dict):
        pattern = cleaned.get("pattern")
        if isinstance(pattern, str) and pattern:
            out["matched_pattern"] = pattern[:PATTERN_MAX_CHARS]
            terms.append(pattern[:40])
    if truncated and terms:
        out["match_excerpts"] = _excerpts(full, terms, max_chars)
    return out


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
    return _list_logs(
        region, "Block", time_range, page, size,
        app_name=app_name, http_host=http_host, http_url=http_url, src_ip=src_ip,
        source_country=source_country, signature_id=signature_id, main_type=main_type,
        msg_contains=msg_contains, exclude_signature_ids=exclude_signature_ids,
        exclude_src_ips=exclude_src_ips, from_time=from_time, to_time=to_time,
    )


LOG_ACTIONS = {"block": "Block", "monitor": "Monitor", "alert": "Alert", "erase": "Erase"}


def _action(action: str | None) -> str | None:
    """Validate an action name; None for 'any'."""
    a = str(action or "any").strip().lower()
    if a not in LOG_ACTIONS and a != "any":
        raise ValueError(f"action must be one of {sorted(LOG_ACTIONS.values())} or 'any'")
    return LOG_ACTIONS.get(a)


def _list_logs(region: str, action: str | None, time_range: str, page: int, size: int, **filters: Any) -> dict:
    _check_region(region)
    page, size = _page_size(page, size)
    flt = _alog_filters(blocks_only=False, action=action, **filters)
    data = _get(
        f"/ta/alogs/{region}/logs",
        {"time_range": _check_time_range(time_range), "page": page, "size": size, "filter": _filter_param(flt)},
    )
    raw = data.get("hits", []) or []
    hits = [h for h in raw if not action or str(h.get("action", "")).lower() == action.lower()]
    return {
        "action": action or "any",
        "total": data.get("total"),
        "page": page,
        "size": size,
        "returned": len(hits),
        "filtered_out_other_action": len(raw) - len(hits),
        # The list endpoint does not return main_type; echo the filter so hits stay labelled.
        "main_type": filters.get("main_type"),
        "hits": [_scrub_fields({k: h[k] for k in LIST_FIELDS if k in h}) for h in hits],
    }


@mcp.tool(annotations=READ_ONLY)
def list_events(
    region: str,
    action: str = "Monitor",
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
    """List WAF events of any action (read-only), compact fields only.

    Same filters and output as list_blocks, plus the `action` of each hit. Use it for
    applications in monitor mode, where the WAF logs what it WOULD have blocked: these events
    are the evidence needed before switching the app to block mode.

    action: Monitor (default), Block, Alert, Erase, or "any" for no action filter.
        If Monitor returns nothing for an app known to be in monitor mode, try "any" and
        look at the `action` field of the hits.
    Use get_block_justification(_id, include_packet=True) for the full record and packet.
    """
    return _list_logs(
        region, _action(action), time_range, page, size,
        app_name=app_name, http_host=http_host, http_url=http_url, src_ip=src_ip,
        source_country=source_country, signature_id=signature_id, main_type=main_type,
        msg_contains=msg_contains, exclude_signature_ids=exclude_signature_ids,
        exclude_src_ips=exclude_src_ips, from_time=from_time, to_time=to_time,
    )


@mcp.tool(annotations=READ_ONLY)
def get_block_justification(
    region: str, log_id: str, include_packet: bool = False, packet_focus: str | None = None
) -> dict:
    """Explain why a request was blocked, or would have been blocked in monitor mode (read-only).

    Returns the WAF message, violation main/sub type, signature id, CVE, OWASP Top 10 category,
    and the request URL/host/method/agent. Check `action`: Block means the request was
    stopped; Monitor/Alert means it was only logged and reached the application.

    log_id: the `_id` of an event returned by list_blocks or list_events.
    include_packet: also return the request packet. Credential values (Authorization, Cookie,
        API keys, passwords, bearer tokens, JWTs) are masked and the output is capped at 4000
        chars, but the packet may still contain user-submitted data (form fields, query
        strings). Use only when the headers/body are needed to judge the event.
        `matched_pattern` is the text the WAF matched. When the packet is truncated,
        `match_excerpts` holds the windows around the element named in the message and
        around the matched pattern, taken from the part that was cut off.
    packet_focus: extra text to locate in a truncated packet (e.g. a parameter name).
    """
    _check_region(region)
    log_id = _check(log_id, LOG_ID_RE, "log_id")
    d = _get(f"/ta/alogs/{region}/logs/{quote(log_id, safe='')}")
    keys = [
        "action", "date_time", "app_name", "ep_id", "src_ip", "srccountry", "src_port", "http_host",
        "http_method", "http_url", "http_agent", "http_refer", "msg", "msg_id", "main_type",
        "sub_type", "signature_id", "signature_cve_id", "owasp_top10", "threat_level",
        "ml_ad_arg_key", "ml_ad_arg_value", "more_actions",
    ]
    out = _scrub_fields({k: d[k] for k in keys if k in d})
    out["justification"] = " | ".join(
        str(x) for x in (out.get("msg"), d.get("main_type"), d.get("sub_type")) if x
    )
    if include_packet:
        focus = [packet_focus] if packet_focus else []
        m = MSG_ELEMENT_RE.search(str(d.get("msg") or ""))
        if m:
            focus.append(m.group(2)[:60])
        out.update(_redact_packet(d.get("packet"), focus=focus))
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
    action: str | None = None,
) -> dict:
    """Most frequent values of a log field under the given filters (read-only).

    action: Monitor, Block, Alert or Erase to count only those events (overrides
        blocks_only); "any" counts every action. Default: Block events only.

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
        blocks_only=blocks_only and action is None, action=_action(action) if action else None,
        app_name=app_name, http_host=http_host, http_url=http_url,
        src_ip=src_ip, signature_id=signature_id, main_type=main_type,
    )
    return _get(
        f"/ta/alogs/{region}/filter_options",
        {"key": key, "time_range": _check_time_range(time_range), "filter": _filter_param(flt)},
    )


def _norm_msg(msg: Any) -> str:
    """Make messages groupable: long element names (often whole request bodies with personal
    data) are replaced by their length, and long numbers by N."""
    s = str(msg or "")
    s = MSG_ELEMENT_RE.sub(
        lambda m: f"{m.group(1)}({m.group(2) if len(m.group(2)) <= 40 else f'<name of {len(m.group(2))} chars>'}) triggered",
        s,
    )
    return re.sub(r"\d{4,}", "N", s)[:140]


def _main_types(region: str, time_range: str, base: list[dict], exclude: list[str]) -> list[str]:
    """All main_type values present under the filters (filter_options returns only the top few)."""
    found: list[str] = []
    for _ in range(12):
        flt = base + [{"id": "main_type", "logic": {"RANGE": 0, "NOT": 1}, "value": exclude + found}]
        opts = _get(f"/ta/alogs/{region}/filter_options",
                    {"key": "main_type", "time_range": time_range, "filter": _filter_param(flt)})
        names = [k for o in opts for k in o] if isinstance(opts, list) else list(opts or {})
        new = [n for n in names if n not in found and n not in exclude]
        if not new:
            break
        found += new
    return found


def _ts(value: Any):
    """Parse a log date_time (ISO 8601 with offset) to an aware datetime, or None."""
    from datetime import datetime, timezone

    try:
        t = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _iter_log_pages(region: str, time_range: str, flt: list[dict]):
    """Yield pages of log hits, newest first, past the API's 10000-record deep-paging limit.

    The logs endpoint has no cursor (unlike /waf/apps): it is page/size only and refuses
    anything beyond the first 10000 records of a filter. When that limit is reached the
    query is repeated with a date_time window that ends at the oldest record seen so far.
    Records are de-duplicated by _id because the window boundary is inclusive.
    """
    from datetime import datetime, timedelta, timezone

    def iso(t: datetime) -> str:
        return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")

    unit = {"m": "minutes", "h": "hours", "d": "days"}[time_range[-1]]
    start = datetime.now(timezone.utc) - timedelta(**{unit: int(time_range[:-1])})
    window_to: datetime | None = None
    seen: set[str] = set()
    per_window = LOGS_DEEP_PAGING_LIMIT // 100
    while True:
        f = list(flt)
        if window_to is not None:
            f.append({"id": "date_time", "logic": {"RANGE": 1, "NOT": 0}, "value": [iso(start), iso(window_to)]})
        oldest: datetime | None = None
        for page in range(1, per_window + 1):
            d = _get(f"/ta/alogs/{region}/logs",
                     {"time_range": time_range, "page": page, "size": 100, "filter": _filter_param(f)})
            hits = d.get("hits") or []
            fresh = [h for h in hits if h.get("_id") not in seen]
            seen.update(h.get("_id") for h in fresh)
            # Offsets differ between records (+01:00, +00:00): compare as datetimes, not text.
            times = [t for t in (_ts(h.get("date_time")) for h in hits) if t]
            if times:
                oldest = min(times + ([oldest] if oldest else []))
            if fresh:
                yield fresh
            if len(hits) < 100:
                return
        if oldest is None:
            return
        # Round up to the whole second so records sharing the boundary second are not lost.
        next_to = oldest.replace(microsecond=0) + timedelta(seconds=1)
        if window_to is not None and next_to >= window_to:
            return  # more than 10000 records inside one second: cannot go deeper
        window_to = next_to


@mcp.tool(annotations=READ_ONLY)
def summarize_events(
    region: str,
    time_range: str = "24h",
    action: str = "any",
    main_types: list[str] | None = None,
    exclude_main_types: list[str] | None = None,
    app_name: str | None = None,
    http_host: str | None = None,
    group_by_url: bool = True,
    min_count: int = 2,
    top: int = 60,
    max_events_per_type: int = 3000,
) -> dict:
    """Sweep the attack logs and return them grouped, for a false-positive overview (read-only).

    Pages through the logs on the server side, one main_type at a time, and groups the events
    by app, action, main_type, signature and message (and URL). Each group has the count, the
    number of distinct client IPs, the share of the busiest IP, the top countries and URLs,
    first/last time and one sample `_id` for get_block_justification(include_packet=True).
    Many IPs on one endpoint with a browser-like pattern suggests a false positive; one IP on
    many parameters suggests a scan. The packet decides, not this summary.

    action: Monitor, Block, Alert, Erase or "any" (default).
    main_types: only these types, e.g. ["Known Attacks", "Syntax Based Detection"].
        Default: every type present except exclude_main_types.
    exclude_main_types: default ["IP Protection"] (GEO / IP reputation, the bulk of the volume).
    group_by_url: False merges all URLs of an app/signature into one group.
    min_count / top: drop groups smaller than min_count, return the `top` largest.
    max_events_per_type: fetch cap per main_type (default 3000, max 30000). The API has no
        cursor for logs and stops at 10000 records per query; beyond that the sweep continues
        with older time windows. A type with more events than the cap is sampled, newest
        first, and listed in `capped`. Large sweeps take minutes; narrow by app_name,
        main_types or time_range when possible.
    """
    _check_region(region)
    tr = _check_time_range(time_range)
    act = _action(action)
    per_type = max(100, min(int(max_events_per_type), SUMMARY_MAX_PER_TYPE))
    top = max(1, min(int(top), 200))
    base = _alog_filters(blocks_only=False, action=act, app_name=app_name, http_host=http_host)
    exclude = list(exclude_main_types) if exclude_main_types is not None else ["IP Protection"]
    types = list(main_types) if main_types else _main_types(region, tr, base, exclude)

    groups: dict[tuple, dict] = {}
    by_type: dict[str, dict] = {}
    capped: list[dict] = []
    fetched_total = 0
    for mt in types:
        flt = base + [{"id": "main_type", "logic": {"RANGE": 0, "NOT": 0}, "value": [mt]}]
        fetched, complete = 0, False
        pages = _iter_log_pages(region, tr, flt)
        while fetched < per_type and fetched_total < SUMMARY_MAX_TOTAL:
            hits = next(pages, None)
            if hits is None:
                complete = True
                break
            for h in hits:
                # Scrubbed: capability links (/v/<long token>) collapse into one group.
                full_url = _scrub_str(str(h.get("http_url") or ""), [], "")[:100]
                url = full_url if group_by_url else "*"
                key = (h.get("app_name"), h.get("action"), mt, h.get("signature_id") or "", _norm_msg(h.get("msg")), url)
                g = groups.get(key)
                if g is None:
                    g = groups[key] = {"count": 0, "ips": {}, "countries": {}, "urls": {}, "first": None,
                                       "last": None, "sample_log_id": h.get("_id"), "ep_id": h.get("ep_id")}
                g["count"] += 1
                for field, src in (("ips", "src_ip"), ("countries", "srccountry")):
                    v = h.get(src)
                    g[field][v] = g[field].get(v, 0) + 1
                if not group_by_url:
                    u = full_url
                    g["urls"][u] = g["urls"].get(u, 0) + 1
                t = _ts(h.get("date_time"))
                if t:
                    g["first"] = t if g["first"] is None or t < g["first"] else g["first"]
                    g["last"] = t if g["last"] is None or t > g["last"] else g["last"]
                a = by_type.setdefault(mt, {})
                a[h.get("action")] = a.get(h.get("action"), 0) + 1
            fetched += len(hits)
            fetched_total += len(hits)
        if not complete:
            capped.append({"main_type": mt, "fetched": fetched,
                           "note": "more events exist; newest were fetched. Raise max_events_per_type or narrow the filters"})

    def top_n(d: dict, n: int) -> list:
        return [[k, v] for k, v in sorted(d.items(), key=lambda kv: -kv[1])[:n]]

    rows = []
    for (app, act_, mt, sig, msg, url), g in groups.items():
        if g["count"] < int(min_count):
            continue
        row = {
            "count": g["count"], "app_name": app, "ep_id": g["ep_id"], "action": act_, "main_type": mt,
            "signature_id": sig or None, "msg": msg,
            "distinct_ips": len(g["ips"]),
            "top_ip_share": round(max(g["ips"].values()) / g["count"], 2),
            "countries": top_n(g["countries"], 3),
            "first": g["first"].isoformat() if g["first"] else None,
            "last": g["last"].isoformat() if g["last"] else None,
            "sample_log_id": g["sample_log_id"],
        }
        if group_by_url:
            row["http_url"] = url
        else:
            row["urls"] = top_n(g["urls"], 3)
        rows.append(row)
    rows.sort(key=lambda r: -r["count"])
    return {
        "time_range": tr, "action": act or "any", "events_fetched": fetched_total,
        "by_main_type": by_type, "capped": capped,
        "groups_total": len(groups), "groups_returned": min(len(rows), top),
        "groups_below_min_count": len(groups) - len(rows),
        "groups": rows[:top],
    }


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
    all_pages: bool = False,
    block_mode: int | None = None,
) -> dict:
    """List WAF applications with ep_id, app_name, domain_name, block_mode, template (read-only).

    Needed to map a hostname to the ep_id used by get_period_blocked_ips and
    get_signature_exceptions. Attack-log hits already carry ep_id.

    all_pages: follow next_cursor until the end and return every application in one call
        (the API serves at most 30 per page). Without it one page is returned, with
        next_cursor for the following call.
    block_mode: keep only applications in monitor (0) or block (1) mode; applied after
        fetching, so combine it with all_pages.
    """
    flt = []
    for fid, val in (("app_name", app_name), ("domain_name", domain_name), ("ep_id", ep_id)):
        if val:
            flt.append({"id": fid, "logic": {}, "value": [val]})
    params: dict[str, Any] = {"size": size if size in (10, 20, 30) else 30, "forward": "true"}
    if all_pages:
        params["size"] = 30
    if flt:
        params["filter"] = _filter_param(flt)
    if cursor:
        params["cursor"] = cursor
    keep = ["ep_id", "app_name", "domain_name", "extra_domains", "block_mode", "template_name", "template_id", "platform", "region"]
    apps: list[dict] = []
    total = next_cursor = None
    seen_cursors: set[str] = set()
    for pages in range(1, APPS_MAX_PAGES + 1):
        data = _get("/waf/apps", params)
        page = data.get("app_list") or data.get("result") or data.get("apps") or [] if isinstance(data, dict) else data
        if not isinstance(page, list):
            return {"apps": page, "next_cursor": None}
        apps += [{k: a[k] for k in keep if k in a} for a in page if isinstance(a, dict)]
        total = data.get("total") if isinstance(data, dict) else None
        next_cursor = data.get("next_cursor") if isinstance(data, dict) else None
        # Stop on the last page, and never loop on a cursor the API has already handed out.
        if not all_pages or not next_cursor or not page or next_cursor in seen_cursors:
            break
        seen_cursors.add(next_cursor)
        params["cursor"] = next_cursor
    if block_mode is not None:
        apps = [a for a in apps if a.get("block_mode") == int(block_mode)]
    return {
        "apps": apps, "returned": len(apps), "total": total, "pages": pages,
        "next_cursor": None if all_pages else next_cursor,
    }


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
    counts = {
        "signature_rules": len(sig_rules), "syntax_rules": len(stx_rules),
        "limit_per_list": EXCEPTION_RULE_LIMIT,
    }
    # Information Leakage signatures (08xxxxxxx) keep their exceptions in their own module.
    il_out: dict[str, Any] = {}
    try:
        il = _get(f"/waf/apps/{enc}/information_leakage")
        il_cfg = (il.get("result") or {}).get("configs") or {}
        il_rules = il_cfg.get("sig_except_rules") or []
        counts["information_leakage_rules"] = len(il_rules)
        il_out = {
            "uses_template": (il.get("result") or {}).get("template"),
            "status": il_cfg.get("status"), "action": il_cfg.get("action"),
            "signature_exceptions": il_rules,
        }
    except RuntimeError as e:
        il_out = {"error": str(e)}
    if signature_id:
        signature_id = _check(signature_id, SIGNATURE_ID_RE, "signature_id")
        sig_rules = [r for r in sig_rules if str(r.get("sig_id")) == signature_id]
        if "signature_exceptions" in il_out:
            il_out["signature_exceptions"] = [r for r in il_out["signature_exceptions"] if str(r.get("sig_id")) == signature_id]
    out = {
        "ep_id": ep_id,
        "uses_template": (ka.get("result") or {}).get("template"),
        "known_attacks": {k: cfg.get(k) for k in ("status", "action", "sensitivity_level") if k in cfg},
        "signature_exceptions": sig_rules,
        "syntax_exceptions": stx_rules,
        "information_leakage": il_out,
        "counts": counts,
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
    for field in ("url", "parameter", "json", "http_header", "cookie"):
        val = (rule.get(field) or {}).get("value")
        if isinstance(val, str) and len(val) > EXCEPTION_VALUE_MAXLEN:
            warnings.append(
                f"{field} value is {len(val)} chars; the Known Attacks schema allows {EXCEPTION_VALUE_MAXLEN}. "
                "The console may reject it: use a shorter anchored regex instead."
            )
    if "url" in rule:
        warnings.append(
            "URL STRING_MATCH is an exact match: it does not cover sub-paths or a trailing slash. "
            "Use an anchored regex (e.g. ^/path(/.*)?$) if those must be covered."
        )
    if signature_id.startswith("08"):
        warnings.append(
            "08xxxxxxx is an Information Leakage signature: its exception belongs to the "
            "Information Leakage module, not Known Attacks (see existing_information_leakage_exceptions)."
        )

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
            out["existing_information_leakage_exceptions"] = (ex.get("information_leakage") or {}).get("signature_exceptions")
            out["known_attacks"] = ex.get("known_attacks")
            out["uses_template"] = ex.get("uses_template")
            counts = ex.get("counts") or {}
            out["counts"] = counts
            if counts.get("signature_rules", 0) >= EXCEPTION_RULE_LIMIT:
                warnings.append(f"The signature exception list is full ({EXCEPTION_RULE_LIMIT} rules): merge or remove rules first.")
            elif counts.get("signature_rules", 0) >= EXCEPTION_RULE_LIMIT - 10:
                warnings.append(f"{counts['signature_rules']} of {EXCEPTION_RULE_LIMIT} signature exception rules are used.")
            if ex.get("uses_template"):
                warnings.append("This app inherits Known Attacks from a template: the exception must be added on the template and affects every bound app (add a host condition).")
        except (RuntimeError, ValueError) as e:
            out["existing_exceptions_error"] = str(e)
    return out


def _attack_name(log: dict) -> str | None:
    """Map the log's sub_type / msg to a syntax-based attack name of the API schema."""
    sub = str(log.get("sub_type") or "").strip().lower()
    msg = str(log.get("msg") or "").lower()
    for name in sorted(SYNTAX_ATTACKS, key=len, reverse=True):
        n = name.lower()
        short = n.removesuffix(" injection")
        if sub and (sub == n or sub == short):
            return name
        if n in msg or short in msg:
            return name
    return None


@mcp.tool(annotations=READ_ONLY)
def propose_syntax_exception(
    region: str,
    log_id: str,
    url_regex: str | None = None,
    scope_to_element: bool = True,
) -> dict:
    """Draft a Syntax Based Detection exception for an event, WITHOUT applying it.

    For events whose main_type is "Syntax Based Detection" (no signature id). Returns
    the rule in the shape of `stx_except_rules` (Known Attacks module) plus the existing
    syntax exceptions of the application. A human adds it in the console
    (Known Attacks > Syntax Based Detection > exceptions).

    url_regex: use this regular expression for the URL instead of the exact request path.
        A string URL is an exact match (no sub-paths).
    scope_to_element: also restrict to the parameter / cookie named in the WAF message.
    Syntax exceptions have only URL, parameter and cookie conditions: no host and no JSON
    element, so on a template they apply to every bound application.
    """
    _check_region(region)
    log_id = _check(log_id, LOG_ID_RE, "log_id")
    log = _get(f"/ta/alogs/{region}/logs/{quote(log_id, safe='')}")
    warnings: list[str] = []

    attack = _attack_name(log)
    if not attack:
        warnings.append(
            f"Could not map sub_type={log.get('sub_type')!r} to a syntax attack type; this may not be a "
            f"Syntax Based Detection event. Valid types: {sorted(SYNTAX_ATTACKS)}"
        )
    msg = str(log.get("msg") or "")
    m = re.search(r"(JSON Element|Parameter|Cookie|HTTP Header|Argument)\s*\(([^)]+)\)", msg, re.I)
    where, elem = (m.group(1).lower(), m.group(2).strip()) if m else (None, None)

    off = {"status": False, "type": "string", "value": ""}
    url_val = url_regex or log.get("http_url") or ""
    rule: dict[str, Any] = {
        "attack_cat": SYNTAX_ATTACKS.get(attack) if attack else None,
        "attack_name": attack,
        "url": {"status": bool(url_val), "type": "regex" if url_regex else "string", "value": url_val},
        "param": dict(off),
        "cookie": dict(off),
    }
    if url_regex:
        try:
            re.compile(url_regex)
        except re.error as e:
            warnings.append(f"url_regex does not compile: {e}")
    else:
        warnings.append("URL is a string (exact match). Pass url_regex to cover sub-paths or several paths.")
    if scope_to_element and elem:
        if where == "cookie":
            rule["cookie"] = {"status": True, "type": "string", "value": elem}
        elif where in ("parameter", "argument"):
            rule["param"] = {"status": True, "type": "string", "value": elem}
        else:
            warnings.append(
                f"The match is in a {where} ({elem}); syntax exceptions support only parameter and cookie "
                "names. Try the name as a parameter and verify with a new request, or scope by URL only."
            )
            rule["param"] = {"status": True, "type": "string", "value": elem}
    elif scope_to_element:
        warnings.append("No parameter/cookie name in the WAF message: the exception covers every input of this URL.")
    for field in ("url", "param", "cookie"):
        v = rule[field]["value"]
        if len(v) > EXCEPTION_VALUE_MAXLEN:
            warnings.append(f"{field} value is {len(v)} chars; the schema allows {EXCEPTION_VALUE_MAXLEN}.")
    warnings.append(
        "Each syntax attack type needs its own rule: other types (Line Comments, Boolean Injection, ...) "
        "can still fire on the same field."
    )

    out: dict[str, Any] = {
        "event": {k: log.get(k) for k in ("action", "date_time", "app_name", "ep_id", "http_host", "http_method", "http_url", "src_ip", "msg", "main_type", "sub_type") if k in log},
        "matched_element": {"where": where, "name": elem},
        "proposed_rule": rule,
        "apply": "Not sent by this server. Console: Known Attacks > Syntax Based Detection > exception rules (on the template if the app inherits it).",
        "warnings": warnings,
    }
    ep_id = log.get("ep_id")
    if ep_id:
        try:
            ex = get_signature_exceptions(str(ep_id))
            existing = ex.get("syntax_exceptions") or []
            out["existing_syntax_exceptions"] = existing
            out["uses_template"] = ex.get("uses_template")
            out["counts"] = ex.get("counts")
            if len(existing) >= EXCEPTION_RULE_LIMIT:
                warnings.append(f"The syntax exception list is full ({EXCEPTION_RULE_LIMIT} rules).")
            if ex.get("uses_template"):
                warnings.append("This app inherits Known Attacks from a template: the rule goes on the template and, having no host condition, affects every bound app.")
            same = [r for r in existing if r.get("attack_name") == attack]
            if same:
                warnings.append(f"{len(same)} existing rule(s) for this attack type: check why they did not match (exact URL, string vs regex, parameter name) before adding another.")
        except (RuntimeError, ValueError) as e:
            out["existing_exceptions_error"] = str(e)
    return out


def _bot_ip(value: str) -> str:
    """Validate a single IP or an a-b range for a bot exception rule."""
    parts = [p.strip() for p in str(value).split("-")]
    if len(parts) not in (1, 2):
        raise ValueError(f"invalid IP or range: {value!r}")
    ips = [ipaddress.ip_address(p) for p in parts]
    if len(ips) == 2 and (ips[0].version != ips[1].version or ips[0] > ips[1]):
        raise ValueError(f"invalid IP range: {value!r}")
    return "-".join(str(i) for i in ips)


@mcp.tool(annotations=READ_ONLY)
def propose_bot_exception(
    module: str,
    ep_id: str | None = None,
    template_id: str | None = None,
    client_ips: list[str] | None = None,
    uri: str | None = None,
    uri_is_regex: bool = False,
) -> dict:
    """Draft Bot Mitigation exception rules, WITHOUT applying them.

    module: known_bots, threshold_detection, ml_bot_detection, biometrics_based_detection or
        bot_deception.
    ep_id / template_id: where the module is configured (one of them, optional). When given,
        the current exception_list / url_list are returned so duplicates and limits are seen.
    client_ips: IPs or a-b ranges to exempt (Exception Rule, match object Source IP).
    uri: request path (or regex with uri_is_regex) to exempt (Exception Rule, match object URI).

    Known Bots and Threshold Based Detection have ONLY exception rules. ML Based, Biometrics
    and Bot Deception also have a URL list; for those the same path is validated against the
    URL-list rules too. The ML "Source IP List" (ip_list) is the sample-collection list for
    model building, NOT an allowlist: never put exemptions there.
    """
    if module not in BOT_MODULES:
        raise ValueError(f"module must be one of {sorted(BOT_MODULES)}")
    if not client_ips and not uri:
        raise ValueError("give client_ips and/or uri")
    warnings: list[str] = []
    rules: list[dict] = []
    for ip in client_ips or []:
        rng = _bot_ip(ip)
        if "-" not in rng and rng.endswith(".0"):
            warnings.append(f"{rng} looks like a network address, not a host: use a range (a-b) if a subnet is meant.")
        rules.append({"match_target": "CLIENT_IP", "operator": "EQ", "ip_range": rng, "concatenate_type": "OR"})
    url_list_entry = None
    if uri:
        if uri_is_regex:
            try:
                re.compile(uri)
            except re.error as e:
                warnings.append(f"uri regex does not compile: {e}")
        elif not uri.startswith("/"):
            warnings.append("uri should start with /")
        rules.append({
            "match_target": "URI", "operator": "REGEXP_MATCH" if uri_is_regex else "STRING_MATCH",
            "value": uri, "concatenate_type": "OR",
        })
        if module in BOT_URL_LIST_MODULES:
            problems = []
            if not uri.startswith("/"):
                problems.append("must start with / (no leading ^)")
            if re.search(r"['\"\\\s]", uri):
                problems.append("must not contain ' \" \\ or whitespace (write [.] instead of \\.)")
            if len(uri) > BOT_URL_LIST_MODULES[module]:
                problems.append(f"longer than {BOT_URL_LIST_MODULES[module]} chars")
            url_list_entry = {"url": uri, "valid_for_url_list": not problems, "problems": problems}
    if client_ips and uri:
        warnings.append(
            "IP and URI rules are drafted as alternatives (OR): either one exempts the request. "
            "To require both, set the second rule's relation to AND in the console and test it."
        )
    if module == "ml_bot_detection":
        warnings.append("After changing ML Based Bot Detection the model is rebuilt: expect a learning period before results are meaningful.")

    out: dict[str, Any] = {
        "module": module,
        "proposed_exception_rules": rules,
        "proposed_url_list_entry": url_list_entry,
        "apply": "Not sent by this server. Console: Bot Mitigation > the module > Exception Rules (or Exception URLs).",
        "warnings": warnings,
    }
    if ep_id or template_id:
        try:
            cur = get_module_config(module, ep_id=ep_id, template_id=template_id)
            cfg = cur.get("configs") or {}
            existing = cfg.get("exception_list") or []
            out["current"] = {
                "scope": cur.get("scope"), "inherits_template": cur.get("inherits_template"),
                "status": cfg.get("status"), "action": cfg.get("action"), "challenge": cfg.get("challenge"),
                "exception_list": existing, "url_list": cfg.get("url_list"), "ip_list": cfg.get("ip_list"),
            }
            if cur.get("inherits_template"):
                warnings.append("This app inherits the module from its template: change the template (affects every bound app).")
            if len(existing) + len(rules) > BOT_EXCEPTION_RULE_LIMIT:
                warnings.append(f"exception_list would exceed {BOT_EXCEPTION_RULE_LIMIT} rules.")
            have = {(r.get("match_target"), r.get("ip_range") or r.get("value")) for r in existing}
            dup = [r for r in rules if (r["match_target"], r.get("ip_range") or r.get("value")) in have]
            if dup:
                warnings.append(f"{len(dup)} proposed rule(s) already exist.")
            limit = BOT_URL_LIST_LIMIT.get(module)
            if limit and len(cfg.get("url_list") or []) >= limit:
                warnings.append(f"url_list is full ({limit} entries): use an exception rule instead.")
            if module == "ml_bot_detection" and cfg.get("ip_list"):
                warnings.append(
                    "Source IP List (ip_list) is NOT empty: sample collection is restricted to these IPs and "
                    "they are not exempted. Empty it unless that restriction is intended."
                )
        except (RuntimeError, ValueError) as e:
            out["current_error"] = str(e)
    return out


# --------------------------------------------------------------------------- tools: module configuration


def _scope(ep_id: str | None, template_id: str | None) -> tuple[str, str]:
    if bool(ep_id) == bool(template_id):
        raise ValueError("give exactly one of ep_id or template_id")
    if ep_id:
        return "app", f"/waf/apps/{quote(_check(ep_id, EP_ID_RE, 'ep_id'), safe='')}"
    return "template", f"/waf/template/{quote(_check(template_id, TEMPLATE_ID_RE, 'template_id'), safe='')}"


@mcp.tool(annotations=READ_ONLY)
def get_module_config(module: str, ep_id: str | None = None, template_id: str | None = None) -> dict:
    """Current settings of one WAF module, for an application or a template (read-only).

    module: one of known_attacks, information_leakage, anomaly_detection, cookie_security,
        file_protection, parameter_validation, http_header_security, csrf_protection,
        mitb_protection, request_limits, url_access, ip_protection, known_bots,
        threshold_detection, ml_bot_detection, biometrics_based_detection, bot_deception,
        ddos_prevention, custom_rule, web_socket_security, cors_protection, account_takeover,
        graphql_protection, ml_api_protection, rewriting_requests, global_trust_list_parameter
    ep_id / template_id: exactly one. list_apps gives ep_id and template_id.

    Returns `inherits_template` and `configs`. When an app inherits the module from its
    template, the values shown are the effective ones but must be changed on the template.
    Useful checks: ip_protection (GEO list, allow-only IPs, IP reputation), request_limits
    (header/parameter limits, duplicate parameter check), bot modules (exception_list,
    url_list, challenge), rewriting_requests (x_header = which header carries the client IP).
    """
    if module not in CONFIG_MODULES:
        raise ValueError(f"module must be one of {sorted(CONFIG_MODULES)}")
    scope, base = _scope(ep_id, template_id)
    if scope == "template" and module in APP_ONLY_MODULES:
        raise ValueError(f"{module} has no template-level configuration")
    data = _get(f"{base}/{module}")
    result = data.get("result") if isinstance(data, dict) else None
    result = result if isinstance(result, dict) else {}
    return {
        "scope": scope,
        "id": ep_id or template_id,
        "module": module,
        "inherits_template": result.get("template") if scope == "app" else None,
        "configs": result.get("configs", result),
    }


@mcp.tool(annotations=READ_ONLY)
def get_module_status(ep_id: str | None = None, template_id: str | None = None) -> dict:
    """Which WAF modules are enabled for an application or template (read-only).

    For an application each module also has `inherited`: enable means the settings come from
    the bound template, disable means the app has its own settings.
    """
    scope, base = _scope(ep_id, template_id)
    data = _get(f"{base}/modules")
    mods = data if isinstance(data, list) else (data.get("result") or data)
    out: dict[str, Any] = {"scope": scope, "id": ep_id or template_id, "modules": mods}
    if isinstance(mods, list):
        out["enabled"] = sorted(m.get("id") for m in mods if isinstance(m, dict) and m.get("status") == "enable")
        if scope == "app":
            out["own_settings"] = sorted(m.get("id") for m in mods if isinstance(m, dict) and m.get("inherited") == "disable")
    return out


@mcp.tool(annotations=READ_ONLY)
def list_templates() -> dict:
    """List WAF templates with their id, enabled modules and bound applications (read-only).

    A change on a template affects every application in its `endpoints`. Use the template_id
    with get_module_config / get_module_status.
    """
    data = _get("/waf/template")
    items = data.get("result") if isinstance(data, dict) else data
    out = []
    for t in items or []:
        if not isinstance(t, dict):
            continue
        eps = t.get("endpoints") or []
        out.append({
            "template_id": t.get("template_id"), "name": t.get("name"), "predefine": t.get("predefine"),
            "features": t.get("features"), "app_count": len(eps), "endpoints": eps,
        })
    return {"total": len(out), "templates": out}


# --------------------------------------------------------------------------- tools: normal traffic


def _range_ms(time_range: str) -> tuple[int, int]:
    import time

    tr = _check_time_range(time_range)
    seconds = int(tr[:-1]) * {"m": 60, "h": 3600, "d": 86400}[tr[-1]]
    end = int(time.time() * 1000)
    return end - seconds * 1000, end


@mcp.tool(annotations=READ_ONLY)
def traffic_summary(
    ep_id: str,
    dimension: str,
    time_range: str = "24h",
    top100: bool = False,
    values: list[str] | None = None,
    direction: str = "req",
) -> dict:
    """Normal (all) traffic of an application by IP, User-Agent, URL, method or return code.

    Unlike the attack logs this counts every request, so it answers: which clients and paths
    really use the app, how big is a blocked client compared to the total, which non-browser
    User-Agents need a bot exception, are requests to a path failing (4xx/5xx).

    dimension: ip, agent, url, method or retcode
    time_range: e.g. 1h, 24h, 7d
    top100: False returns the top 5 (summary); True the top 100 (details)
    values: restrict to these exact values (IPs, agents such as "Chrome/104", URL paths,
        methods, return codes such as 404 or 5xx). Implies details.
    direction: for dimension=ip only: req (request bytes) or res (response bytes)
    """
    ep_id = _check(ep_id, EP_ID_RE, "ep_id")
    if dimension not in TRAFFIC_DIMENSIONS:
        raise ValueError(f"dimension must be one of {sorted(TRAFFIC_DIMENSIONS)}")
    start, end = _range_ms(time_range)
    params: dict[str, Any] = {
        "type": "details" if (top100 or values) else "summary",
        "start_time": str(start), "end_time": str(end),
    }
    if dimension == "ip":
        if direction not in ("req", "res"):
            raise ValueError("direction must be req or res")
        params.update({"dir": direction, "page": 1, "size": 100, "sort_by": "count_sum"})
        values = [_check_ip(v) for v in values] if values else values
    if values:
        params["filter"] = json.dumps({TRAFFIC_DIMENSIONS[dimension]: ",".join(str(v) for v in values)})
    data = _get(f"/waf/apps/{quote(ep_id, safe='')}/traffic_summary/{dimension}_statistics", params)
    details = data.get("details") if isinstance(data, dict) else None
    rows = []
    if isinstance(details, dict):
        rows = [{"value": k, **(v if isinstance(v, dict) else {"count": v})} for k, v in details.items()]
        rows.sort(key=lambda r: r.get("count") or 0, reverse=True)
    elif isinstance(details, list):
        rows = details
    return {
        "ep_id": ep_id, "dimension": dimension, "time_range": time_range, "type": params["type"],
        "total_in_rows": sum(r.get("count") or 0 for r in rows if isinstance(r, dict)),
        "rows": rows,
    }


if __name__ == "__main__":
    mcp.run()
