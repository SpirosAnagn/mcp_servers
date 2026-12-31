# FortiAppSec Cloud – Blocks triage (read-only) MCP server

Helps a WAF engineer answer "why was I blocked?" and "is this a false positive?" quickly.
Issues **only GET requests** to an allowlist of read endpoints on `https://api.appsec.fortinet.com/v2`;
no tool changes WAF configuration. Every tool is annotated `readOnlyHint`.

## Tools

| Tool | Purpose |
|---|---|
| `list_storage_regions` | Regions that hold attack logs |
| `list_blocks` | Block events, filterable by host/URL/src IP/signature/time range, with NOT filters. Compact fields. |
| `list_events` | Same as `list_blocks` for any action: `Monitor` (default, what a monitor-mode app would have blocked), `Block`, `Alert`, `Erase` or `any`. |
| `summarize_events` | False-positive sweep: pages through the logs server-side, one `main_type` at a time, and returns groups (app, action, type, signature, message, URL) with count, distinct IPs, share of the busiest IP, countries, first/last time and a sample `_id`. Continues past the API's 10 000-record limit with older time windows. |
| `get_block_justification` | Full reason for one event, blocked or monitored (msg, main/sub type, signature, CVE, OWASP). `include_packet=True` returns the packet with credentials masked and size capped, plus `matched_pattern` (the text the WAF matched) and, when the packet is truncated, `match_excerpts` around the matched element. |
| `get_signature_trigger` | Which parameter / cookie / URL matched the signature (cloud logs only). The key false-positive check. |
| `describe_signature` | Signature description, category, sensitivity, CVE |
| `top_values` | Most frequent values of a log field (signature_id, http_url, src_ip, ...) under filters. Cheap overview. `action` counts only Monitor / Block / Alert / Erase events, or `any`. |
| `list_incidents` / `get_incident` | Threat Analytics incidents (already grouped attacks, with `false_positive` flag, blocked %, top IPs/URLs) |
| `list_apps` | Map hostname/app to `ep_id`. `all_pages=True` follows the cursor and returns every application; `block_mode=0` keeps only monitor-mode apps. |
| `get_period_blocked_ips` | IPs period-blocked by DDoS/rate limit/bot rules for an app. Check when no attack log matches. |
| `get_signature_exceptions` | Existing signature and syntax exceptions, Known Attacks settings, Information Leakage exceptions and rule counts (limit 100 per list) for an app |
| `propose_exception` | Drafts a narrowly scoped signature exception (URL + parameter) as the PUT body a human would send, with warnings for the 64-char value limit, list limit and template inheritance. **Nothing is sent.** |
| `propose_syntax_exception` | Drafts a Syntax Based Detection exception (attack type + URL + parameter/cookie) from an event. **Nothing is sent.** |
| `propose_bot_exception` | Drafts Bot Mitigation exception rules (source IP / URI) for a bot module, validates URL-list patterns and limits, warns when the ML Source IP List is not empty. **Nothing is sent.** |
| `list_templates` | Templates with id, enabled modules and bound applications |
| `get_module_status` | Which modules are enabled for an app or template, and which an app inherits |
| `get_module_config` | Settings of one module (IP protection, request limits, bot modules, ...) for an app or template |
| `traffic_summary` | All traffic of an app by IP, User-Agent, URL, method or return code (top 5 or top 100) |

Typical flow: `list_blocks` → `get_block_justification` → `get_signature_trigger` / `describe_signature`
→ `top_values(key=src_ip, signature_id=…)` (one client or many?) → `get_signature_exceptions` → `propose_exception`.

False-positive sweep: `summarize_events` → `get_block_justification(sample_log_id, include_packet=True)` per group
→ `get_signature_exceptions` → `propose_exception` / `propose_syntax_exception` / `propose_bot_exception`.
For monitor-mode apps: `list_apps(all_pages=True, block_mode=0)` → `summarize_events(action="Monitor", app_name=…)`.

Pagination: `/waf/apps` is cursor-paged (`next_cursor`, 30 per page). The attack-log endpoint has no cursor;
it is `page`/`size` only and refuses anything beyond the first 10 000 records of a filter.

## Tests
`python -m unittest discover -s tests -v` — offline (HTTP is mocked, no API key needed). Covers the allowlist
(secret-bearing and state-changing endpoints are refused, no wildcard), credential redaction for dict, JSON-string
and plain-text packets including the excerpts, and both pagination schemes.

## Setup
1. Python 3.11+ and `pip install -r requirements.txt` (uses `mcp` 2.x).
2. Create an API key in FortiAppSec Cloud (use the most restricted / read-only role available).
3. Copy `.env.example` to `.env` and put your API key in `.env`. The server loads this file from its own folder; existing process environment variables take precedence.
4. Add the server to your MCP client config. Do not put the API key in this config:

```json
{
  "mcpServers": {
    "fortiappsec-blocks": {
      "type": "stdio",
      "command": "<path-to-venv>\\Scripts\\python.exe",
      "args": ["<path-to-repo>\\server.py"]
    }
  }
}
```

For Copilot, this goes in `%USERPROFILE%\.copilot\mcp-config.json`. Restart the MCP server after changing the config or `.env`.

`.env` is plaintext on disk. It is excluded from version control by `.gitignore`, but keep it out of cloud-synced/shared folders and restrict access to your Windows account. For stronger protection, use a Windows secret store and provide the key through the server process environment instead.

## Security model
- `_get()` is the single HTTP path: GET only, `https://` only, redirects not followed, path must match `ALLOWED_PATHS`.
- All user-supplied path/filter values are validated (region enum, id regexes, IP parsing, ISO timestamps, time_range) and URL-encoded.
- Packet data is redacted (`Authorization`, `Cookie`, API-key and password fields, all cookie values, bearer/basic tokens, JWTs, secrets in query strings) and capped at 4000 chars before it reaches the model. Names are kept; other user-submitted data is not masked.
- Module configuration is readable only for the modules named in `CONFIG_MODULES`. A GET is not automatically safe: endpoints that return secrets (`api_gateway`, `mobile_api_protection`, connectors, log export, general settings, IdPs, users) or change state (`/gslb/dnssec/regenerate`, report run, logout) are deliberately left out. Never replace the list with a wildcard.
- Write endpoints (add exception, mark incident false positive, release IP) exist in the FortiAppSec API but are deliberately not exposed.
