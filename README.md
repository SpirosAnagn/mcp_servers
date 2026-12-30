# FortiAppSec Cloud – Blocks triage (read-only) MCP server

Helps a WAF engineer answer "why was I blocked?" and "is this a false positive?" quickly.
Issues **only GET requests** to an allowlist of read endpoints on `https://api.appsec.fortinet.com/v2`;
no tool changes WAF configuration. Every tool is annotated `readOnlyHint`.

## Tools

| Tool | Purpose |
|---|---|
| `list_storage_regions` | Regions that hold attack logs |
| `list_blocks` | Block events, filterable by host/URL/src IP/signature/time range, with NOT filters. Compact fields. |
| `get_block_justification` | Full reason for one block (msg, main/sub type, signature, CVE, OWASP). `include_packet=True` returns the packet with credentials masked and size capped. |
| `get_signature_trigger` | Which parameter / cookie / URL matched the signature (cloud logs only). The key false-positive check. |
| `describe_signature` | Signature description, category, sensitivity, CVE |
| `top_values` | Top 5 values of a log field (signature_id, http_url, src_ip, ...) under filters. Cheap overview. |
| `list_incidents` / `get_incident` | Threat Analytics incidents (already grouped attacks, with `false_positive` flag, blocked %, top IPs/URLs) |
| `list_apps` | Map hostname/app to `ep_id` |
| `get_period_blocked_ips` | IPs period-blocked by DDoS/rate limit/bot rules for an app. Check when no attack log matches. |
| `get_signature_exceptions` | Existing signature exceptions and Known Attacks settings for an app |
| `propose_exception` | Drafts a narrowly scoped signature exception (URL + parameter) as the PUT body a human would send. **Nothing is sent.** |

Typical flow: `list_blocks` → `get_block_justification` → `get_signature_trigger` / `describe_signature`
→ `top_values(key=src_ip, signature_id=…)` (one client or many?) → `get_signature_exceptions` → `propose_exception`.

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
- Packet data is redacted (`Authorization`, `Cookie`, API-key and password fields) and capped at 4000 chars before it reaches the model.
- Write endpoints (add exception, mark incident false positive, release IP) exist in the FortiAppSec API but are deliberately not exposed.
