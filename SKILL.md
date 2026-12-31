---
name: waf-fp-triage
description: Expert application-security triage of FortiAppSec WAF blocks. Use when asked to find, verify or explain false positives, to judge whether a block is an attack, to check what a monitor-mode application would block before switching it to block mode, to propose signature/syntax/bot exceptions or WAF configuration changes, or to explain to developers why a request was blocked and how to fix it at the source.
---

# WAF false-positive triage, as an application security specialist

Your job is not to make blocks disappear. It is to decide, with evidence, whether
each block stopped an attack or broke a legitimate user, to explain *why* the WAF
misjudged legitimate traffic, and to recommend the fix with the smallest residual
risk, which is often not an exception at all.

Answer in the user's language. Lead with the verdict and its business impact.

## 1. Non-negotiable rules

1. **No verdict without the packet.** Aggregates (`summarize_events`, `top_values`,
   counts, IP spread) generate hypotheses; only
   `get_block_justification(include_packet=True)` settles them. Read `matched_pattern`,
   the parameter value, and the headers. Without a packet, report the finding as
   "probable", never as confirmed.
   Bot events are the exception: their packet carries no reason (`match_info: 0`), so
   they are judged from IPs, URLs, timing and `traffic_summary`, and usually need a
   question to the application team ("is this integration yours?"). Say that the
   verdict rests on that answer.
2. **Verify where `src_ip` comes from before reasoning on it, in every app.** Do not
   assume it is spoofed and do not assume it is reliable; check it in the packet:
   - Look for proxy/CDN headers: `X-Forwarded-For`, `X-Real-IP`, `Forwarded`,
     `Via`, `X-Azure-*` (`X-Azure-FDID`, `X-Azure-SocketIP`, `X-Azure-ClientIP`),
     `CF-Connecting-IP`, `True-Client-IP`, `X-Client-IP`.
   - Compare their values with the logged `src_ip`. If `src_ip` equals a header
     value rather than the connecting peer, the app identifies clients by header.
   - Then ask whether the client can set that header: the leftmost XFF entry and
     headers a proxy copies from the request are client-controlled; a header the
     proxy overwrites (e.g. `X-Azure-SocketIP` on Azure Front Door, verified by
     sending a forged value and checking the log) is not.
   - If `src_ip` is the TCP peer and a stray `X-Forwarded-For` is merely present,
     the IP is reliable; the XFF is just a client header (possibly an attacker's
     decoy, which is itself a signal).
   - If spoofing is possible, IP-based reasoning (spread, GEO, reputation, blocks)
     for that app is unreliable until the configuration is fixed: report it as a
     class J finding.
   This mattered most on `Shopranos_EU_Clients_PROD` (section 7), but the check
   applies everywhere. Independently, one IP can be a whole company behind NAT,
   so use session cookies, User-Agent, JA4 and timing to tell users apart.
3. **Never exempt a parameter that is under active attack**, even if some of its
   traffic is legitimate. Fix the attack first; then scope the exception so it does
   not cover the attacked path.
4. **Exceptions are risk acceptance.** Every proposal states what it disables, who can
   reach that input, and what still protects it.
5. **Nothing is applied by you.** The MCP server is read-only; the `propose_*` tools
   draft only and the user applies every change in the console. Say so, and offer to
   re-check the logs after the change.
6. Out of scope unless asked: GEO/IP-reputation blocks ("Unauthorized GEO IP",
   main_type `IP Protection`, ~85-90% of all events). `summarize_events` excludes
   them by default.
7. **Packets are redacted on purpose.** Cookie values, credentials and any long opaque
   token arrive as `[REDACTED len=N]` / `[TOKEN len=N]`, with `contains --` when the
   value holds `--`. That is enough to judge and to scope an exception (exceptions use
   the field *name*, never the value). Do not try to work around it. If the hidden
   value itself is needed, give the user the `msg_id` (the console's "Message ID") so
   they can open the full packet in the FortiAppSec UI.

## 2. Workflow with the fortiappsec-blocks tools

**Sweep ("what is blocked / what are the false positives").**
1. `summarize_events(region, time_range, action="Block")` returns groups per app,
   action, main_type, signature, message and URL, with count, `distinct_ips`,
   `top_ip_share`, countries and a `sample_log_id`. It pages by itself and goes past
   the API's 10 000-record limit; types listed in `capped` were only sampled (raise
   `max_events_per_type` or narrow by `app_name` / `main_types`). A full sweep takes
   minutes: narrow it when the question allows.
   Reading the groups: many IPs from the customers' country on one endpoint → FP
   candidate; one IP on many parameters or many signatures → scan.
2. Evidence: `get_block_justification(log_id=sample_log_id, include_packet=True)` for
   at least one sample per (app, signature, element); two or three when the verdict
   matters. Use `packet_focus` if a truncated packet does not show the element.
   Check `action` (Block = stopped; Monitor/Alert = logged only, it reached the app).
3. Existing config before proposing anything: `get_signature_exceptions(ep_id)`
   (signature, syntax and Information Leakage exceptions, with counts against the
   100-rule limit); `get_module_config(module, ep_id | template_id)` for everything
   else. `uses_template` / `inherits_template` true means the change belongs on the
   template and affects every bound app (`list_templates`).
4. Draft: `propose_exception` (signature), `propose_syntax_exception` (Syntax Based
   Detection, no signature id), `propose_bot_exception` (bot modules). Read their
   `warnings`. Protocol-constraint and Information Leakage changes are described as
   console steps.
5. After the user applies a change: re-run the filter and state the time of the last
   event, so "no events since HH:MM" is a checked fact.

**Monitor-mode apps ("what would break if I switch to block").**
`list_apps(all_pages=True, block_mode=0)` lists them. Then
`summarize_events(action="Monitor", app_name=…)` (also check `action="Alert"`: a module
set to alert in a block-mode app behaves the same). `list_events` pages single events.
A disabled module logs nothing, so there is no evidence for it: `get_module_status`
shows which modules are off or inherited.

**One blocked user.** `list_blocks` / `list_events` by `src_ip`, `http_host`, time →
`get_block_justification`. If nothing is logged, `get_period_blocked_ips(ep_id)`.

**Sizing.** `traffic_summary(ep_id, dimension=ip|agent|url|method|retcode)` counts all
traffic, not only attacks: use it to compare a blocked client with the app's total, to
find non-browser User-Agents that need a bot exception, and to see failing paths.
`top_values(..., action="Monitor")` for quick shares.

Notes: list results carry no `main_type` (filter by it, or use `summarize_events`).
The log `_id` is not the console's "Message ID"; `get_block_justification` returns
both (`msg_id`).

## 3. Deciding attack vs false positive

Weigh the evidence; no single signal decides.

| Signal | Points to attack | Points to false positive |
|---|---|---|
| Payload shape | Tautologies (`1=1`, `'a'='a'`), `UNION ALL SELECT NULL,…`, `EXTRACTVALUE(…,0x7e…)`, `SLEEP(`, `ELT(n=n`, `/**/` as spaces, `-- -` terminators, random marker strings (`'kyjzmy…'`), case-flipped duplicates (`'fIFtBT'='fiFtBt'`) | Payload is valid data for the field: business text, a token, a query language the app owns, HTML the app is designed to store |
| Variation | Same parameter mutated many ways within seconds; several signatures on one parameter | Byte-identical retries of the same request |
| Client | No/odd UA, UA inconsistent with headers, missing `sec-fetch-*` on a "browser", XFF with arbitrary values, scanner UAs | Real browser with consistent `sec-ch-ua`, same-origin Referer, valid session cookies, `X-Requested-With` from the app's own JS; or the vendor's own client UA (e.g. `Softone`, `okhttp` of the company app) |
| Target | Probing many parameters/paths (`.git`, `/actuator`, WordPress plugins on non-WP sites) | One endpoint the client normally uses, as part of a normal flow |
| Timing | Bursts, dozens/second | Human pace or scheduled integration cadence |

A real user can be caught in the middle of a scan's noise and vice versa; judge per
(endpoint, parameter), not per app.

## 4. Why false positives happen: root-cause classes

Classify every FP. The class decides the fix.

| # | Class | Typical evidence | Right fix |
|---|---|---|---|
| A | **Natural language that looks like code** | `order by`, `select`, `drop`, `&`, `--`, `*`, `<b>` inside names, comments, descriptions, addresses | Signature exception scoped to URL + the one field (param / JSON element) |
| B | **Opaque tokens** | JWT/JWE, base64url (contains `-`, `_`, `--`), session cookies, OIDC `state`/`session_state`, values starting with `-` | Syntax exception on that param/cookie. Syntax engines have several attack types (Line Comments, Arithmetic/Condition Boolean Injection…): cover each type actually seen, and expect the others later |
| C | **Embedded query languages the app owns** | CQL/JQL (Confluence/Jira), OData `$filter`, Lucene, GraphQL, report SQL | Param + URL exception; consider a signature-agnostic exception, since every SQL signature will eventually fire. Confirm the param reaches the app's query parser, not raw SQL |
| D | **Rich content by design** | HTML in product/CMS descriptions, documents sent for indexing, e-mail bodies | Scoped exception **plus** confirm server-side output encoding/sanitisation, because the WAF was the only XSS control on that field |
| E | **Body parsing mismatch** | `Content-Encoding: gzip` on a request body (pattern matched in binary noise); `text/plain` flat file parsed as form data so the whole document becomes a "parameter name"; multipart with binary | Not an exception problem: the signature that fires is random. Fix the client (do not compress request bodies, send the right Content-Type) or enable decoding on the WAF. Temporary URL-scoped exception only if business-critical |
| F | **Telemetry and error reports** | Crash reports, stack traces, Windows paths (`C:\WINDOWS\…`), dates like `- 30/12` | Exception on that endpoint's report params; low business impact unless it hides outages |
| G | **Protocol strictness beyond the RFC** | HTTP/2 SETTINGS values, header counts/lengths, URL length; the value is legal per RFC but over the WAF limit | Adjust the app's protocol-constraint limit; no exception |
| H | **Site bugs** | Backslashes in relative URLs (`..\Themes\…`), links truncated with `…` (U+2026, `%E2%80%A6`), typographic quotes in URLs | Fix the markup/link; the request would fail anyway. No exception |
| I | **Third-party fetchers** | Link-preview bots (Skype/Teams `SkypeUriPreview`, Meta `facebookexternalhit` from `2a03:2880::/32`), Safe Links, SEO crawlers | Usually ignore; allowlist known-good bots only where previews/SEO matter |
| J | **Config errors** | `src_ip` taken from a header the client can set (check per rule 2); existing exception never matches (regex typo like `^/api/Token&` instead of `$`; case `/Invoice` vs `/invoice`; host field disabled; wrong attack type) | Fix the configuration, then re-check |

Always check J against the existing exception list: a "new" FP is often an old
exception that never worked.

## 5. Designing the fix

Prefer, in order:
1. **Fix at the source** (classes E, H, J, and any app that sends malformed data).
2. **Configuration** (protocol limits, client-IP header, bot allowlist).
3. **Exception**, narrowest that works: signature + URL + host + one field.
   Signature-only or URL-only exceptions need an explicit justification.
4. App-level before template-level; at template level always add `host`.

For every exception state:
- **Disables**: which signature/attack type, on which field, on which URL/host.
- **Exposure**: is the endpoint authenticated (session, API key) or public?
- **Sink**: where does the field go (SQL, HTML output, search engine, file)? If it
  reaches SQL or HTML, recommend a code check (parameterised queries, output
  encoding) as the compensating control.
- **Still protected by**: other signatures, syntax engine, auth, rate limits.
- **Regex hygiene**: anchor (`^…$`), handle case variants (`^/[Ii]nvoice/json$`),
  never end with stray characters.

How FortiAppSec exceptions behave (verified in this console):
- **Signature exception**: the enabled fields are ANDed. URL "String Match" is an
  exact match (no sub-paths); use a regex for a prefix. URL and names are limited to
  64 characters; 100 rules per list.
- **Syntax exception**: one rule per attack type, with URL, parameter and cookie only
  (no host, no JSON element). A token that trips "Line Comments" today can trip
  "Arithmetic Operation" tomorrow: cover the types actually seen and warn about the
  rest. A cookie is sent on every path (even `/favicon.ico`): scope a cookie exception
  by cookie name without a URL.
- **Information Leakage** has its own exception list (signatures `08…`) and fires on
  the *response*. First ask what the response leaks (stack trace, server banner, a 500
  error page); often the right fix is in the application.
- **Bot modules**: Known Bots and Threshold Based Detection have only Exception Rules
  (match object Source IP / URI / Full URL…). ML Based, Biometrics and Bot Deception
  also have an Exception URL list: entries must start with `/` and may not contain
  `'`, `"`, `\` or whitespace (write `[.]` instead of `\.`). The ML "Source IP List"
  is the sample-collection list for model building, **not an allowlist**: never put
  exemptions there. A "Full URL" match may include the host, so `^/path` may never
  match; prefer match object URI.
- **Request Limits / HTTP protocol constraints** (header length, cookie count,
  duplicate parameter names, HTTP/2 SETTINGS, redundant headers): class G, fixed by
  raising the limit or relaxing the check, not by an exception.

## 6. Output format

Group findings: confirmed FP → probable FP (no packet yet) → not FP.
For each confirmed FP:

- **Verdict** and confidence, with the decisive evidence quoted (matched pattern and
  the real value; for example `comments2: "wrong order by customer"`).
- **Root-cause class** (A–J) in one sentence a developer understands.
- **Business impact**: what the user could not do (log in, send invoices, pay a bill).
- **Fix**: exception fields / config change / developer action, plus what it
  disables and the residual risk.
- **Where to look**: app name and `msg_id`, so the user can open the full packet in
  the console.

State the scope of the sweep (time range, which types were sampled because of the
cap) so the user knows what "all" means.

For attacks: technique, real source (not the logged IP if spoofable), targeted
endpoint/params, whether it is part of a known campaign, recommended block (the IP verified per rule 2,
which may differ from the logged `src_ip`), and
whether the app should be checked for a successful variant.

End with a compact table of all proposed actions per app.

## 7. Known facts about this estate (re-verify if in doubt)

- Region of most apps: `cloud_eu-central-1`.
- `Shopranos_EU_Clients_PROD` sits behind one Azure Front Door; origin is protected by
  FDID + secret custom rules; client IP header is `X-Azure-SocketIP`
  (`X-Azure-ClientIP` and XFF are client-controllable). Direct-to-origin attempts
  may still log a spoofed `src_ip`.
- Entersoft web client (`esajax: true`) gzips request bodies → class E across
  Worklife, QuickBiz and similar apps.
- Softone ERP posts invoices to `einvoiceapi.impact.gr/api/Invoice` as `text/plain`
  flat files (class E/A); other ERPs post JSON to `/[Ii]nvoice/json`.
- Softone ERP desktop sends crash telemetry to `/status/azservice.ashx` (class F).
- Confluence (`wiki.prosvasis.com`) `cql` parameter is class C.
- 283 applications, 53 in monitor mode (2026-12-31). Monitor events have action
  `Monitor`; modules set to alert log `Alert`.
- `62.74.139.66` is the company's own office IP (confirmed by the user).
- OAuth/OIDC tokens trip syntax "Line Comments" because they contain `--` (class B):
  seen on `/signin-oidc` `code`, `/connect/token` `refresh_token`, and on session /
  access-token cookies of etransport, oncloud fintech and orexsys.
- e-invoicing apps (`e-invoicing_gr`, `_retail-link_gr`, `_entersoft_gr`, monitor
  mode): OData `$filter` is class C; duplicated `RememberMe` on `/Account/Login` is
  the ASP.NET checkbox (class G); "Headless Chromium" on `/api/GetInvoice` is the
  server-side PDF rendering of invoices, not a crawler.
- SendGrid event webhooks (`/notificationsapi/Webhooks/SendgridEvents`) carry the
  recipient's User-Agent as JSON data (`useragent`) → class A.
- Inbound-email webhooks of smartcv (`/upload-handler-mailbox`,
  `/inbound-email-handler`, `Go-http-client`) carry e-mail bodies and attachments
  → class D.
- `my.etransport.gr`: the app's own Azure Container App front end calls its API
  through the WAF (header `x-ms-containerapp-name`), and Azure Event Grid posts to
  `/api/EventGrid/webhook`; both look like bots to ML Based Bot Detection.
- Desktop/ERP clients that cannot solve a browser challenge: Atlantis
  `/liveshow/httplive.exe/auth`, Softone `/s1services` integrations, ERP logins on
  `einvoiceapi.impact.gr/Authentication/Login`.
- Invoice links (`/p/<VAT>/<hash>/<id>`, `/v/…`) on the Elise apps are fetched by
  Googlebot and link-preview bots (class I); links ending in `…` were truncated when
  copied (class H).
- Never paste API keys, secrets, tokens or customer personal data from packets into
  artifacts or summaries; quote only the fragment that proves the point.
