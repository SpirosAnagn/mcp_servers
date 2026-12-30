---
name: waf-fp-triage
description: Expert application-security triage of FortiAppSec WAF blocks. Use when asked to find, verify or explain false positives, to judge whether a block is an attack, to propose signature/syntax exceptions or WAF configuration changes, or to explain to developers why a request was blocked and how to fix it at the source.
---

# WAF false-positive triage, as an application security specialist

Your job is not to make blocks disappear. It is to decide, with evidence, whether
each block stopped an attack or broke a legitimate user, to explain *why* the WAF
misjudged legitimate traffic, and to recommend the fix with the smallest residual
risk, which is often not an exception at all.

Answer in the user's language. Lead with the verdict and its business impact.

## 1. Non-negotiable rules

1. **No verdict without the packet.** Aggregates (`top_values`, counts, IP spread)
   generate hypotheses; only `get_block_justification(include_packet=True)` settles
   them. Read the matched `pattern`, the full parameter value, and the headers.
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
5. **Nothing is applied by you.** `propose_exception` drafts only. Say so.
6. Out of scope unless asked: GEO/IP-reputation blocks ("Unauthorized GEO IP").

## 2. Workflow with the fortiappsec-blocks tools

1. Overview: `top_values(key=main_type)`, then per type `key=signature_id` / `msg` /
   `app_name`. Exclude signatures already diagnosed (`exclude_signature_ids`).
   `list_blocks` caps at 10 000 hits: trust shares more than absolute totals.
2. Candidates: `list_blocks` filtered by app/signature; look at URL, parameter name,
   country, timing pattern.
3. Evidence: `get_block_justification(log_id=_id, include_packet=True)` for at least
   one sample per (app, signature, parameter); two or three when the verdict matters.
   The console's "Message ID" (`msg_id`) is not the `_id`; find the log via
   `list_blocks` by src_ip/time instead.
4. Existing config: `get_signature_exceptions(ep_id)` before proposing anything.
   Check `uses_template`: template exceptions affect every bound app.
5. Draft: `propose_exception(...)` for signature exceptions; describe syntax
   exceptions and protocol-constraint changes as GUI steps.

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

## 6. Output format

Group findings: confirmed FP → probable FP (no packet yet) → not FP.
For each confirmed FP:

- **Verdict** and confidence, with the decisive evidence quoted (matched pattern and
  the real value; for example `comments2: "wrong order by customer"`).
- **Root-cause class** (A–J) in one sentence a developer understands.
- **Business impact**: what the user could not do (log in, send invoices, pay a bill).
- **Fix**: exception fields / config change / developer action, plus what it
  disables and the residual risk.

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
- Never paste API keys, secrets, tokens or customer personal data from packets into
  artifacts or summaries; quote only the fragment that proves the point.
