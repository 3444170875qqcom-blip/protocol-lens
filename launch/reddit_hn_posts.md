# ProtocolLens v0.5.0 — Show HN & Reddit Launch Posts

## Show HN
**Title**: Show HN: ProtocolLens – Zero-upload HAR secret sanitizer, Playwright/mock exporter, offline Protobuf/JWT decoder

**Body**:
I kept seeing engineers paste DevTools `.har` files into random online HAR-to-cURL converters or Jira tickets — accidentally leaking live `Cookie`, `Authorization: Bearer`, `X-API-Key`, and `client_secret` values.

So I built **ProtocolLens v0.5.0**, a zero-dependency pure-ESM toolkit that runs 100% offline as:
1. A Chrome/Edge/Firefox side panel extension (strictly 0 outbound network requests)
2. 12 standalone static browser tools (works even via GitHub Pages or `file://`)
3. A Node CLI (`bin/protocollens.mjs`)
4. A stdio JSON-RPC 2.0 MCP server (`bin/protocollens-mcp.mjs`) so AI coding agents inspect sanitized traffic instead of raw production secrets.

Key design choices:
- **Deterministic placeholder correlation**: Instead of blind `***`, repeated tokens map to the same placeholder (`<REDACTED_JWT_1>`, `<REDACTED_COOKIE_1>`) across headers, cookies, URL query strings, and JSON bodies, followed by a second-pass raw-secret sweep.
- **Instant runnable outputs**: Sanitized HAR -> `@playwright/test`, `pytest+httpx`, bash/PowerShell cURL, typed TS fetch client, or a zero-dependency `node:http` mock server (verified with `node --check`).
- **Offline wire decoding**: Right-click any JWT (flags `alg: none` & empty sigs) or raw Protobuf wire hex/base64 (varints, zigzag, 32/64-bit floats, recursive nested submessages) without needing `.proto` files.

Live offline tools: https://3444170875qqcom-blip.github.io/protocol-lens/
MIT repo: https://github.com/3444170875qqcom-blip/protocol-lens

Would love feedback on additional secret patterns or export targets (k6? Bruno? OpenAPI inference from HAR?).

---

## r/webdev & r/netsec / r/QualityAssurance
**Title**: I built an open-source, 100% offline HAR secret sanitizer + Playwright/pytest/Node mock generator (+ JWT/Protobuf hex decoder)

**Body**:
Every time a QA or backend engineer exports a DevTools `.har` file to share a bug report or feed into an LLM, there's a real risk of leaking session cookies, JWTs, Stripe/AWS/GitHub keys, or OAuth refresh tokens.

ProtocolLens v0.5.0 runs entirely locally (0 npm dependencies, 0 network calls):
- Deterministically replaces secrets with correlated placeholders (`<REDACTED_JWT_1>`, `<REDACTED_STRIPE_KEY_1>`) so multi-step OAuth2/checkout flows still make sense.
- Exports directly to `@playwright/test`, `pytest + httpx`, bash/PowerShell cURL, TypeScript clients, or a standalone `node:http` mock server.
- Includes an offline JWT auditor (`alg: none` warnings), schema-less Protobuf wire hex/base64 decoder, OpenAPI 3.x inspector, CLI, and stdio MCP server.

MIT licensed, Chrome/Edge/Firefox packages + 12 static browser tools included:
https://github.com/3444170875qqcom-blip/protocol-lens
