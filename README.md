# ProtocolLens v0.5.0

**Zero-upload HAR 1.2 secret sanitizer, runnable test/SDK/mock exporter, offline JWT & Protobuf wire decoder, OpenAPI inspector, Node CLI, and stdio MCP server.**

100% pure ESM · Zero external npm dependencies · Strictly 0 outbound network requests.

Part of **SiliconSuite** alongside [SiliconLens](https://3444170875qqcom-blip.github.io/silicon-lens/) (zero-upload semiconductor PDF datasheet parser).

## Capabilities

1. **Deterministic HAR Secret & PII Redactor (`extension/lib/har_parser.js`)**
   - Scans & redacts `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token`, JWTs, AWS `AKIA*` keys, GitHub tokens (`ghp_`, `gho_`, `github_pat_`), Stripe keys (`sk_live_`, `sk_test_`), Bearer tokens, sensitive query/JSON fields (`password`, `secret`, `token`, `api_key`, `access_token`, `refresh_token`, `client_secret`, `session_id`), and optional Emails/IPv4.
   - Maps repeated secrets to identical deterministic placeholders (`<REDACTED_JWT_1>`, `<REDACTED_COOKIE_1>`, etc.) so multi-request flows remain correlated with 0 raw secrets leaked.
2. **6 Runnable Code & Mock Exporters (`extension/lib/exporter.js`)**
   - Sanitized HAR 1.2 (`.har`)
   - cURL (`bash` and Windows `powershell`)
   - `@playwright/test` TypeScript API spec (`.spec.ts`)
   - `pytest` + `httpx` Python suite (`.py`)
   - Typed TypeScript interfaces + native `fetch` client (`.ts`) from HAR or OpenAPI 3.x / Swagger 2.0
   - Zero-dependency standalone `node:http` mock server (`.mjs`) with `:param` route matching & `/__health`
3. **Offline Decoders & Spec Parsers (`extension/lib/spec_parser.js`)**
   - Offline JWT decoder with `exp`/`iat`/`nbf` timestamps and `alg: none` / empty-signature warnings.
   - Schema-less Protobuf wire-format decoder (hex or base64: varint, zigzag, 64-bit, 32-bit, UTF-8, recursive nested messages) + `.proto` schema parser.
   - OpenAPI 3.x & Swagger 2.0 JSON parser.
4. **Dual-Store MV3 Extension (`extension/`)**
   - Chrome / Edge Side Panel (`dist/protocollens-v0.5.0-chrome-edge.zip`)
   - Firefox AMO Sidebar (`dist/protocollens-v0.5.0-firefox-amo.zip`)
   - Context menu: right-click any JWT or Protobuf hex string -> `ProtocolLens: Decode JWT / Protobuf Hex "%s"`.
5. **CLI & Zero-Dep Stdio MCP Server (`bin/`)**
   - `bin/protocollens.mjs`: `sanitize`, `export`, `decode-jwt`, `decode-proto`, `inspect`
   - `bin/protocollens-mcp.mjs`: JSON-RPC 2.0 MCP tools `sanitize_har`, `export_from_har`, `decode_jwt`, `decode_protobuf_hex`
6. **12 Standalone Offline Browser Tools (`landing/tools/`)**
   - Generated statically with zero backend dependencies by `npm run build:seo`.

## Quick Start

```bash
# Run full automated test suite
npm test

# Build 12 standalone offline pSEO tool pages + sitemap.xml
npm run build:seo

# Build Chrome/Edge + Firefox AMO store ZIPs + 6 store screenshots
npm run build:pkg

# CLI examples
node bin/protocollens.mjs sanitize samples/checkout_webhook.har --out safe.har
node bin/protocollens.mjs export samples/checkout_webhook.har --format playwright --out checkout.spec.ts
node bin/protocollens.mjs export samples/payments_openapi.json --format mock --out mock_server.mjs
node bin/protocollens.mjs decode-proto 089601120b73656e736f725f6d61696e
node bin/protocollens.mjs inspect samples/telemetry.proto
```

## MCP Configuration

```json
{
  "mcpServers": {
    "protocollens": {
      "command": "node",
      "args": ["bin/protocollens-mcp.mjs"]
    }
  }
}
```

## License

MIT © 2026 Zhiqiang Li
