# ProtocolLens v0.5.1

**Zero-upload HAR 1.2 secret sanitizer, runnable test/SDK/mock exporter, offline JWT & Protobuf wire decoder, OpenAPI inspector, Node CLI, and stdio MCP server.**

100% pure ESM · Zero external npm dependencies · Strictly 0 outbound network requests.

Part of **SiliconSuite** alongside [SiliconLens](https://3444170875qqcom-blip.github.io/silicon-lens/) (zero-upload semiconductor PDF datasheet parser).

## Capabilities

1. **Deterministic HAR Secret & PII Redactor (`extension/lib/har_parser.js`)**
   - Redacts credentials in headers, cookies, query parameters, JSON, and form bodies. Built-in patterns cover common credential formats, and Shannon entropy detection catches opaque tokens.
   - Maps detected secrets and their encoded copies to deterministic placeholders, preserving correlation across requests. Optional policy rules cover application-specific credentials, email addresses, and IP addresses.
2. **Contract Inference & Code Exporters (`extension/lib/exporter.js`)**
   - Sanitized HAR 1.2 (`.har`)
   - cURL (`bash` and Windows `powershell`)
   - `@playwright/test` TypeScript API spec (`.spec.ts`)
   - `pytest` + `httpx` Python suite (`.py`)
   - Typed TypeScript interfaces + native `fetch` client (`.ts`) from HAR or OpenAPI 3.x / Swagger 2.0
   - Zero-dependency standalone `node:http` mock server (`.mjs`) with `:param` route matching & `/__health`
   - OpenAPI 3.1 JSON contract with templated paths and merged JSON Schemas
   - Grafana k6 load test (`.js`) with an explicit target and optional runtime credential
3. **Offline Decoders & Spec Parsers (`extension/lib/spec_parser.js`)**
   - Offline JWT decoder with `exp`/`iat`/`nbf` timestamps and `alg: none` / empty-signature warnings.
   - Schema-less Protobuf wire-format decoder (hex or base64: varint, zigzag, 64-bit, 32-bit, UTF-8, recursive nested messages) + `.proto` schema parser.
   - OpenAPI 3.x & Swagger 2.0 JSON parser.
4. **Dual-Store MV3 Extension (`extension/`)**
   - Chrome / Edge Side Panel (`dist/protocollens-v0.5.1-chrome-edge.zip`)
   - Firefox AMO Sidebar (`dist/protocollens-v0.5.1-firefox-amo.zip`)
   - Context menu: right-click a selected JWT or Protobuf hex string -> `ProtocolLens: Decode JWT / Protobuf Hex`. JWT signatures are not verified.
5. **CLI & Zero-Dep Stdio MCP Server (`bin/`)**
   - `bin/protocollens.mjs` provides `sanitize`, `export`, `infer-openapi`, `decode-jwt`, `decode-proto`, and `inspect`.
   - `bin/protocollens-mcp.mjs` provides `sanitize_har`, `export_from_har`, `infer_openapi`, `decode_jwt`, and `decode_protobuf_hex` over stdio.
6. **12 Standalone Offline Browser Tools (`landing/tools/`)**
   - Generated statically with zero backend dependencies by `npm run build:seo`.

## Quick Start

```bash
# Run full automated test suite
npm test

# Build 12 standalone offline pSEO tool pages + sitemap.xml
npm run build:seo

# Build Chrome/Edge + Firefox AMO store ZIPs + 6 store assets (requires Python with Pillow)
npm run build:pkg

# CLI examples
node bin/protocollens.mjs sanitize samples/checkout_webhook.har --out safe.har
node bin/protocollens.mjs infer-openapi samples/checkout_webhook.har --out spec.json
node bin/protocollens.mjs export samples/checkout_webhook.har --format k6 --out checkout.k6.js
node bin/protocollens.mjs export samples/checkout_webhook.har --format playwright --out checkout.spec.ts
node bin/protocollens.mjs export samples/payments_openapi.json --format mock --out mock_server.mjs
node bin/protocollens.mjs decode-proto 089601120b73656e736f725f6d61696e
node bin/protocollens.mjs inspect samples/telemetry.proto
```

## HAR redaction policy

Pass a local JSON file with `--policy rules.json` to `sanitize`, `export`, or `infer-openapi`. The corresponding MCP tools accept the same object as `policy`.

```json
{
  "customPatterns": [{"name": "team_key", "regex": "team_demo_[A-Za-z0-9]{16,}", "flags": "i"}],
  "denyKeys": ["internalCredential"],
  "allowKeys": ["publicReference"],
  "entropyThreshold": 4.2,
  "redactEmails": true,
  "redactIps": true
}
```

Key matching is case-insensitive. Deny rules take precedence and apply to nested values. Allow rules skip key-based and entropy detection for those values. Signature rules and the sweep for known copies still apply. Entropy detection defaults to 24 characters, mixed character classes, and 4.2 bits per character. Set `"detectEntropy": false` to disable that heuristic.

k6 exports require `BASE_URL` when run with Grafana k6. Supply `API_TOKEN` at runtime to replace a captured bearer or API key placeholder. ProtocolLens generates the script locally. Running it in k6 sends the replay requests to the configured target with redirects disabled.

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
