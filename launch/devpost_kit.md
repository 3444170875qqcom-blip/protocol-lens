# ProtocolLens v0.5.0 — Devpost / Hackathon Submission Kit

## Tagline
Zero-upload HAR secret sanitizer, runnable API test & mock generator, offline JWT/Protobuf decoder, and AI-safe MCP server.

## Inspiration
Developers routinely capture `.har` files, copy JWT tokens, or inspect raw Protobuf hex payloads during debugging — yet most online converters transmit those payloads to remote servers. Meanwhile, pasting raw HAR traces into AI coding assistants leaks production cookies and API keys into third-party LLM contexts.

## What It Does
- **Scrubs HAR 1.2 files locally** using deterministic correlated placeholders (`<REDACTED_JWT_1>`, `<REDACTED_COOKIE_1>`) across URLs, headers, cookies, query strings, form bodies, and nested JSON, guaranteeing zero raw secret leakage.
- **Generates runnable artifacts** in one click or CLI call: sanitized `.har`, `@playwright/test`, `pytest + httpx`, Bash/PowerShell cURL, typed TypeScript fetch clients, and standalone `node:http` mock servers.
- **Decodes binary & auth protocols offline**: JWT claim/security auditing (`alg: none`, empty signature, `exp`/`nbf`), schema-less Protobuf wire-format decoding (varint, 32/64-bit, UTF-8, nested submessages), `.proto` schema parsing, and OpenAPI 3.x / Swagger 2.0 inspection.
- **Ships an MCP stdio server** so AI agents can call `sanitize_har`, `export_from_har`, `decode_jwt`, and `decode_protobuf_hex` without ever touching unredacted secrets.

## How We Built It
- 100% pure ESM JavaScript (`extension/lib/`) with zero runtime npm dependencies — shared identically across the MV3 Chrome/Edge/Firefox extension, Node CLI, stdio JSON-RPC 2.0 MCP server, and 12 statically bundled offline web tools.
- Custom zero-dependency deflate ZIP packager (`scripts/build_packages.mjs`) emitting both Chrome/Edge and Firefox AMO store bundles.

## Verification
- Automated test suite (`npm test`) covering 3 synthetic HAR flows (Checkout/Webhook, OAuth2 PKCE, GraphQL), OpenAPI 3.0, `.proto` v3, Protobuf wire decoding, JWT security flags, `node --check` validation on generated mock servers, CLI smoke tests, and end-to-end stdio MCP JSON-RPC tests.
