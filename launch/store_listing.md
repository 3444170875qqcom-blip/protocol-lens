# ProtocolLens v0.5.1 — Store Listing Copy (Chrome Web Store / Edge Add-ons / Firefox AMO)

## Extension Name
ProtocolLens — Offline HAR Sanitizer & Wire Decoder

## Short Description (129 chars, <= 132 limit)
Zero-upload HAR secret sanitizer, Playwright/pytest/cURL/TS/mock exporter, offline JWT & Protobuf decoder, and OpenAPI inspector.

## Detailed Description
ProtocolLens is a 100% local, zero-dependency engineering side panel for developers, QA engineers, and security auditors who refuse to upload production HAR captures, JWT tokens, or private OpenAPI specs to random third-party websites.

### Core Features (Zero Outbound Network Requests)
- **Rule-based HAR redaction**: Rules cover common authorization headers, cookies, API keys, JWTs, OAuth authorization codes in redirects and token exchanges, signatures, session IDs, OTPs, and sensitive query, JSON and form fields. Email and IPv4 rules are optional. Repeated detected values share a placeholder. Rules can miss credentials. Manually review every export before saving, sharing or running it.
- **HAR exports**: Convert a redacted HAR capture into:
  1. Sanitized HAR 1.2 (`.har`)
  2. `@playwright/test` TypeScript API specs (`.spec.ts`)
  3. `pytest` + `httpx` Python suites (`.py`)
  4. Bash & Windows PowerShell cURL commands
  5. Typed TypeScript interfaces + native `fetch` client
  6. Zero-dependency standalone `node:http` mock server (`.mjs`)
- **Offline JWT & Protobuf Wire Decoder**: Right-click any selected JWT or Protobuf wire hex/base64 string on any page to decode claims, timestamps (`exp`/`iat`/`nbf`), `alg: none` / empty-signature warnings, varints, 32/64-bit floats, UTF-8 strings, and recursive nested messages without a `.proto` file.
- **OpenAPI 3.x / Swagger 2.0 JSON**: The panel lists method, path and operationId. OpenAPI exports support only the TypeScript fetch client and local Node.js mock server. The HAR redactor does not sanitize specifications.
- JWTs are decoded locally; signatures are not verified. Generated replay scripts can send requests when you run them.

## Category
Developer Tools

## Privacy Policy URL
https://3444170875qqcom-blip.github.io/protocol-lens/privacy.html

## Homepage / Support URL
https://3444170875qqcom-blip.github.io/protocol-lens/

## Single-Purpose Statement (Chrome Web Store Review)
ProtocolLens provides a local-only browser side panel to sanitize HAR 1.2 files, decode JWT/Protobuf wire data, inspect OpenAPI JSON specs, and export sanitized API tests and mock servers without making any network requests.

## Permission Justifications
- `sidePanel` / `sidebar_action`: Renders the ProtocolLens engineering side panel alongside the active tab.
- `contextMenus`: Adds the right-click "ProtocolLens: Decode JWT / Protobuf Hex" action for highlighted text.
- `storage`: Uses in-memory `chrome.storage.session` for the selected text in the requesting window. The handoff expires after 60 seconds and is removed immediately on consumption.
