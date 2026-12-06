# ProtocolLens v0.5.0 — Store Listing Copy (Chrome Web Store / Edge Add-ons / Firefox AMO)

## Extension Name
ProtocolLens — Offline HAR Sanitizer & Wire Decoder

## Short Description (129 chars, <= 132 limit)
Zero-upload HAR secret sanitizer, Playwright/pytest/cURL/TS/mock exporter, offline JWT & Protobuf decoder, and OpenAPI inspector.

## Detailed Description
ProtocolLens is a 100% local, zero-dependency engineering side panel for developers, QA engineers, and security auditors who refuse to upload production HAR captures, JWT tokens, or private OpenAPI specs to random third-party websites.

### Core Features (Zero Outbound Network Requests)
- **Deterministic HAR 1.2 Secret & PII Redactor**: Automatically detects and redacts Authorization headers, Cookies, Set-Cookie, X-API-Key, X-CSRF-Token, JWTs, AWS AKIA keys, GitHub tokens, Stripe keys, Bearer tokens, sensitive query/JSON fields, and optional Emails/IPv4. Repeated identical secrets receive the same deterministic placeholder (`<REDACTED_JWT_1>`, `<REDACTED_COOKIE_1>`) so multi-request flows remain correlated with 0 raw credentials leaked.
- **6 Runnable Code & Mock Exporters**: Convert sanitized HAR captures or OpenAPI 3.x / Swagger 2.0 specs directly into:
  1. Sanitized HAR 1.2 (`.har`)
  2. `@playwright/test` TypeScript API specs (`.spec.ts`)
  3. `pytest` + `httpx` Python suites (`.py`)
  4. Bash & Windows PowerShell cURL commands
  5. Typed TypeScript interfaces + native `fetch` client
  6. Zero-dependency standalone `node:http` mock server (`.mjs`)
- **Offline JWT & Protobuf Wire Decoder**: Right-click any selected JWT or Protobuf wire hex/base64 string on any page to decode claims, timestamps (`exp`/`iat`/`nbf`), `alg: none` / empty-signature warnings, varints, 32/64-bit floats, UTF-8 strings, and recursive nested messages without a `.proto` file.
- **OpenAPI 3.x / Swagger 2.0 Inspector**: Inspect endpoints, parameters, schemas, and security schemes offline and export TypeScript SDKs or local mock servers in one click.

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
- `activeTab`: Opens the side panel in the current window when invoked from the toolbar button or context menu.
- `contextMenus`: Adds the right-click "ProtocolLens: Decode JWT / Protobuf Hex" action for highlighted text.
- `storage`: Temporarily passes the right-clicked text from the background script to the side panel via `chrome.storage.local` (cleared immediately upon load).
