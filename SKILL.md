---
name: protocollens
description: CLI-first local privacy gateway for AI debugging: sanitize .har files directly on disk into compact zero-secret AI debug bundles (so raw cookies/JWTs/OAuth codes never enter LLM context), infer OpenAPI 3.1, export Playwright/pytest/k6/TS/Mock, and decode JWT/Protobuf offline. Zero persistent MCP overhead; optional stdio MCP included.
---

# ProtocolLens Agent Skill (CLI-First, Zero Context Overhead)

Prefer calling the lightweight CLI directly BEFORE reading any `.har` capture into your LLM context window. That keeps raw Authorization headers, cookies, OAuth authorization codes, JWTs, and high-entropy tokens strictly off cloud LLMs while spending **0 persistent context tokens**.

## CLI Commands (Recommended for Coding Agents)
```bash
# Redact secrets, drop static asset noise, and emit a compact AI-safe JSON debug bundle
node bin/protocollens.mjs ai-bundle <capture.har>

# Full deterministic HAR sanitization
node bin/protocollens.mjs sanitize <capture.har> --out safe.har

# Auto-sanitize and export OpenAPI 3.1, Playwright, pytest, k6, TS, cURL, or Node mock
node bin/protocollens.mjs infer-openapi <capture.har> --out spec.json
node bin/protocollens.mjs export <capture.har> --format playwright|pytest|k6|ts|mock|curl

# Offline JWT & schema-less Protobuf wire decoding
node bin/protocollens.mjs decode-jwt "<jwt>"
node bin/protocollens.mjs decode-proto "<hex_or_base64>"
```

## Optional Stdio MCP (`bin/protocollens-mcp.mjs`)
Exposes the same 6 tools (`prepare_ai_debug_bundle`, `sanitize_har`, `export_from_har`, `infer_openapi`, `decode_jwt`, `decode_protobuf_hex`, accepting `har_path` directly on disk) over JSON-RPC 2.0 when an MCP host cannot run shell commands.
