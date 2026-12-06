# NLnet NGI0 Commons Fund — Draft Proposal: ProtocolLens Local-First Protocol Privacy & Interoperability Toolkit

## Project Title
ProtocolLens: Zero-Upload Local-First HTTP Archive (HAR) Sanitization, Wire-Format Inspection, and Open-Standards Test/Mock Synthesis

## Applicant / Maintainer
Zhiqiang Li (`3444170875@qq.com`) · MIT Open-Source Repository: https://github.com/3444170875qqcom-blip/protocol-lens

## Problem Statement
Modern web debugging and API reverse-engineering workflows rely heavily on proprietary cloud SaaS tools (online JWT debuggers, HAR analyzers, hosted mock servers). Developers routinely upload sensitive HTTP Archive (`.har`) captures containing active session cookies, OAuth2 tokens, and PII to unverified third-party services, creating systemic credential-leakage and GDPR exposure risks.

## Technical Solution
ProtocolLens provides a zero-dependency, pure-ESM local-first engine shared across:
1. Cross-browser extension side panels (Firefox AMO + Chromium MV3) making strictly zero outbound network requests.
2. Offline static web utilities (12 self-contained pages executable offline).
3. A CLI and JSON-RPC 2.0 Model Context Protocol (MCP) server enabling privacy-preserving local redaction before sharing traces in issue trackers or LLM tools.

## Proposed Milestones (EUR 25,000 – 40,000 scope)
- **M1 — Formal HAR Redaction Policy Engine**: Custom YAML/JSON redaction rulesets, Shannon-entropy secret detection, and deterministic differential verification tests.
- **M2 — Full Binary Wire & gRPC-Web Inspection**: Schema-aware Protobuf + MessagePack + CBOR offline decoding inside Firefox/Chromium side panels and CLI.
- **M3 — OpenAPI 3.1 Inference & Contract Diffing**: Infer strict OpenAPI 3.1 schemas from sanitized HAR traffic and generate reproducible CI contract regression suites (Playwright, pytest, k6).
- **M4 — Reproducible Packaging & Security Audit**: Deterministic builds, reproducible AMO/CWS ZIPs, third-party security review, and developer documentation.

## License & Public Good Commitment
All code, schemas, and documentation are released under the permissive MIT License with zero telemetry and zero vendor lock-in.
