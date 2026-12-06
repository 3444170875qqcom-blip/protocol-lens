#!/usr/bin/env python3
"""
ProtocolLens v0.5.0 — High-DPI Geometric Extension Icons & Store Screenshot Generator.
Generates:
  - extension/icons/icon16.png, icon48.png, icon128.png
  - dist/store_assets/01..05 (1280x800) + promo_tile_440x280.png
"""
import os
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ICONS_DIR = ROOT / "extension" / "icons"
ASSETS_DIR = ROOT / "dist" / "store_assets"

BG = "#111315"
SURFACE = "#181c20"
SURFACE2 = "#1f2429"
BORDER = "#2a3138"
TEXT = "#e6eaee"
DIM = "#9aa4af"
GOLD = "#d49a3a"
GOLD_DIM = "#8f6724"
GREEN = "#4fb37c"
RED = "#d96b6b"
BLUE = "#6aa9e9"
PAPER = "#f7f4ee"
INK = "#16191c"


def load_font(candidates, size):
    for p in candidates:
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    return ImageFont.load_default()


SANS_REG = [
    r"C:\Windows\Fonts\segoeui.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
]
SANS_BOLD = [
    r"C:\Windows\Fonts\segoeuib.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
]
MONO_REG = [
    r"C:\Windows\Fonts\consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]
MONO_BOLD = [
    r"C:\Windows\Fonts\consolab.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
]
SERIF_REG = [
    r"C:\Windows\Fonts\georgia.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
]


def draw_icon(size: int, out_path: Path):
    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    pad = int(s * 0.06)
    rad = int(s * 0.18)
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=rad, fill=BG, outline=GOLD, width=max(2, int(s * 0.055)))

    # Diagonal geometric lens prism + packet bars
    m = int(s * 0.22)
    inner = s - m
    d.polygon([(m, m), (inner, m), (m, inner)], fill=GOLD)
    bar_w = max(2, int(s * 0.07))
    d.rectangle([int(s * 0.50), int(s * 0.54), inner, int(s * 0.54) + bar_w], fill=GREEN)
    d.rectangle([int(s * 0.42), int(s * 0.69), inner, int(s * 0.69) + bar_w], fill=TEXT)

    img = img.resize((size, size), Image.Resampling.LANCZOS)
    img.save(out_path, "PNG")


def draw_brand_mark(d, x, y, sz):
    d.rectangle([x, y, x + sz, y + sz], fill=BG, outline=GOLD, width=2)
    d.polygon([(x + 2, y + 2), (x + sz - 2, y + 2), (x + 2, y + sz - 2)], fill=GOLD)


def draw_base_slide(kicker, headline, subtitle, active_tab):
    img = Image.new("RGB", (1280, 800), BG)
    d = ImageDraw.Draw(img)

    f_kicker = load_font(MONO_BOLD, 16)
    f_h1 = load_font(SERIF_REG, 40)
    f_sub = load_font(SANS_REG, 19)
    f_mono_sm = load_font(MONO_REG, 14)
    f_mono_b = load_font(MONO_BOLD, 15)
    f_sans_b = load_font(SANS_BOLD, 16)

    # Top header strip
    d.rectangle([0, 0, 1280, 62], fill=SURFACE)
    d.line([(0, 62), (1280, 62)], fill=BORDER, width=1)
    draw_brand_mark(d, 38, 19, 24)
    d.text((74, 19), "ProtocolLens v0.5.0", font=f_mono_b, fill=TEXT)
    d.text((275, 22), "100% LOCAL · ZERO CLOUD UPLOAD · CHROME / EDGE / FIREFOX / CLI / MCP", font=f_mono_sm, fill=GOLD)

    # Left narrative column
    d.text((42, 98), kicker.upper(), font=f_kicker, fill=GOLD)
    d.text((42, 132), headline, font=f_h1, fill=TEXT)
    d.text((42, 236), subtitle, font=f_sub, fill=DIM)

    # Feature pills at bottom-left
    pills = [
        ("0 BYTES", "Uploaded to any server"),
        ("PURE ESM", "Zero npm dependencies"),
        ("DUAL STORE", "Chrome + Edge + Firefox"),
    ]
    py = 650
    for idx, (k, v) in enumerate(pills):
        px = 42 + idx * 188
        d.rounded_rectangle([px, py, px + 176, py + 92], radius=4, fill=SURFACE, outline=BORDER, width=1)
        d.text((px + 14, py + 16), k, font=f_mono_b, fill=GOLD)
        d.text((px + 14, py + 48), v, font=load_font(SANS_REG, 13), fill=DIM)

    # Right-side realistic Extension Side Panel frame
    px0, py0, px1, py1 = 650, 92, 1236, 748
    d.rounded_rectangle([px0, py0, px1, py1], radius=6, fill=SURFACE, outline=GOLD_DIM, width=2)
    # Panel header
    d.rectangle([px0 + 2, py0 + 2, px1 - 2, py0 + 48], fill=SURFACE2)
    draw_brand_mark(d, px0 + 16, py0 + 15, 18)
    d.text((px0 + 44, py0 + 14), "ProtocolLens Side Panel", font=f_sans_b, fill=TEXT)
    d.text((px1 - 150, py0 + 17), "OFFLINE · LOCAL", font=f_mono_sm, fill=GREEN)

    # Tabs bar
    tabs = ["HAR Sanitizer", "Code & Mock", "JWT / Protobuf", "OpenAPI"]
    tw = (px1 - px0 - 4) // 4
    for i, t in enumerate(tabs):
        tx = px0 + 2 + i * tw
        is_act = (t == active_tab)
        d.rectangle([tx, py0 + 48, tx + tw, py0 + 84], fill=BG if is_act else SURFACE)
        if is_act:
            d.rectangle([tx, py0 + 81, tx + tw, py0 + 84], fill=GOLD)
        d.text((tx + 16, py0 + 57), t, font=load_font(SANS_BOLD, 13), fill=GOLD if is_act else DIM)
    d.line([(px0 + 2, py0 + 84), (px1 - 2, py0 + 84)], fill=BORDER, width=1)

    return img, d, (px0 + 18, py0 + 102, px1 - 18, py1 - 18)


def slide_1_har_sanitizer():
    img, d, (x0, y0, x1, y1) = draw_base_slide(
        "Deterministic HAR Redactor",
        "Scrub Secrets Before\nSharing Any HAR File.",
        "Correlated placeholders (<REDACTED_JWT_1>) keep\nmulti-step auth flows debuggable with 0 leaked keys.",
        "HAR Sanitizer",
    )
    f_val = load_font(MONO_BOLD, 24)
    f_lbl = load_font(SANS_REG, 12)
    f_mono = load_font(MONO_REG, 13)
    f_mb = load_font(MONO_BOLD, 13)

    stats = [("3", "Entries", TEXT), ("14", "Secrets Redacted", GOLD), ("8", "Correlated Tokens", GREEN), ("2", "GraphQL Ops", BLUE)]
    sw = (x1 - x0 - 24) // 4
    for i, (v, k, c) in enumerate(stats):
        sx = x0 + i * (sw + 8)
        d.rounded_rectangle([sx, y0, sx + sw, y0 + 68], radius=3, fill=BG, outline=BORDER)
        d.text((sx + 16, y0 + 10), v, font=f_val, fill=c)
        d.text((sx + 16, y0 + 44), k, font=f_lbl, fill=DIM)

    # Findings list
    fy = y0 + 86
    d.rounded_rectangle([x0, fy, x1, fy + 335], radius=3, fill=BG, outline=BORDER)
    d.rectangle([x0 + 1, fy + 1, x1 - 1, fy + 34], fill=SURFACE2)
    d.text((x0 + 12, fy + 9), "DETECTED SECRETS & CORRELATED PLACEHOLDERS", font=f_mb, fill=TEXT)
    rows = [
        ("STRIPE_KEY", "#1 request.url?api_key", "sk_test_…0000  ->  <REDACTED_STRIPE_KEY_1>"),
        ("JWT", "#1 request.headers.Authorization", "eyJhbGci…0001  ->  <REDACTED_JWT_1>"),
        ("COOKIE", "#1 request.headers.Cookie[pl_sess]", "sess_FAK…8877  ->  <REDACTED_COOKIE_1>"),
        ("SECRET", "#1 request.postData.webhook_secret", "whsec_FA…2233  ->  <REDACTED_SECRET_1>"),
        ("JWT", "#2 request.headers.Authorization", "eyJhbGci…0001  ->  <REDACTED_JWT_1>  (matched)"),
        ("AWS_KEY", "#2 response.content.aws_audit_key", "AKIAIOSF…0000  ->  <REDACTED_AWS_KEY_1>"),
        ("GITHUB_TOKEN", "#3 request.headers.X-Auth-Token", "ghp_Fake…0000  ->  <REDACTED_GITHUB_TOKEN_1>"),
    ]
    ry = fy + 44
    for tag, loc, detail in rows:
        d.rounded_rectangle([x0 + 12, ry, x0 + 122, ry + 22], radius=2, fill="#2b2316", outline=GOLD_DIM)
        d.text((x0 + 18, ry + 4), tag, font=load_font(MONO_BOLD, 11), fill=GOLD)
        d.text((x0 + 134, ry + 2), loc, font=f_mono, fill=TEXT)
        d.text((x0 + 134, ry + 20), detail, font=load_font(MONO_REG, 12), fill=GREEN)
        ry += 41

    # Left-side callout box
    d.rounded_rectangle([42, 330, 596, 610], radius=4, fill=SURFACE, outline=BORDER)
    d.text((62, 352), "VERIFIED COVERAGE", font=f_mb, fill=GOLD)
    bullets = [
        "• Authorization, Cookie, Set-Cookie, X-API-Key, X-CSRF-Token",
        "• JWT tokens (eyJ...) with cross-request correlation",
        "• AWS AKIA keys, GitHub ghp_/github_pat_, Stripe sk_/rk_",
        "• JSON & query params: password, secret, token, client_secret",
        "• Optional toggle for Emails & non-loopback IPv4 redaction",
        "• Final second-pass sweep guarantees 0 raw secret leaks",
    ]
    by = 388
    for b in bullets:
        d.text((62, by), b, font=load_font(SANS_REG, 15), fill=TEXT)
        by += 33

    img.save(ASSETS_DIR / "01_har_sanitizer_1280x800.png", "PNG")


def slide_2_code_export():
    img, d, (x0, y0, x1, y1) = draw_base_slide(
        "6 Runnable Exporters",
        "HAR to Playwright,\npytest & Mock Server.",
        "Auto-redacted captures export cleanly into runnable\ntests, cURL scripts, TS clients, and node:http mocks.",
        "Code & Mock",
    )
    f_mono = load_font(MONO_REG, 13)
    f_mb = load_font(MONO_BOLD, 13)

    d.rounded_rectangle([x0, y0, x1, y0 + 38], radius=3, fill=SURFACE2, outline=GOLD_DIM)
    d.text((x0 + 12, y0 + 10), "Target: Playwright Test (.spec.ts)   |   Auto-Sanitized", font=f_mb, fill=GOLD)

    code_lines = [
        "import { test, expect } from '@playwright/test';",
        "",
        "const BASE_URL = process.env.BASE_URL || 'https://api.paydemo.invalid';",
        "",
        "test.describe('ProtocolLens Replay Suite', () => {",
        "  test('1. POST /v1/checkout/sessions', async ({ request }) => {",
        "    const response = await request.fetch(`${BASE_URL}/v1/checkout/sessions`, {",
        "      method: 'POST',",
        "      headers: {",
        "        'Content-Type': 'application/json',",
        "        'Authorization': 'Bearer <REDACTED_JWT_1>',",
        "        'X-API-Key': '<REDACTED_STRIPE_KEY_1>'",
        "      },",
        "      data: {",
        "        amount_cents: 1900,",
        "        currency: 'USD',",
        "        webhook_secret: '<REDACTED_SECRET_1>'",
        "      }",
        "    });",
        "    expect(response.status()).toBe(201);",
        "    const body = await response.json();",
        "    expect(body).toBeTruthy();",
        "  });",
        "});",
    ]
    cy = y0 + 50
    d.rounded_rectangle([x0, cy, x1, y1], radius=3, fill="#0b0d0f", outline=BORDER)
    ly = cy + 14
    for line in code_lines:
        col = GREEN if "<REDACTED_" in line else (GOLD if line.startswith("import") or "test(" in line else TEXT)
        d.text((x0 + 14, ly), line, font=f_mono, fill=col)
        ly += 19

    # Left exporter list
    exporters = [
        ("Sanitized HAR 1.2", "Safe .har JSON ready for Jira & Slack"),
        ("Playwright Spec", "@playwright/test TypeScript API suite"),
        ("pytest + httpx", "Python integration tests with fixtures"),
        ("cURL (Bash / PS)", "Clean multi-line replay commands"),
        ("TypeScript Client", "Typed interfaces + native fetch class"),
        ("Node Mock Server", "Zero-dependency node:http .mjs server"),
    ]
    ey = 330
    for name, desc in exporters:
        d.rounded_rectangle([42, ey, 596, ey + 42], radius=3, fill=SURFACE, outline=BORDER)
        d.text((58, ey + 11), name, font=f_mb, fill=GOLD)
        d.text((230, ey + 11), desc, font=load_font(SANS_REG, 14), fill=TEXT)
        ey += 49

    img.save(ASSETS_DIR / "02_code_mock_export_1280x800.png", "PNG")


def slide_3_jwt_proto():
    img, d, (x0, y0, x1, y1) = draw_base_slide(
        "Offline Wire & Auth Decoder",
        "Decode JWT & Protobuf\nHex Without Cloud Tools.",
        "Right-click any token or hex blob to inspect claims,\nsecurity warnings, varints, floats, and nested messages.",
        "JWT / Protobuf",
    )
    f_mono = load_font(MONO_REG, 13)
    f_mb = load_font(MONO_BOLD, 13)

    d.rounded_rectangle([x0, y0, x1, y0 + 46], radius=3, fill="#2b1719", outline=RED)
    d.text((x0 + 14, y0 + 14), "CRITICAL [ALG_NONE]: JWT uses unsecured algorithm 'none'", font=f_mb, fill=RED)

    wire_lines = [
        "// Protobuf Wire Decode (33 bytes, schema-less)",
        "{",
        '  "encoding": "hex",',
        '  "byteLength": 33,',
        '  "fields": [',
        '    { "fieldNumber": 1, "wireTypeName": "varint",',
        '      "value": { "uint64": "150", "sint64": "75" } },',
        '    { "fieldNumber": 2, "wireTypeName": "length-delimited",',
        '      "value": { "utf8": "sensor_main", "byteLength": 11 } },',
        '    { "fieldNumber": 3, "wireTypeName": "length-delimited",',
        '      "value": {',
        '        "nested": [',
        '          { "fieldNumber": 1, "utf8": "dev_01" },',
        '          { "fieldNumber": 2, "uint64": "42" }',
        '        ]',
        '      }',
        '    },',
        '    { "fieldNumber": 4, "wireTypeName": "32-bit",',
        '      "value": { "float": 25.0, "fixed32": 1103626240 } }',
        '  ]',
        "}",
    ]
    cy = y0 + 60
    d.rounded_rectangle([x0, cy, x1, y1], radius=3, fill="#0b0d0f", outline=BORDER)
    ly = cy + 14
    for line in wire_lines:
        col = GOLD if "fieldNumber" in line else (GREEN if "sensor_main" in line or "dev_01" in line else TEXT)
        d.text((x0 + 14, ly), line, font=f_mono, fill=col)
        ly += 20

    d.rounded_rectangle([42, 330, 596, 610], radius=4, fill=SURFACE, outline=BORDER)
    d.text((62, 352), "RIGHT-CLICK CONTEXT MENU", font=f_mb, fill=GOLD)
    info = [
        "1. Highlight any eyJ... JWT or Protobuf hex on any webpage",
        "2. Right-click -> ProtocolLens: Decode JWT / Protobuf Hex",
        "3. Side panel opens instantly with full offline decode",
        "",
        "Also parses .proto v2/v3 schemas: messages, enums, maps,",
        "and gRPC service definitions without protoc installed.",
    ]
    iy = 390
    for line in info:
        d.text((62, iy), line, font=load_font(SANS_REG, 15), fill=TEXT if line else DIM)
        iy += 32

    img.save(ASSETS_DIR / "03_jwt_protobuf_decoder_1280x800.png", "PNG")


def slide_4_openapi():
    img, d, (x0, y0, x1, y1) = draw_base_slide(
        "OpenAPI 3.x & Swagger 2.0",
        "Inspect Specs & Generate\nTyped SDKs in 1 Click.",
        "Drop private OpenAPI JSON files to browse endpoints,\nschemas, security schemes, TS clients, and mocks.",
        "OpenAPI",
    )
    f_mono = load_font(MONO_REG, 13)
    f_mb = load_font(MONO_BOLD, 13)

    d.rounded_rectangle([x0, y0, x1, y0 + 44], radius=3, fill=SURFACE2, outline=BORDER)
    d.text((x0 + 14, y0 + 13), "PayDemo Checkout & Webhooks API  ·  OpenAPI 3.0.3  ·  6 Endpoints", font=f_mb, fill=GOLD)

    eps = [
        ("GET", "/checkout/sessions", "listCheckoutSessions", BLUE),
        ("POST", "/checkout/sessions", "createCheckoutSession", GREEN),
        ("GET", "/checkout/sessions/{sessionId}", "getCheckoutSession", BLUE),
        ("DELETE", "/checkout/sessions/{sessionId}", "expireCheckoutSession", RED),
        ("POST", "/refunds", "createRefund", GREEN),
        ("GET", "/webhooks", "listWebhookEndpoints", BLUE),
    ]
    ey = y0 + 60
    for m, p, op, col in eps:
        d.rounded_rectangle([x0, ey, x1, ey + 48], radius=3, fill=BG, outline=BORDER)
        d.rounded_rectangle([x0 + 12, ey + 11, x0 + 82, ey + 36], radius=2, fill=SURFACE2, outline=col)
        d.text((x0 + 22, ey + 16), m, font=f_mb, fill=col)
        d.text((x0 + 96, ey + 15), p, font=f_mono, fill=TEXT)
        d.text((x1 - 195, ey + 15), op, font=load_font(MONO_REG, 12), fill=DIM)
        ey += 56

    d.rounded_rectangle([42, 330, 596, 610], radius=4, fill=SURFACE, outline=BORDER)
    d.text((62, 352), "GENERATED STANDALONE MOCK SERVER", font=f_mb, fill=GOLD)
    snippet = [
        "$ node bin/protocollens.mjs export payments_openapi.json \\",
        "    --format mock --out mock_server.mjs",
        "$ node mock_server.mjs",
        "ProtocolLens mock server listening on http://127.0.0.1:4010",
        "  ✓ 6 routes matched (including :sessionId path params)",
        "  ✓ Built-in CORS headers + GET /__health endpoint",
        "  ✓ 0 npm packages required — pure node:http ESM",
    ]
    sy = 392
    for line in snippet:
        d.text((62, sy), line, font=load_font(MONO_REG, 13), fill=GREEN if "✓" in line else TEXT)
        sy += 29

    img.save(ASSETS_DIR / "04_openapi_inspector_1280x800.png", "PNG")


def slide_5_cli_mcp():
    img, d, (x0, y0, x1, y1) = draw_base_slide(
        "Extension + CLI + AI Agent MCP",
        "Keep Production Secrets\nOut of LLM Context.",
        "Connect ProtocolLens stdio MCP to Claude, Cursor, or\nAntigravity so agents inspect sanitized traffic safely.",
        "HAR Sanitizer",
    )
    f_mono = load_font(MONO_REG, 13)
    f_mb = load_font(MONO_BOLD, 13)

    d.rounded_rectangle([x0, y0, x1, y1], radius=3, fill="#0b0d0f", outline=BORDER)
    d.rectangle([x0 + 1, y0 + 1, x1 - 1, y0 + 34], fill=SURFACE2)
    d.text((x0 + 14, y0 + 9), "STDIO JSON-RPC 2.0 MCP SERVER  (bin/protocollens-mcp.mjs)", font=f_mb, fill=GOLD)

    mcp_lines = [
        "// Registered MCP Tools (Zero Dependencies)",
        "1. sanitize_har        -> Redact secrets + findings JSON",
        "2. export_from_har     -> Playwright / pytest / cURL / TS / Mock",
        "3. decode_jwt          -> Offline claims + alg:none audit",
        "4. decode_protobuf_hex -> Schema-less wire field tree",
        "",
        "// Example JSON-RPC Call",
        '{ "jsonrpc": "2.0", "id": 1, "method": "tools/call",',
        '  "params": {',
        '    "name": "sanitize_har",',
        '    "arguments": { "har_json": "{...}" }',
        '  }',
        "}",
        "",
        "// Response Stats",
        '{ "totalEntries": 3,',
        '  "totalFindings": 14,',
        '  "uniqueSecrets": 8,',
        '  "leakedRawSecrets": 0 }',
    ]
    ly = y0 + 48
    for line in mcp_lines:
        col = GREEN if "leakedRawSecrets" in line or "->" in line else (GOLD if line.startswith("//") else TEXT)
        d.text((x0 + 14, ly), line, font=f_mono, fill=col)
        ly += 22

    d.rounded_rectangle([42, 330, 596, 610], radius=4, fill=SURFACE, outline=BORDER)
    d.text((62, 352), "12 FREE OFFLINE WEB TOOLS INCLUDED", font=f_mb, fill=GOLD)
    tools = [
        "• HAR Sanitizer  ·  HAR to Playwright  ·  HAR to pytest",
        "• HAR to cURL    ·  HAR to TypeScript  ·  HAR to Mock Server",
        "• Protobuf Hex Decoder  ·  Offline JWT Security Auditor",
        "• OpenAPI to TypeScript  ·  OpenAPI to Mock Server",
        "• GraphQL HAR Extractor  ·  OAuth2 / PKCE HAR Debugger",
    ]
    ty = 394
    for t in tools:
        d.text((62, ty), t, font=load_font(SANS_REG, 15), fill=TEXT)
        ty += 36

    img.save(ASSETS_DIR / "05_cli_mcp_workflow_1280x800.png", "PNG")


def draw_promo_tile():
    img = Image.new("RGB", (440, 280), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, 439, 279], outline=GOLD, width=3)
    draw_brand_mark(d, 26, 26, 30)
    d.text((68, 28), "ProtocolLens", font=load_font(MONO_BOLD, 22), fill=TEXT)
    d.text((246, 33), "v0.5", font=load_font(MONO_BOLD, 16), fill=GOLD)

    d.text((26, 82), "Zero-Upload HAR Sanitizer\n& Offline Wire Decoder", font=load_font(SERIF_REG, 24), fill=TEXT)
    d.text((26, 156), "Redact JWT · Cookies · API Keys locally.\nExport Playwright, pytest, TS & Node Mocks.", font=load_font(SANS_REG, 14), fill=DIM)

    badges = ["100% LOCAL", "0 UPLOAD", "CHROME / EDGE / FIREFOX"]
    bx = 26
    for b in badges:
        bw = len(b) * 8 + 18
        d.rounded_rectangle([bx, 224, bx + bw, 250], radius=3, fill=SURFACE2, outline=GOLD_DIM)
        d.text((bx + 9, 230), b, font=load_font(MONO_BOLD, 11), fill=GOLD if b != "0 UPLOAD" else GREEN)
        bx += bw + 8

    img.save(ASSETS_DIR / "promo_tile_440x280.png", "PNG")


def main():
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    for sz in (16, 48, 128):
        draw_icon(sz, ICONS_DIR / f"icon{sz}.png")

    slide_1_har_sanitizer()
    slide_2_code_export()
    slide_3_jwt_proto()
    slide_4_openapi()
    slide_5_cli_mcp()
    draw_promo_tile()
    print("Generated 3 extension icons and 6 store assets cleanly.")


if __name__ == "__main__":
    main()
