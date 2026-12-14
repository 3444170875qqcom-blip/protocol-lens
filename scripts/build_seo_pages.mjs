#!/usr/bin/env node
/**
 * ProtocolLens v0.5.1 — Programmatic SEO Builder
 * Emits 12 standalone interactive offline tool pages into landing/tools/*.html,
 * builds landing/sitemap.xml (13 URLs), and injects tool directory cards into landing/index.html.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const LIB_DIR = path.join(ROOT, 'extension', 'lib');
const SAMPLES_DIR = path.join(ROOT, 'samples');
const LANDING_DIR = path.join(ROOT, 'landing');
const TOOLS_DIR = path.join(LANDING_DIR, 'tools');

const SITE_BASE = 'https://3444170875qqcom-blip.github.io/protocol-lens';

function readEngineBundle() {
  const harSrc = fs.readFileSync(path.join(LIB_DIR, 'har_parser.js'), 'utf8');
  const specSrc = fs.readFileSync(path.join(LIB_DIR, 'spec_parser.js'), 'utf8');
  const expSrc = fs.readFileSync(path.join(LIB_DIR, 'exporter.js'), 'utf8');

  const stripEsm = (src) =>
    src
      .replace(/^import \{[^}]+\} from '\.\/[^']+';$/gm, '')
      .replace(/^\s*export\s+(?=function|const|let|var|class)/gm, '');

  return [
    '// --- ProtocolLens v0.5.1 Inlined Zero-Dep Offline Engine ---',
    stripEsm(harSrc),
    stripEsm(specSrc),
    stripEsm(expSrc),
  ].join('\n\n');
}

const SAMPLE_CHECKOUT = fs.readFileSync(path.join(SAMPLES_DIR, 'checkout_webhook.har'), 'utf8');
const SAMPLE_OAUTH = fs.readFileSync(path.join(SAMPLES_DIR, 'oauth2_pkce_login.har'), 'utf8');
const SAMPLE_GQL = fs.readFileSync(path.join(SAMPLES_DIR, 'graphql_workspace.har'), 'utf8');
const SAMPLE_OPENAPI = fs.readFileSync(path.join(SAMPLES_DIR, 'payments_openapi.json'), 'utf8');
const SAMPLE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfZGVtb18xMDAxIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzk2NTUwMDAwLCJleHAiOjE4OTY1NTAwMDB9.FAKE_SIG_DEMO_0001';
const SAMPLE_PROTO_HEX = '089601120b73656e736f725f6d61696e1a0a0a066465765f3031102a250000c841';

const TOOL_SPECS = [
  {
    slug: 'har-sanitizer',
    tag: 'HAR Security',
    title: 'Offline HAR Secret Sanitizer & PII Redactor',
    shortTitle: 'HAR Sanitizer',
    desc: 'Deterministically redact Authorization headers, Cookies, JWTs, AWS/GitHub/Stripe keys, and sensitive JSON fields from HAR 1.2 files locally in your browser.',
    mode: 'har-sanitize',
    downloadName: 'sanitized.har',
    sample: SAMPLE_CHECKOUT,
    faq: [
      ['Why deterministic placeholders?', 'Replacing identical tokens with the same placeholder (e.g. <REDACTED_JWT_1>) preserves multi-step session correlation while removing every raw secret.'],
      ['Does my HAR leave the browser?', 'Never. All parsing and regex/AST scanning run inside local browser JavaScript with zero network requests.'],
    ],
  },
  {
    slug: 'har-to-playwright',
    tag: 'E2E Testing',
    title: 'HAR to Playwright TypeScript Test Generator',
    shortTitle: 'HAR → Playwright',
    desc: 'Auto-redact secrets and convert browser HAR 1.2 captures into runnable @playwright/test API specs with status and JSON assertions.',
    mode: 'har-playwright',
    downloadName: 'protocollens.spec.ts',
    sample: SAMPLE_CHECKOUT,
    faq: [
      ['Are secrets redacted before generating Playwright code?', 'The scanner replaces detected secrets. Review the generated spec before sharing or running it.'],
      ['Can I target staging or local servers?', 'Edit the captured URLs in the generated spec before replay. Each request retains its own origin.'],
    ],
  },
  {
    slug: 'har-to-curl',
    tag: 'CLI Replay',
    title: 'HAR to cURL Converter (Bash & PowerShell)',
    shortTitle: 'HAR → cURL',
    desc: 'Convert sanitized HAR network traces into clean multi-line bash curl or Windows PowerShell curl.exe commands offline.',
    mode: 'har-curl',
    downloadName: 'replay.sh',
    sample: SAMPLE_CHECKOUT,
    faq: [
      ['Does it strip noisy browser headers?', 'Yes. Pseudo-headers (:authority, :path), content-length, and sec-ch-* headers are removed for clean replay.'],
      ['Is PowerShell quoting supported?', 'Yes — toggle Bash or PowerShell directly inside the tool or use --format curl-ps in the CLI.'],
    ],
  },
  {
    slug: 'har-to-pytest',
    tag: 'Python QA',
    title: 'HAR to pytest + httpx Test Suite Generator',
    shortTitle: 'HAR → pytest + httpx',
    desc: 'Turn browser HAR 1.2 traffic into structured Python pytest + httpx integration tests with auto-redacted credentials.',
    mode: 'har-pytest',
    downloadName: 'test_api_replay.py',
    sample: SAMPLE_OAUTH,
    faq: [
      ['Why httpx instead of requests?', 'httpx supports modern HTTP/2, clean base_url clients, timeouts, and drop-in async upgrades while remaining idiomatic for pytest.'],
      ['Are JSON booleans converted to Python True/False?', 'Yes. json.loads parses JSON values without changing words inside strings.'],
    ],
  },
  {
    slug: 'har-to-mock-server',
    tag: 'Local Mocking',
    title: 'HAR to Zero-Dependency Node.js Mock Server',
    shortTitle: 'HAR → Mock Server',
    desc: 'Generate a standalone node:http ES module mock server (.mjs) directly from any sanitized HAR capture — zero npm install required.',
    mode: 'har-mock',
    downloadName: 'mock_server.mjs',
    sample: SAMPLE_CHECKOUT,
    faq: [
      ['How do I run the generated mock server?', 'Run `node mock_server.mjs` (Node 18+). It binds to 127.0.0.1:4010 without cross-origin access by default and has a /__health endpoint.'],
      ['Are responses scrubbed of credentials first?', 'Yes. Set-Cookie and sensitive JSON fields are deterministically redacted before embedding into ROUTES.'],
    ],
  },
  {
    slug: 'har-to-typescript',
    tag: 'SDK Generation',
    title: 'HAR to TypeScript Interfaces & Fetch Client',
    shortTitle: 'HAR → TypeScript',
    desc: 'Infer TypeScript request/response interfaces and a strongly-typed native fetch client class directly from HAR 1.2 recordings.',
    mode: 'har-ts',
    downloadName: 'captured_api_client.ts',
    sample: SAMPLE_CHECKOUT,
    faq: [
      ['Does the generated client need axios?', 'No. It uses native standard fetch available in Node 18+, Deno, Bun, and modern browsers.'],
      ['Can I use this for undocumented internal APIs?', 'Yes — drop any DevTools HAR recording to bootstrap typed interfaces in seconds locally.'],
    ],
  },
  {
    slug: 'protobuf-hex-decoder',
    tag: 'Binary Wire',
    title: 'Offline Schema-Less Protobuf Wire Hex & Base64 Decoder',
    shortTitle: 'Protobuf Wire Decoder',
    desc: 'Decode raw Protobuf wire-format hex or base64 bytes into varint, zigzag sint, 32-bit/64-bit floats, UTF-8 strings, and recursive nested messages without a .proto file.',
    mode: 'proto-wire',
    downloadName: 'protobuf_decoded.json',
    sample: SAMPLE_PROTO_HEX,
    faq: [
      ['Which wire types are decoded?', 'Wire types 0 (varint/uint64/int64/sint64), 1 (64-bit fixed/double), 2 (length-delimited UTF-8 + recursive nested messages), and 5 (32-bit fixed/float).'],
      ['Can I paste base64 or space-separated hex?', 'Yes. Auto mode strips 0x prefixes, spaces, and colons, or decodes base64/base64url automatically.'],
    ],
  },
  {
    slug: 'jwt-offline-decoder',
    tag: 'Auth Audit',
    title: 'Offline JWT Decoder & Security Auditor',
    shortTitle: 'JWT Offline Decoder',
    desc: 'Decode JWT headers and claims locally with exp/iat/nbf ISO timestamp conversion and instant alg:none / empty-signature security warnings.',
    mode: 'jwt-decode',
    downloadName: 'jwt_decoded.json',
    sample: SAMPLE_JWT,
    faq: [
      ['Why decode JWTs offline?', 'Production JWTs often contain user IDs, scopes, emails, or tenant IDs that should never be sent to third-party web servers.'],
      ['What security issues are flagged?', 'ProtocolLens flags alg=none, empty signatures, weak algorithms, expired tokens, not-yet-valid tokens, and missing exp claims.'],
    ],
  },
  {
    slug: 'openapi-to-typescript',
    tag: 'OpenAPI 3.x',
    title: 'OpenAPI 3.x / Swagger 2.0 to TypeScript Client',
    shortTitle: 'OpenAPI → TypeScript',
    desc: 'Parse OpenAPI 3.x or Swagger 2.0 JSON specifications locally and export typed TypeScript interfaces plus a native fetch ApiClient.',
    mode: 'openapi-ts',
    downloadName: 'openapi_client.ts',
    sample: SAMPLE_OPENAPI,
    faq: [
      ['Are $ref component schemas resolved?', 'Yes. Component schemas are emitted as exported TypeScript interfaces and referenced by method signatures.'],
      ['Does it support path and query parameters?', 'Yes. Path parameters are URL-encoded automatically and optional query parameters are typed cleanly.'],
    ],
  },
  {
    slug: 'openapi-to-mock',
    tag: 'OpenAPI Mocking',
    title: 'OpenAPI 3.x to Standalone Node.js Mock Server',
    shortTitle: 'OpenAPI → Mock Server',
    desc: 'Turn any OpenAPI 3.x / Swagger 2.0 JSON spec into a runnable zero-dependency node:http mock server with dynamic path params and schema-generated responses.',
    mode: 'openapi-mock',
    downloadName: 'openapi_mock_server.mjs',
    sample: SAMPLE_OPENAPI,
    faq: [
      ['How are dynamic paths like /sessions/{sessionId} handled?', 'ProtocolLens converts OpenAPI templates into :param matchers so requests like /checkout/sessions/cs_123 match cleanly.'],
      ['Are example values preserved?', 'Yes. Property examples and enum defaults are used first when synthesizing realistic JSON mock payloads.'],
    ],
  },
  {
    slug: 'graphql-har-extractor',
    tag: 'GraphQL',
    title: 'GraphQL Operation Extractor from HAR Files',
    shortTitle: 'GraphQL HAR Extractor',
    desc: 'Extract GraphQL queries, mutations, operation names, and auto-redacted variables from browser HAR recordings offline.',
    mode: 'har-graphql',
    downloadName: 'graphql_operations.json',
    sample: SAMPLE_GQL,
    faq: [
      ['Are passwords or tokens inside GraphQL variables redacted?', 'The redactor scans JSON variables for known sensitive fields. Review the output for undetected credentials.'],
      ['Does it distinguish queries from mutations?', 'Yes. Each extracted operation includes operationType (query/mutation/subscription), operationName, variables, and HTTP status.'],
    ],
  },
  {
    slug: 'oauth2-har-debugger',
    tag: 'OAuth2 / PKCE',
    title: 'OAuth2 & PKCE Flow HAR Debugger & Redactor',
    shortTitle: 'OAuth2 HAR Debugger',
    desc: 'Inspect authorize, token exchange, and profile calls from OAuth2/PKCE HAR captures while deterministically redacting access tokens, refresh tokens, client secrets, and session cookies.',
    mode: 'har-oauth',
    downloadName: 'oauth2_audit.json',
    sample: SAMPLE_OAUTH,
    faq: [
      ['What OAuth2 artifacts are inspected?', 'ProtocolLens highlights redirect flows, PKCE challenges, token endpoints, and embedded JWT claims while redacting client_secret, code_verifier, access_token, and refresh_token.'],
      ['Can I share the output in a bug report?', 'Review the output before sharing. Placeholders correlate detected secrets, but rules can miss custom fields.'],
    ],
  },
];

function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function buildToolHtml(spec, engineCode) {
  const faqHtml = spec.faq
    .map(
      ([q, a]) => `<div class="faq-item"><h3>${escapeHtml(q)}</h3><p>${escapeHtml(a)}</p></div>`
    )
    .join('\n');

  const safeSampleJson = JSON.stringify(spec.sample).replace(/<\/script>/gi, '<\\/script>');
  const safeEngine = engineCode.replace(/<\/script>/gi, '<\\/script>');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(spec.title)} — ProtocolLens Offline Tool</title>
  <meta name="description" content="${escapeHtml(spec.desc)}" />
  <link rel="canonical" href="${SITE_BASE}/tools/${spec.slug}.html" />
  <style>
    :root {
      --paper: #f7f4ee;
      --paper-2: #efeae0;
      --ink: #16191c;
      --ink-dim: #525962;
      --line: #d7d0c3;
      --dark: #111315;
      --dark-2: #191d21;
      --gold: #8c5e1a;
      --gold-bright: #d49a3a;
      --green: #4fb37c;
      --serif: Georgia, "Times New Roman", serif;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      --mono: "JetBrains Mono", "Cascadia Mono", Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--paper); color: var(--ink); font-family: var(--sans); font-size: 15px; line-height: 1.6; }
    .wrap { max-width: 1020px; margin: 0 auto; padding: 0 22px; }
    header { border-bottom: 1px solid var(--line); padding: 16px 0; }
    .nav { display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap; }
    .logo { font-family: var(--mono); font-weight: 700; font-size: 14.5px; color: var(--ink); text-decoration: none; display: inline-flex; align-items: center; gap: 8px; }
    .logo-sq { width: 12px; height: 12px; border: 2px solid var(--gold); background: linear-gradient(135deg, var(--gold) 0 42%, transparent 42%); }
    .nav a { color: var(--ink-dim); text-decoration: none; font-size: 13.5px; }
    .nav a:hover { color: var(--ink); }
    .hero { padding: 34px 0 24px; }
    .kicker { font-family: var(--mono); font-size: 11.5px; text-transform: uppercase; letter-spacing: 1px; color: var(--gold); margin-bottom: 8px; }
    h1 { font-family: var(--serif); font-size: clamp(26px, 4vw, 38px); font-weight: 400; margin: 0 0 10px; line-height: 1.18; }
    .lead { color: var(--ink-dim); max-width: 740px; margin: 0; }
    .workbench { background: var(--dark); color: #e6eaee; border: 1px solid #262b31; border-radius: 4px; overflow: hidden; margin-bottom: 34px; }
    .wb-bar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 14px; background: var(--dark-2); border-bottom: 1px solid #262b31; }
    .wb-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .btn { background: #22282e; color: #e6eaee; border: 1px solid #343c45; font-family: var(--mono); font-size: 12px; font-weight: 600; padding: 6px 11px; border-radius: 2px; cursor: pointer; }
    .btn:hover { border-color: var(--gold-bright); }
    .btn-gold { background: var(--gold-bright); color: #111315; border-color: var(--gold-bright); }
    .wb-meta { font-family: var(--mono); font-size: 12px; color: var(--green); }
    .wb-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; padding: 14px; }
    @media (max-width: 780px) { .wb-grid { grid-template-columns: 1fr; } }
    .pane-head { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11.5px; color: #9aa4af; margin-bottom: 6px; }
    textarea, pre.out {
      width: 100%;
      min-height: 320px;
      max-height: 460px;
      margin: 0;
      padding: 12px;
      background: #0b0d0f;
      border: 1px solid #2a3138;
      color: #dce3ea;
      font-family: var(--mono);
      font-size: 12px;
      line-height: 1.5;
      border-radius: 2px;
      overflow: auto;
      resize: vertical;
    }
    .faq { border-top: 1px solid var(--line); padding: 28px 0 42px; display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 20px; }
    .faq-item h3 { font-size: 15.5px; margin: 0 0 6px; }
    .faq-item p { margin: 0; color: var(--ink-dim); font-size: 14px; }
    footer { border-top: 1px solid var(--line); padding: 20px 0 36px; font-size: 13px; color: var(--ink-dim); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
    footer a { color: var(--gold); text-decoration: none; }
  </style>
</head>
<body>
  <header>
    <div class="wrap nav">
      <a class="logo" href="../index.html"><span class="logo-sq"></span>ProtocolLens</a>
      <div style="display:flex;gap:16px;">
        <a href="../index.html#tools">All 12 Tools</a>
        <a href="../privacy.html">Zero-Upload Privacy</a>
        <a href="https://github.com/3444170875qqcom-blip/protocol-lens" target="_blank" rel="noopener">GitHub</a>
      </div>
    </div>
  </header>

  <main class="wrap">
    <section class="hero">
      <div class="kicker">${escapeHtml(spec.tag)} · 100% Client-Side · Zero Server Upload</div>
      <h1>${escapeHtml(spec.title)}</h1>
      <p class="lead">${escapeHtml(spec.desc)}</p>
    </section>

    <section class="workbench">
      <div class="wb-bar">
        <div class="wb-actions">
          <button id="btnRun" class="btn btn-gold" type="button">Run Locally</button>
          <label class="btn" for="filePick">Upload Local File</label>
          <input id="filePick" type="file" style="display:none" />
          ${spec.mode === 'har-curl' ? '<select id="shellSel" class="btn"><option value="bash">Bash cURL</option><option value="powershell">PowerShell curl.exe</option></select>' : ''}
          <button id="btnCopy" class="btn" type="button">Copy Output</button>
          <button id="btnDl" class="btn" type="button">Download</button>
        </div>
        <div id="wbMeta" class="wb-meta">Ready · 0 bytes sent to network</div>
      </div>
      <div class="wb-grid">
        <div>
          <div class="pane-head"><span>Input</span><span id="inStats">Sample loaded</span></div>
          <textarea id="inBox" spellcheck="false"></textarea>
        </div>
        <div>
          <div class="pane-head"><span>Output (${escapeHtml(spec.downloadName)})</span><span id="outStats">—</span></div>
          <pre id="outBox" class="out"></pre>
        </div>
      </div>
    </section>

    <section class="faq">
      ${faqHtml}
    </section>
  </main>

  <footer class="wrap">
    <div>ProtocolLens v0.5.1 · 100% Offline Engineering Tool</div>
    <div><a href="../index.html">&larr; Back to ProtocolLens Home</a> · <a href="../privacy.html">Privacy Policy</a></div>
  </footer>

  <script>
${safeEngine}

    (function () {
      const MODE = ${JSON.stringify(spec.mode)};
      const DL_NAME = ${JSON.stringify(spec.downloadName)};
      const SAMPLE = ${safeSampleJson};

      const inBox = document.getElementById('inBox');
      const outBox = document.getElementById('outBox');
      const wbMeta = document.getElementById('wbMeta');
      const outStats = document.getElementById('outStats');
      const shellSel = document.getElementById('shellSel');

      inBox.value = SAMPLE;
      let lastOut = '';

      function resetOutput() {
        lastOut = '';
        outBox.textContent = outStats.textContent = wbMeta.textContent = '';
        document.getElementById('btnCopy').disabled = document.getElementById('btnDl').disabled = true;
      }
      inBox.addEventListener('input', resetOutput);
      function execute() {
        resetOutput();
        const raw = inBox.value.trim();
        if (!raw) {
          outBox.textContent = '// Paste or upload input above.';
          return;
        }
        try {
          let out = '';
          let summary = '';
          if (MODE === 'har-sanitize') {
            const res = scanAndRedactHar(raw);
            out = exportSanitizedHar(res);
            summary = res.stats.totalFindings + ' secrets redacted · ' + res.stats.uniqueSecrets + ' unique tokens';
          } else if (MODE === 'har-playwright') {
            const scan = scanAndRedactHar(raw);
            const parsed = parseHar(scan.sanitizedHar);
            out = exportPlaywrightTest(parsed);
            summary = parsed.entries.length + ' Playwright tests (' + scan.stats.totalFindings + ' secrets redacted)';
          } else if (MODE === 'har-curl') {
            const scan = scanAndRedactHar(raw);
            const parsed = parseHar(scan.sanitizedHar);
            const sh = shellSel ? shellSel.value : 'bash';
            out = exportCurl(parsed, { shell: sh });
            summary = parsed.entries.length + ' ' + sh + ' commands (' + scan.stats.totalFindings + ' secrets redacted)';
          } else if (MODE === 'har-pytest') {
            const scan = scanAndRedactHar(raw);
            const parsed = parseHar(scan.sanitizedHar);
            out = exportPytestHttpx(parsed);
            summary = parsed.entries.length + ' pytest functions (' + scan.stats.totalFindings + ' secrets redacted)';
          } else if (MODE === 'har-mock') {
            const scan = scanAndRedactHar(raw);
            const parsed = parseHar(scan.sanitizedHar);
            out = exportMockServer(parsed);
            summary = parsed.entries.length + ' mock routes generated';
          } else if (MODE === 'har-ts') {
            const scan = scanAndRedactHar(raw);
            const parsed = parseHar(scan.sanitizedHar);
            out = exportTypeScriptClient(parsed);
            summary = parsed.entries.length + ' typed client methods';
          } else if (MODE === 'proto-wire') {
            const dec = decodeProtobufWire(raw);
            out = JSON.stringify(dec, null, 2);
            summary = dec.byteLength + ' bytes · ' + dec.fields.length + ' wire fields';
          } else if (MODE === 'jwt-decode') {
            const dec = decodeJwt(raw);
            out = JSON.stringify(dec, null, 2);
            summary = dec.verification + ' · time claims: ' + dec.expiryStatus + ' · ' + dec.warnings.length + ' warnings';
          } else if (MODE === 'openapi-ts') {
            const spec = parseOpenApi(raw);
            out = exportTypeScriptClient(spec);
            summary = spec.summary.endpointCount + ' endpoints · ' + spec.summary.schemaCount + ' schemas';
          } else if (MODE === 'openapi-mock') {
            const spec = parseOpenApi(raw);
            out = exportMockServer(spec);
            summary = spec.summary.endpointCount + ' OpenAPI mock routes';
          } else if (MODE === 'har-graphql') {
            const scan = scanAndRedactHar(raw);
            const parsed = parseHar(scan.sanitizedHar);
            out = JSON.stringify({ redactedSecrets: scan.stats.totalFindings, operations: parsed.graphqlOps }, null, 2);
            summary = parsed.graphqlOps.length + ' GraphQL ops · ' + scan.stats.totalFindings + ' secrets redacted';
          } else if (MODE === 'har-oauth') {
            const scan = scanAndRedactHar(raw);
            const parsed = parseHar(scan.sanitizedHar);
            const flow = parsed.entries.map((e) => ({
              step: e.index + 1,
              method: e.method,
              path: e.pathname,
              status: e.status,
              queryParams: e.queryParams,
              requestJson: e.requestJson,
              responseJson: e.responseJson,
            }));
            out = JSON.stringify({ stats: scan.stats, findings: scan.findings, oauthSteps: flow }, null, 2);
            summary = flow.length + ' OAuth2 steps · ' + scan.stats.totalFindings + ' secrets redacted';
          }
          lastOut = out;
          document.getElementById('btnCopy').disabled = document.getElementById('btnDl').disabled = !out;
          outBox.textContent = out;
          outStats.textContent = out.length + ' chars';
          wbMeta.textContent = 'Offline OK · ' + summary;
        } catch (err) {
          outBox.textContent = 'Error: ' + err.message;
          wbMeta.textContent = 'Parse error';
        }
      }

      document.getElementById('btnRun').addEventListener('click', execute);
      if (shellSel) shellSel.addEventListener('change', execute);
      document.getElementById('btnCopy').addEventListener('click', () => {
        if (lastOut) navigator.clipboard.writeText(lastOut).then(() => { wbMeta.textContent = 'Copied to clipboard'; });
      });
      document.getElementById('btnDl').addEventListener('click', () => {
        if (!lastOut) return;
        const blob = new Blob([lastOut], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = DL_NAME;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
      document.getElementById('filePick').addEventListener('change', (e) => {
        const f = e.target.files && e.target.files[0];
        if (!f) return;
        resetOutput();
        const r = new FileReader();
        r.onload = () => {
          inBox.value = String(r.result || '');
          document.getElementById('inStats').textContent = f.name + ' (' + f.size + ' B)';
          execute();
        };
        r.readAsText(f);
      });

      execute();
    })();
  </script>
</body>
</html>
`;
}

function buildSitemapXml() {
  const today = new Date().toISOString().slice(0, 10);
  const urls = [
    `${SITE_BASE}/`,
    ...TOOL_SPECS.map((s) => `${SITE_BASE}/tools/${s.slug}.html`),
  ];
  const entries = urls
    .map(
      (u, idx) => `  <url>
    <loc>${u}</loc>
    <lastmod>${today}</lastmod>
    <priority>${idx === 0 ? '1.0' : '0.8'}</priority>
  </url>`
    )
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${entries}
</urlset>
`;
}

function injectCardsIntoIndex() {
  const indexPath = path.join(LANDING_DIR, 'index.html');
  const html = fs.readFileSync(indexPath, 'utf8');
  const cards = TOOL_SPECS.map(
    (s) => `          <a class="tool-card" href="./tools/${s.slug}.html">
            <div class="tool-card-tag">${escapeHtml(s.tag)}</div>
            <div class="tool-card-title">${escapeHtml(s.shortTitle)}</div>
            <div class="tool-card-meta">${escapeHtml(s.desc.slice(0, 96))}…</div>
          </a>`
  ).join('\n');

  const block = `<!-- SEO_TOOLS_START -->\n        <div class="tool-dir">\n${cards}\n        </div>\n        <!-- SEO_TOOLS_END -->`;
  const updated = html.replace(/<!-- SEO_TOOLS_START -->[\s\S]*?<!-- SEO_TOOLS_END -->/, block);
  fs.writeFileSync(indexPath, updated, 'utf8');
}

function main() {
  fs.mkdirSync(TOOLS_DIR, { recursive: true });
  const engineDir = path.join(LANDING_DIR, 'engine');
  fs.mkdirSync(engineDir, { recursive: true });
  for (const name of fs.readdirSync(LIB_DIR)) {
    if (name.endsWith('.js')) fs.copyFileSync(path.join(LIB_DIR, name), path.join(engineDir, name));
  }
  const engineCode = readEngineBundle();

  for (const spec of TOOL_SPECS) {
    const outPath = path.join(TOOLS_DIR, `${spec.slug}.html`);
    fs.writeFileSync(outPath, buildToolHtml(spec, engineCode), 'utf8');
  }

  const sitemapPath = path.join(LANDING_DIR, 'sitemap.xml');
  fs.writeFileSync(sitemapPath, buildSitemapXml(), 'utf8');
  injectCardsIntoIndex();

  console.log(`Built ${TOOL_SPECS.length} pSEO tool pages -> ${TOOLS_DIR}`);
  console.log(`Built sitemap.xml (${TOOL_SPECS.length + 1} URLs) -> ${sitemapPath}`);
}

main();
