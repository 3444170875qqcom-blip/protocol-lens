/**
 * ProtocolLens v0.5.0 — Offline Side Panel Controller
 * Zero outbound network requests. All operations run locally via pure ESM libraries.
 */
import { parseHar, scanAndRedactHar } from './lib/har_parser.js';
import { decodeJwt, decodeProtobufWire, parseProtoSchema, parseOpenApi } from './lib/spec_parser.js';
import {
  exportSanitizedHar,
  exportCurl,
  exportPlaywrightTest,
  exportPytestHttpx,
  exportTypeScriptClient,
  exportMockServer,
} from './lib/exporter.js';

const BUILTIN_SAMPLE_HAR = {
  log: {
    version: '1.2',
    creator: { name: 'ProtocolLens Built-in Sample', version: '0.5.0' },
    entries: [
      {
        startedDateTime: '2026-12-06T10:00:00.120Z',
        time: 94.5,
        request: {
          method: 'POST',
          url: 'https://api.paydemo.invalid/v1/checkout/sessions?api_key=sk_test_FAKE_DEMO_000000000000',
          httpVersion: 'HTTP/2',
          headers: [
            { name: 'Content-Type', value: 'application/json' },
            {
              name: 'Authorization',
              value:
                'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfZGVtb18xMDAxIiwicm9sZSI6ImJpbGxpbmciLCJpYXQiOjE3OTY1NTAwMDAsImV4cCI6MTg5NjU1MDAwMH0.FAKE_SIG_CHECKOUT_0001',
            },
            { name: 'Cookie', value: 'pl_sess=sess_FAKE_CHECKOUT_998877; theme=dark' },
          ],
          queryString: [{ name: 'api_key', value: 'sk_test_FAKE_DEMO_000000000000' }],
          cookies: [{ name: 'pl_sess', value: 'sess_FAKE_CHECKOUT_998877' }],
          postData: {
            mimeType: 'application/json',
            text: '{"customer_email":"buyer@example.invalid","amount_cents":1900,"currency":"USD","webhook_secret":"whsec_FAKE_DEMO_SECRET_112233"}',
          },
        },
        response: {
          status: 201,
          statusText: 'Created',
          httpVersion: 'HTTP/2',
          headers: [
            { name: 'Content-Type', value: 'application/json' },
            { name: 'Set-Cookie', value: 'pl_sess=sess_FAKE_CHECKOUT_998877; Path=/; HttpOnly' },
          ],
          cookies: [{ name: 'pl_sess', value: 'sess_FAKE_CHECKOUT_998877' }],
          content: {
            mimeType: 'application/json',
            text: '{"id":"cs_demo_001","status":"open","client_secret":"cs_secret_FAKE_DEMO_445566"}',
          },
        },
      },
      {
        startedDateTime: '2026-12-06T10:00:01.050Z',
        time: 52.1,
        request: {
          method: 'POST',
          url: 'https://gql.demoapp.invalid/graphql',
          httpVersion: 'HTTP/2',
          headers: [
            { name: 'Content-Type', value: 'application/json' },
            {
              name: 'Authorization',
              value:
                'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfZGVtb18xMDAxIiwicm9sZSI6ImJpbGxpbmciLCJpYXQiOjE3OTY1NTAwMDAsImV4cCI6MTg5NjU1MDAwMH0.FAKE_SIG_CHECKOUT_0001',
            },
            { name: 'X-Auth-Token', value: 'ghp_FakeDemoToken00000000000000000000' },
          ],
          queryString: [],
          cookies: [],
          postData: {
            mimeType: 'application/json',
            text: '{"operationName":"GetWorkspace","variables":{"slug":"demo"},"query":"query GetWorkspace($slug: String!) { workspace(slug: $slug) { id name } }"}',
          },
        },
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/2',
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          cookies: [],
          content: {
            mimeType: 'application/json',
            text: '{"data":{"workspace":{"id":"ws_01","name":"Demo"}}}',
          },
        },
      },
    ],
  },
};

const BUILTIN_SAMPLE_OPENAPI = {
  openapi: '3.0.3',
  info: { title: 'PayDemo Checkout API', version: '1.4.0' },
  servers: [{ url: 'https://api.paydemo.invalid/v1' }],
  components: {
    securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } },
    schemas: {
      CheckoutSession: {
        type: 'object',
        required: ['id', 'status', 'amount_cents', 'currency'],
        properties: {
          id: { type: 'string', example: 'cs_demo_001' },
          status: { type: 'string', enum: ['open', 'paid', 'expired'] },
          amount_cents: { type: 'integer', example: 1900 },
          currency: { type: 'string', example: 'USD' },
        },
      },
    },
  },
  paths: {
    '/checkout/sessions': {
      get: {
        operationId: 'listCheckoutSessions',
        summary: 'List checkout sessions',
        responses: {
          200: {
            description: 'OK',
            content: {
              'application/json': {
                schema: { type: 'array', items: { $ref: '#/components/schemas/CheckoutSession' } },
              },
            },
          },
        },
      },
      post: {
        operationId: 'createCheckoutSession',
        summary: 'Create checkout session',
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['amount_cents', 'currency'],
                properties: { amount_cents: { type: 'integer' }, currency: { type: 'string' } },
              },
            },
          },
        },
        responses: {
          201: {
            description: 'Created',
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/CheckoutSession' } },
            },
          },
        },
      },
    },
    '/checkout/sessions/{sessionId}': {
      get: {
        operationId: 'getCheckoutSession',
        summary: 'Get checkout session by ID',
        parameters: [{ name: 'sessionId', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          200: {
            description: 'OK',
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/CheckoutSession' } },
            },
          },
        },
      },
    },
  },
};

const SAMPLE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfZGVtb18xMDAxIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzk2NTUwMDAwLCJleHAiOjE4OTY1NTAwMDB9.FAKE_SIG_DEMO_0001';
const SAMPLE_PROTO_HEX = '089601120b73656e736f725f6d61696e1a0c0a066465765f3031102a250000c841';

const state = {
  rawHar: null,
  redactedResult: null,
  parsedSafeHar: null,
  openApiSpec: null,
  lastExportText: '',
  lastExportFilename: 'protocollens_export.txt',
  lastDecodeJson: '',
};

const $ = (id) => document.getElementById(id);

function showStatus(msg, isError = false) {
  const bar = $('statusBar');
  bar.textContent = msg;
  bar.classList.toggle('error', isError);
  bar.classList.remove('hidden');
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function switchTab(tabName) {
  document.querySelectorAll('.tab').forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.panel').forEach((p) => {
    p.classList.toggle('hidden', p.id !== `panel-${tabName}`);
  });
}

function copyText(text, label = 'Copied') {
  if (!text) return;
  navigator.clipboard.writeText(text).then(
    () => showStatus(`${label} (${text.length} chars) to clipboard`),
    () => showStatus('Clipboard write blocked by browser context', true)
  );
}

function downloadText(text, filename, mime = 'text/plain;charset=utf-8') {
  if (!text) return;
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showStatus(`Downloaded ${filename} (${blob.size} bytes)`);
}

function processHar(rawHarObj, sourceLabel = 'HAR') {
  state.rawHar = rawHarObj;
  const includeEmails = $('optEmails').checked;
  const includeIpv4 = $('optIpv4').checked;
  const redacted = scanAndRedactHar(rawHarObj, { includeEmails, includeIpv4 });
  const parsed = parseHar(redacted.sanitizedHar);

  state.redactedResult = redacted;
  state.parsedSafeHar = parsed;

  $('stEntries').textContent = String(parsed.summary.totalEntries);
  $('stFindings').textContent = String(redacted.stats.totalFindings);
  $('stUnique').textContent = String(redacted.stats.uniqueSecrets);
  $('stGql').textContent = String(parsed.summary.graphqlCount);
  $('findingsBadge').textContent = `${redacted.stats.totalFindings} findings`;
  $('hostsBadge').textContent = parsed.summary.hosts.join(', ') || '—';

  const fList = $('findingsList');
  if (!redacted.findings.length) {
    fList.innerHTML = '<div class="empty-msg">No secrets detected with current rules.</div>';
  } else {
    fList.innerHTML = redacted.findings
      .map(
        (f) => `<div class="finding-row">
          <span class="badge">${escapeHtml(f.type)}</span>
          <div>
            <div class="finding-loc">#${f.entryIndex + 1} · ${escapeHtml(f.location)}</div>
            <div class="finding-sub">${escapeHtml(f.maskedPreview)} &rarr; <span class="finding-ph">${escapeHtml(f.placeholder)}</span></div>
          </div>
        </div>`
      )
      .join('');
  }

  const eList = $('entriesList');
  eList.innerHTML = parsed.entries
    .map(
      (e) => `<div class="entry-row">
        <span class="badge method">${escapeHtml(e.method)}</span>
        <span class="badge ${e.status >= 400 ? 'warn' : 'ok'}">${e.status}</span>
        <span class="entry-path" title="${escapeHtml(e.url)}">${escapeHtml(e.pathname)}</span>
        <span class="muted">${Math.round(e.time)}ms</span>
      </div>`
    )
    .join('');

  refreshExportView();
  showStatus(`Loaded ${sourceLabel}: ${parsed.summary.totalEntries} requests, ${redacted.stats.totalFindings} secrets redacted locally.`);
}

function processOpenApi(specObj, sourceLabel = 'OpenAPI') {
  const spec = parseOpenApi(specObj);
  state.openApiSpec = spec;
  $('specTitle').textContent = `${spec.title} (${spec.summary.endpointCount} endpoints)`;
  $('specVersion').textContent = `OpenAPI ${spec.specVersion} · v${spec.version}`;

  $('specEndpoints').innerHTML = spec.endpoints
    .map(
      (ep) => `<div class="entry-row">
        <span class="badge method">${escapeHtml(ep.method)}</span>
        <span class="entry-path" title="${escapeHtml(ep.summary)}">${escapeHtml(ep.path)}</span>
        <span class="muted">${escapeHtml(ep.operationId)}</span>
      </div>`
    )
    .join('');

  refreshExportView();
  showStatus(`Parsed ${sourceLabel}: ${spec.title} (${spec.summary.endpointCount} endpoints, ${spec.summary.schemaCount} schemas).`);
}

function refreshExportView() {
  const fmt = $('exportFormat').value;
  let out = '';
  let filename = 'protocollens_export.txt';

  try {
    if (fmt === 'safe-har') {
      if (!state.redactedResult) return;
      out = exportSanitizedHar(state.redactedResult);
      filename = 'sanitized.har';
    } else if (fmt === 'playwright') {
      if (!state.parsedSafeHar) return;
      out = exportPlaywrightTest(state.parsedSafeHar);
      filename = 'protocollens.spec.ts';
    } else if (fmt === 'pytest') {
      if (!state.parsedSafeHar) return;
      out = exportPytestHttpx(state.parsedSafeHar);
      filename = 'test_protocollens.py';
    } else if (fmt === 'curl') {
      if (!state.parsedSafeHar) return;
      out = exportCurl(state.parsedSafeHar, { shell: 'bash' });
      filename = 'replay.sh';
    } else if (fmt === 'curl-ps') {
      if (!state.parsedSafeHar) return;
      out = exportCurl(state.parsedSafeHar, { shell: 'powershell' });
      filename = 'replay.ps1';
    } else if (fmt === 'ts') {
      const src = state.openApiSpec || state.parsedSafeHar;
      if (!src) return;
      out = exportTypeScriptClient(src);
      filename = 'api_client.ts';
    } else if (fmt === 'mock') {
      const src = state.openApiSpec || state.parsedSafeHar;
      if (!src) return;
      out = exportMockServer(src);
      filename = 'mock_server.mjs';
    }

    state.lastExportText = out;
    state.lastExportFilename = filename;
    $('exportPreview').textContent = out;
    $('exportTitle').textContent = `Generated: ${filename}`;
    $('exportMeta').textContent = `${new Blob([out]).size} bytes`;
  } catch (err) {
    $('exportPreview').textContent = `// Export error: ${err.message}`;
  }
}

function runDecode(mode = 'auto') {
  const raw = $('decoderInput').value.trim();
  if (!raw) {
    showStatus('Paste a JWT, Protobuf hex/base64, or .proto schema first.', true);
    return;
  }
  const warnBox = $('decoderWarnings');
  warnBox.innerHTML = '';
  warnBox.classList.add('hidden');

  try {
    let result;
    let label = '';
    const looksLikeJwt = mode === 'jwt' || (mode === 'auto' && /^((Bearer\s+)?eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)$/.test(raw));
    const looksLikeProtoSchema = mode === 'auto' && /\b(syntax\s*=|message\s+\w+\s*\{|service\s+\w+\s*\{)/.test(raw);

    if (looksLikeJwt) {
      result = decodeJwt(raw);
      label = `JWT Decoded · Status: ${result.expiryStatus}`;
      if (result.warnings.length) {
        warnBox.innerHTML = result.warnings
          .map((w) => `<div class="warn-item ${escapeHtml(w.severity)}"><strong>${escapeHtml(w.code)}</strong>: ${escapeHtml(w.message)}</div>`)
          .join('');
        warnBox.classList.remove('hidden');
      }
    } else if (looksLikeProtoSchema) {
      result = parseProtoSchema(raw);
      label = `.proto Schema · ${result.messages.length} messages, ${result.services.length} services`;
    } else {
      result = decodeProtobufWire(raw);
      label = `Protobuf Wire (${result.encoding}) · ${result.byteLength} bytes, ${result.fields.length} top fields`;
    }

    const formatted = JSON.stringify(result, null, 2);
    state.lastDecodeJson = formatted;
    $('decoderModeLabel').textContent = label;
    $('decoderMeta').textContent = `${formatted.length} chars`;
    $('decoderOutput').textContent = formatted;
    showStatus(label);
  } catch (err) {
    $('decoderOutput').textContent = `Decode error: ${err.message}`;
    showStatus(`Decode failed: ${err.message}`, true);
  }
}

function handleUploadedFile(file) {
  const reader = new FileReader();
  reader.onload = () => {
    const text = String(reader.result || '');
    try {
      if (file.name.endsWith('.proto')) {
        $('decoderInput').value = text;
        switchTab('decoder');
        runDecode('auto');
        return;
      }
      const json = JSON.parse(text);
      if (json.openapi || json.swagger) {
        processOpenApi(json, file.name);
        switchTab('openapi');
      } else if (json.log && Array.isArray(json.log.entries)) {
        processHar(json, file.name);
        switchTab('sanitizer');
      } else {
        throw new Error('JSON is neither HAR 1.2 nor OpenAPI 3.x / Swagger 2.0');
      }
    } catch (err) {
      showStatus(`Failed to load ${file.name}: ${err.message}`, true);
    }
  };
  reader.readAsText(file);
}

// Wire events
document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

$('btnLoadSample').addEventListener('click', () => {
  processHar(BUILTIN_SAMPLE_HAR, 'Built-in Checkout + GraphQL Sample');
  switchTab('sanitizer');
});

$('btnLoadSampleSpec').addEventListener('click', () => {
  processOpenApi(BUILTIN_SAMPLE_OPENAPI, 'Built-in Payments OpenAPI');
});

$('fileInput').addEventListener('change', (e) => {
  const file = e.target.files?.[0];
  if (file) handleUploadedFile(file);
  e.target.value = '';
});

const dropZone = $('dropZone');
dropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropZone.classList.add('dragover');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropZone.classList.remove('dragover');
  const file = e.dataTransfer?.files?.[0];
  if (file) handleUploadedFile(file);
});

$('optEmails').addEventListener('change', () => {
  if (state.rawHar) processHar(state.rawHar, 'Current HAR');
});
$('optIpv4').addEventListener('change', () => {
  if (state.rawHar) processHar(state.rawHar, 'Current HAR');
});

$('btnCopySafeHar').addEventListener('click', () => {
  if (!state.redactedResult) return showStatus('Load a HAR first', true);
  copyText(exportSanitizedHar(state.redactedResult), 'Copied safe HAR');
});
$('btnDlSafeHar').addEventListener('click', () => {
  if (!state.redactedResult) return showStatus('Load a HAR first', true);
  downloadText(exportSanitizedHar(state.redactedResult), 'sanitized.har', 'application/json');
});

$('exportFormat').addEventListener('change', refreshExportView);
$('btnCopyExport').addEventListener('click', () => copyText(state.lastExportText, `Copied ${state.lastExportFilename}`));
$('btnDlExport').addEventListener('click', () => downloadText(state.lastExportText, state.lastExportFilename));

$('btnSampleJwt').addEventListener('click', () => {
  $('decoderInput').value = SAMPLE_JWT;
  runDecode('jwt');
});
$('btnSampleProto').addEventListener('click', () => {
  $('decoderInput').value = SAMPLE_PROTO_HEX;
  runDecode('proto');
});
$('btnDecodeAuto').addEventListener('click', () => runDecode('auto'));
$('btnDecodeJwt').addEventListener('click', () => runDecode('jwt'));
$('btnDecodeProto').addEventListener('click', () => runDecode('proto'));
$('btnCopyDecode').addEventListener('click', () => copyText(state.lastDecodeJson, 'Copied decoded JSON'));

$('btnSpecToTs').addEventListener('click', () => {
  if (!state.openApiSpec) processOpenApi(BUILTIN_SAMPLE_OPENAPI, 'Built-in Payments OpenAPI');
  $('exportFormat').value = 'ts';
  refreshExportView();
  switchTab('export');
});
$('btnSpecToMock').addEventListener('click', () => {
  if (!state.openApiSpec) processOpenApi(BUILTIN_SAMPLE_OPENAPI, 'Built-in Payments OpenAPI');
  $('exportFormat').value = 'mock';
  refreshExportView();
  switchTab('export');
});

// Listen for context menu selection decode
if (typeof chrome !== 'undefined' && chrome.storage?.local) {
  chrome.storage.local.get(['pendingDecode'], (res) => {
    if (res?.pendingDecode?.text) {
      $('decoderInput').value = res.pendingDecode.text;
      switchTab('decoder');
      runDecode('auto');
      chrome.storage.local.remove('pendingDecode');
    }
  });
  chrome.runtime?.onMessage?.addListener((msg) => {
    if (msg?.type === 'PROTOCOLLENS_DECODE' && msg.payload?.text) {
      $('decoderInput').value = msg.payload.text;
      switchTab('decoder');
      runDecode('auto');
    }
  });
}
