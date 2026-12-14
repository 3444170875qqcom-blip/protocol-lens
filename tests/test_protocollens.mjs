#!/usr/bin/env node
/**
 * ProtocolLens v0.5.1 — Comprehensive Zero-Dependency Test Suite
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { webcrypto } from 'node:crypto';

import { parseHar, scanAndRedactHar } from '../extension/lib/har_parser.js';
import * as harTools from '../extension/lib/har_parser.js';
import * as exporters from '../extension/lib/exporter.js';
import { decodeJwt, decodeProtobufWire, parseProtoSchema, parseOpenApi } from '../extension/lib/spec_parser.js';
import {
  exportSanitizedHar,
  exportCurl,
  exportPlaywrightTest,
  exportPytestHttpx,
  exportTypeScriptClient,
  exportMockServer,
} from '../extension/lib/exporter.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const SAMPLES = path.join(ROOT, 'samples');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    const result = fn();
    if (result instanceof Promise) await result;
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}\n        ${err.message}`);
  }
}

console.log('ProtocolLens v0.5.1 Test Suite\n');

test('landing engine matches the extension byte-for-byte and keeps checkout and legal links', () => {
  const landing = fs.readFileSync(path.join(ROOT, 'landing', 'index.html'), 'utf8');
  for (const productId of ['pdt_0NtZq5gIpFCj46U1qEk6e', 'pdt_0NtZr8Dj6ZmlkQDWCvmgj']) {
    assert.ok(landing.includes(`href="https://checkout.dodopayments.com/buy/${productId}?quantity=1"`),
      `Missing live checkout URL for ${productId}`);
  }
  for (const page of ['privacy.html', 'terms.html']) {
    assert.ok(landing.includes(`href="./${page}"`), `Missing link to ${page}`);
  }
  for (const file of ['har_parser.js', 'spec_parser.js', 'exporter.js']) {
    const extension = fs.readFileSync(path.join(ROOT, 'extension', 'lib', file));
    const web = fs.readFileSync(path.join(ROOT, 'landing', 'engine', file));
    assert.ok(web.equals(extension), `landing/engine/${file} differs from extension/lib/${file}`);
  }
});

// 1. HAR parsing & deterministic redaction across all 3 synthetic samples
test('checkout_webhook.har: parses cleanly and redacts 100% of synthetic secrets deterministically', () => {
  const raw = fs.readFileSync(path.join(SAMPLES, 'checkout_webhook.har'), 'utf8');
  const parsedRaw = parseHar(raw);
  assert.equal(parsedRaw.entries.length, 3);
  assert.equal(parsedRaw.summary.hosts[0], 'api.paydemo.invalid');

  const res = scanAndRedactHar(raw);
  assert.ok(res.stats.totalFindings >= 10, `Expected >= 10 findings, got ${res.stats.totalFindings}`);
  const safeStr = exportSanitizedHar(res);

  const forbidden = [
    'sk_test_FAKE_DEMO_000000000000',
    'FAKE_SIG_CHECKOUT_0001',
    'sess_FAKE_CHECKOUT_998877',
    'whsec_FAKE_DEMO_SECRET_112233',
    'cs_secret_FAKE_DEMO_445566',
    'AKIAIOSFODNN7DEMO000',
    'ghp_FakeDemoToken00000000000000000000',
    'csrf_FAKE_TOKEN_776655',
  ];
  for (const secret of forbidden) {
    assert.ok(!safeStr.includes(secret), `Raw secret leaked into sanitized HAR: ${secret}`);
  }

  // Verify deterministic correlation across entry 0 and entry 1 for the repeated JWT & session cookie
  const safeParsed = parseHar(res.sanitizedHar);
  const auth0 = safeParsed.entries[0].headerMap.authorization;
  const auth1 = safeParsed.entries[1].headerMap.authorization;
  assert.equal(auth0, auth1, 'Repeated JWT across entries must share identical deterministic placeholder');
  assert.match(auth0, /<REDACTED_JWT_\d+>/);
});

test('checkout_webhook.har: optional email & IPv4 redaction toggles work', () => {
  const raw = fs.readFileSync(path.join(SAMPLES, 'checkout_webhook.har'), 'utf8');
  const res = scanAndRedactHar(raw, { includeEmails: true, includeIpv4: true });
  const safeStr = exportSanitizedHar(res);
  assert.ok(!safeStr.includes('buyer@example.invalid'), 'Email should be redacted when includeEmails=true');
  assert.ok(!safeStr.includes('203.0.113.42'), 'IPv4 should be redacted when includeIpv4=true');
  assert.ok(safeStr.includes('<REDACTED_EMAIL_1>'));
  assert.ok(safeStr.includes('<REDACTED_IPV4_1>'));
});

test('oauth2_pkce_login.har: parses OAuth2 flow and removes all tokens/secrets/cookies', () => {
  const raw = fs.readFileSync(path.join(SAMPLES, 'oauth2_pkce_login.har'), 'utf8');
  const parsed = parseHar(raw);
  assert.equal(parsed.entries.length, 3);

  const res = scanAndRedactHar(raw);
  assert.ok(res.stats.totalFindings >= 8);
  const safeStr = exportSanitizedHar(res);
  const forbidden = [
    'FAKE_OAUTH_SID_11223344',
    'authcode_FAKE_001',
    'cli_sec_FAKE_OAUTH_9900',
    'verifier_FAKE_PKCE_5544332211',
    'FAKE_RSA_SIG_DEMO_002',
    'rt_FAKE_REFRESH_TOKEN_88776655',
  ];
  for (const secret of forbidden) {
    assert.ok(!safeStr.includes(secret), `OAuth secret leaked: ${secret}`);
  }
});

test('graphql_workspace.har: detects GraphQL ops and redacts auth + mutation password', () => {
  const raw = fs.readFileSync(path.join(SAMPLES, 'graphql_workspace.har'), 'utf8');
  const res = scanAndRedactHar(raw);
  const parsed = parseHar(res.sanitizedHar);
  assert.equal(parsed.graphqlOps.length, 2);
  assert.equal(parsed.graphqlOps[0].operationType, 'query');
  assert.equal(parsed.graphqlOps[0].operationName, 'GetWorkspaceProjects');
  assert.equal(parsed.graphqlOps[1].operationType, 'mutation');
  assert.equal(parsed.graphqlOps[1].operationName, 'RotateWebhookSecret');

  const safeStr = exportSanitizedHar(res);
  for (const secret of ['FAKE_BEARER_GQL_SESSION_443322', 'rk_test_FAKE_GQL_KEY_11223344', 'FakePass!Demo2026']) {
    assert.ok(!safeStr.includes(secret), `GraphQL secret leaked: ${secret}`);
  }
});

// 2. All 6 exporters + node --check validation on generated mock_server.mjs
test('All 6 exporters produce valid non-empty code from sanitized HAR & mock passes node --check', () => {
  const raw = fs.readFileSync(path.join(SAMPLES, 'checkout_webhook.har'), 'utf8');
  const scan = scanAndRedactHar(raw);
  const parsed = parseHar(scan.sanitizedHar);

  const safeHar = exportSanitizedHar(scan);
  assert.ok(JSON.parse(safeHar).log.entries.length === 3);

  const curlBash = exportCurl(parsed, { shell: 'bash' });
  assert.ok(curlBash.includes('curl -X POST'));
  assert.ok(!curlBash.includes('sk_test_FAKE_DEMO_000000000000'));

  const curlPs = exportCurl(parsed, { shell: 'powershell' });
  assert.ok(curlPs.includes('curl.exe -X POST'));

  const pw = exportPlaywrightTest(parsed);
  assert.ok(pw.includes("import { test, expect } from '@playwright/test';"));
  assert.ok(pw.includes('expect(response.status()).toBe(201);'));

  const py = exportPytestHttpx(parsed);
  assert.ok(py.includes('import httpx'));
  assert.ok(py.includes('assert resp.status_code == 201'));

  const ts = exportTypeScriptClient(parsed);
  assert.ok(ts.includes('export class CapturedApiClient'));
  assert.ok(ts.includes('export interface'));

  const mockCode = exportMockServer(parsed, { port: 4019 });
  assert.ok(mockCode.includes("import http from 'node:http';"));
  const tmpFile = path.join(os.tmpdir(), `protocollens_mock_har_${process.pid}.mjs`);
  fs.writeFileSync(tmpFile, mockCode, 'utf8');
  try {
    execFileSync(process.execPath, ['--check', tmpFile], { stdio: 'pipe' });
  } finally {
    fs.unlinkSync(tmpFile);
  }
});

// 3. Offline JWT decoder
test('decodeJwt: decodes valid token claims & flags alg:none + empty signature', () => {
  const validJwt =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfZGVtb18xMDAxIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzk2NTUwMDAwLCJleHAiOjE4OTY1NTAwMDB9.FAKE_SIG_DEMO_0001';
  const dec = decodeJwt(validJwt, { nowMs: 1800000000 * 1000 });
  assert.equal(dec.header.alg, 'HS256');
  assert.equal(dec.payload.sub, 'usr_demo_1001');
  assert.equal(dec.expiryStatus, 'valid');
  assert.ok(dec.timestamps.exp.iso.startsWith('2030-'));

  const noneJwt =
    'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhdHRhY2tlciIsImV4cCI6MTYwMDAwMDAwMH0.';
  const decNone = decodeJwt(noneJwt, { nowMs: 1800000000 * 1000 });
  assert.equal(decNone.expiryStatus, 'expired');
  const codes = decNone.warnings.map((w) => w.code);
  assert.ok(codes.includes('ALG_NONE'));
  assert.ok(codes.includes('EMPTY_SIGNATURE'));
  assert.ok(codes.includes('TOKEN_EXPIRED'));
});

// 4. Schema-less Protobuf wire decoder (varint, string, nested submessage, 32-bit float, 64-bit double)
test('decodeProtobufWire: decodes varint, UTF-8, recursive nested message, float32, and float64', () => {
  // Matches telemetry.proto TelemetryFrame:
  // f1 (varint)=150: 08 96 01
  // f2 (string)="sensor_main": 12 0b 73656e736f725f6d61696e
  // f3 (nested DeviceMeta { f1="dev_01", f2=42 }): 1a 0a 0a 06 6465765f3031 10 2a
  // f4 (fixed32 float)=25.0 (0x41c80000 LE = 0000c841): 25 0000c841
  // f5 (fixed64 double)=3.25 (0x400a000000000000 LE = 0000000000000a40): 29 0000000000000a40
  const hex = '089601120b73656e736f725f6d61696e1a0a0a066465765f3031102a250000c841290000000000000a40';
  const dec = decodeProtobufWire(hex, { encoding: 'hex' });
  assert.equal(dec.fields.length, 5);
  assert.equal(dec.fields[0].value.uint64, '150');
  assert.equal(dec.fields[1].value.utf8, 'sensor_main');
  assert.ok(Array.isArray(dec.fields[2].value.nested), 'Expected nested submessage');
  assert.equal(dec.fields[2].value.nested[0].value.utf8, 'dev_01');
  assert.equal(dec.fields[2].value.nested[1].value.uint64, '42');
  assert.equal(dec.fields[3].value.float, 25);
  assert.equal(dec.fields[4].value.double, 3.25);

  // Also test base64 auto-detection
  const b64 = Buffer.from(hex, 'hex').toString('base64');
  const decB64 = decodeProtobufWire(b64, { encoding: 'base64' });
  assert.equal(decB64.fields.length, 5);
  assert.equal(decB64.fields[1].value.utf8, 'sensor_main');
});

// 5. .proto schema parser
test('parseProtoSchema: parses telemetry.proto messages, enums, maps, and gRPC RPCs', () => {
  const src = fs.readFileSync(path.join(SAMPLES, 'telemetry.proto'), 'utf8');
  const parsed = parseProtoSchema(src);
  assert.equal(parsed.syntax, 'proto3');
  assert.equal(parsed.package, 'protocollens.telemetry.v1');
  assert.equal(parsed.enums.length, 1);
  assert.equal(parsed.enums[0].values.length, 4);
  assert.equal(parsed.messages.length, 3);
  assert.equal(parsed.services.length, 1);
  assert.equal(parsed.services[0].rpcs.length, 2);
  assert.equal(parsed.services[0].rpcs[1].requestStreaming, true);
});

// 6. OpenAPI 3.0 parser + TS client + mock server node --check
test('parseOpenApi: parses payments_openapi.json and exports valid TS client & Node mock', () => {
  const raw = fs.readFileSync(path.join(SAMPLES, 'payments_openapi.json'), 'utf8');
  const spec = parseOpenApi(raw);
  assert.equal(spec.summary.endpointCount, 6);
  assert.equal(spec.summary.schemaCount, 4);
  assert.equal(spec.summary.securitySchemeCount, 2);

  const ts = exportTypeScriptClient(spec);
  assert.ok(ts.includes('export interface CheckoutSession'));
  assert.ok(ts.includes('async createCheckoutSession('));
  assert.ok(ts.includes('async getCheckoutSession(params: { sessionId: string }'));

  const mockCode = exportMockServer(spec, { port: 4020 });
  assert.ok(mockCode.includes('/checkout/sessions/:sessionId'));
  const tmpFile = path.join(os.tmpdir(), `protocollens_mock_openapi_${process.pid}.mjs`);
  fs.writeFileSync(tmpFile, mockCode, 'utf8');
  try {
    execFileSync(process.execPath, ['--check', tmpFile], { stdio: 'pipe' });
  } finally {
    fs.unlinkSync(tmpFile);
  }
});

// 7. CLI smoke tests
test('CLI: sanitize, export, decode-jwt, decode-proto, and inspect commands exit 0', () => {
  const cli = path.join(ROOT, 'bin', 'protocollens.mjs');
  const harPath = path.join(SAMPLES, 'checkout_webhook.har');
  const specPath = path.join(SAMPLES, 'payments_openapi.json');
  const protoPath = path.join(SAMPLES, 'telemetry.proto');

  const outSan = execFileSync(process.execPath, [cli, 'sanitize', harPath], { encoding: 'utf8' });
  assert.ok(!outSan.includes('sk_test_FAKE_DEMO_000000000000'));
  assert.ok(outSan.includes('<REDACTED_JWT_1>'));

  const outPw = execFileSync(process.execPath, [cli, 'export', harPath, '--format', 'playwright'], { encoding: 'utf8' });
  assert.ok(outPw.includes('@playwright/test'));

  const outJwt = execFileSync(
    process.execPath,
    [cli, 'decode-jwt', 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.'],
    { encoding: 'utf8' }
  );
  assert.ok(JSON.parse(outJwt).warnings.some((w) => w.code === 'ALG_NONE'));

  const outProto = execFileSync(
    process.execPath,
    [cli, 'decode-proto', '089601120b73656e736f725f6d61696e'],
    { encoding: 'utf8' }
  );
  assert.equal(JSON.parse(outProto).fields[1].value.utf8, 'sensor_main');

  const outInspectSpec = execFileSync(process.execPath, [cli, 'inspect', specPath], { encoding: 'utf8' });
  assert.equal(JSON.parse(outInspectSpec).summary.endpointCount, 6);

  const outInspectProto = execFileSync(process.execPath, [cli, 'inspect', protoPath], { encoding: 'utf8' });
  assert.equal(JSON.parse(outInspectProto).messages.length, 3);
});

// 8. MCP stdio JSON-RPC 2.0 server test
test('MCP stdio server: initialize, tools/list, and tools/call for all 4 tools', () => {
  const mcp = path.join(ROOT, 'bin', 'protocollens-mcp.mjs');
  const sampleHar = fs.readFileSync(path.join(SAMPLES, 'checkout_webhook.har'), 'utf8');

  const messages = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'sanitize_har', arguments: { har_json: sampleHar } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'export_from_har', arguments: { har_json: sampleHar, format: 'pytest' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'decode_jwt', arguments: { token: 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c3JfMSJ9.' } } },
    { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'decode_protobuf_hex', arguments: { payload: '089601120b73656e736f725f6d61696e' } } },
  ];

  const proc = spawnSync(process.execPath, [mcp], {
    input: messages.map((m) => JSON.stringify(m)).join('\n') + '\n',
    encoding: 'utf8',
    timeout: 10000,
  });

  assert.equal(proc.status, 0, `MCP exited with ${proc.status}: ${proc.stderr}`);
  const replies = proc.stdout.trim().split(/\r?\n/).map((line) => JSON.parse(line));
  assert.equal(replies.length, 6);

  assert.equal(replies[0].result.serverInfo.name, 'protocollens-mcp');
  assert.deepEqual(replies[1].result.tools.map((tool) => tool.name).filter((name) => name !== 'infer_openapi'),
    ['sanitize_har', 'prepare_ai_debug_bundle', 'export_from_har', 'decode_jwt', 'decode_protobuf_hex']);

  const sanRes = JSON.parse(replies[2].result.content[0].text);
  assert.ok(sanRes.stats.totalFindings >= 10);
  assert.ok(!sanRes.sanitized_har_json.includes('sk_test_FAKE_DEMO_000000000000'));

  const expRes = JSON.parse(replies[3].result.content[0].text);
  assert.ok(expRes.output.includes('import httpx'));

  const jwtRes = JSON.parse(replies[4].result.content[0].text);
  assert.ok(jwtRes.warnings.some((w) => w.code === 'ALG_NONE'));

  const protoRes = JSON.parse(replies[5].result.content[0].text);
  assert.equal(protoRes.fields[1].value.utf8, 'sensor_main');
});

const OPAQUE = 'aZ7mX0eQ4vY2uD8wT6nR1kB5pL9sG3hJ';
const UUID = '550e8400-e29b-41d4-a716-446655440000';
const makeHar = (...entries) => ({
  log: { version: '1.2', entries: entries.map(({ request, response }) => ({
    request: { method: 'GET', url: 'https://api.example.invalid/', headers: [], ...request },
    response: { status: 200, headers: [], ...response },
  })) },
});
const jsonBody = (data) => ({ mimeType: 'application/json', text: JSON.stringify(data) });
const scan = (har, options) => scanAndRedactHar(har, options).sanitizedHar;
const cliPath = path.join(ROOT, 'bin', 'protocollens.mjs');
const runCli = (...args) => spawnSync(process.execPath, [cliPath, ...args], { encoding: 'utf8', timeout: 10000 });

function withTempFiles(files, run) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'protocollens-test-'));
  try {
    for (const [name, data] of Object.entries(files)) {
      fs.writeFileSync(path.join(dir, name), typeof data === 'string' ? data : JSON.stringify(data));
    }
    return run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('Shannon entropy computes bits per character and correlates opaque values across surfaces', () => {
  assert.equal(harTools.computeShannonEntropy(''), 0);
  assert.equal(harTools.computeShannonEntropy('abcdabcd'), 2);
  assert.equal(harTools.computeShannonEntropy('aaaaaa'), 0);
  assert.ok(harTools.computeShannonEntropy(OPAQUE) >= 4.2);
  const result = scan(makeHar({
    request: { url: `https://api.example.invalid/?cursor=${OPAQUE}`, headers: [{ name: 'X-Unknown', value: OPAQUE }] },
    response: { content: jsonBody({ data: [OPAQUE] }) },
  }));
  const [entry] = result.log.entries;
  const value = entry.request.headers[0].value;
  assert.match(value, /^<REDACTED_ENTROPY_\d+>$/);
  assert.equal(new URL(entry.request.url).searchParams.get('cursor'), value);
  assert.equal(JSON.parse(entry.response.content.text).data[0], value);
});

test('entropy guards preserve URLs, UUIDs, ISO timestamps, MIME types, and prose', () => {
  const values = [
    'https://data.example.invalid/routes/WorkspaceHistory20261208?limit=10',
    UUID, '2026-12-08T12:34:56.123456+08:00',
    'application/vnd.example.workspace-v21+json', 'This sentence includes 24 symbols and mixed CASE.',
  ];
  const result = scan(makeHar({ request: {
    headers: values.map((value) => ({ name: 'X-Example', value })),
    postData: jsonBody(values),
  } }));
  const request = result.log.entries[0].request;
  assert.deepEqual(request.headers.map(({ value }) => value), values);
  assert.deepEqual(JSON.parse(request.postData.text), values);
});

test('policy controls entropy and resolves deny, allow, custom patterns, and PII', () => {
  const result = scan(makeHar({ request: { postData: jsonBody({
    opaque: OPAQUE, password: 'public-label', internal: { nested: ['low+value', 932715] },
    marker: ['QA-SECRET-1234', 'qa-secret-5678'], contact: 'person@example.invalid', ip: '203.0.113.14',
    address: '2001:db8::7',
  }) } }), { policy: {
    customPatterns: [{ name: 'team_key', regex: 'qa-secret-[0-9]{4}', flags: 'i' }],
    allowKeys: ['PASSWORD', 'internal', 'marker'], denyKeys: ['INTERNAL'],
    entropyThreshold: 6, redactEmails: true, redactIps: true,
  } });
  const body = JSON.parse(result.log.entries[0].request.postData.text);
  assert.equal(body.opaque, OPAQUE);
  assert.equal(body.password, 'public-label');
  assert.match(body.internal.nested[0], /^<REDACTED_SECRET_\d+>$/);
  assert.match(body.internal.nested[1], /^<REDACTED_SECRET_\d+>$/);
  assert.deepEqual(body.marker, ['<REDACTED_TEAM_KEY_1>', '<REDACTED_TEAM_KEY_2>']);
  assert.equal(body.contact, '<REDACTED_EMAIL_1>');
  assert.equal(body.ip, '<REDACTED_IPV4_1>');
  assert.equal(body.address, '<REDACTED_IPV6_1>');
});

test('entropy can be disabled and allowed keys still receive the secret sweep', () => {
  const result = scan(makeHar({ request: { postData: jsonBody({
    cursor: OPAQUE, password: 'a low entropy credential', label: 'a low entropy credential',
  }) } }), { detectEntropy: false, policy: { allowKeys: ['label'] } });
  const body = JSON.parse(result.log.entries[0].request.postData.text);
  assert.equal(body.cursor, OPAQUE);
  assert.match(body.password, /^<REDACTED_PASSWORD_\d+>$/);
  assert.equal(body.label, body.password);
});

test('allowed JSON arrays scope entropy while nested deny rules still apply', () => {
  const result = scan(makeHar({ request: { postData: jsonBody({
    markers: [OPAQUE, { privateLabel: 'fixture credential' }],
  }) } }), { policy: { allowKeys: ['MARKERS'], denyKeys: ['PRIVATELABEL'] } });
  assert.deepEqual(JSON.parse(result.log.entries[0].request.postData.text), {
    markers: [OPAQUE, { privateLabel: '<REDACTED_SECRET_1>' }],
  });
});

test('invalid policies are rejected without printing their contents', () => {
  const har = makeHar({});
  assert.throws(() => scan(har, { policy: { customPatterns: [{ name: 'bad', regex: '[private-pattern' }] } }),
    /^Error: Invalid regex or flags for policy.customPatterns\[0\]$/);
  assert.throws(() => scan(har, { policy: { entropyThreshold: -1 } }), /policy\.entropyThreshold/);
  assert.throws(() => scan(har, { policy: { denyKeys: 'token' } }), /policy\.denyKeys/);
});

test('form-urlencoded duplicates and relative redirects preserve delimiters while sweeping encoded secrets', () => {
  const secret = 'low+key/&"\\value';
  const encoded = encodeURIComponent(secret);
  const doubleEncoded = encodeURIComponent(encoded);
  const mixedEncoded = encoded.replace(/%[A-F0-9]{2}/g, (part) => part.toLowerCase()).replace('low', '%6cow');
  const url = `../finish?note=${doubleEncoded}&amp=a%26b&note=public#echo=${mixedEncoded}`;
  const result = scan(makeHar({
    request: { postData: { mimeType: 'application/x-www-form-urlencoded', text: `password=${encoded}&note=left&note=${mixedEncoded}` } },
    response: { headers: [{ name: 'Location', value: url }], redirectURL: url },
  }));
  const [entry] = result.log.entries;
  const body = new URLSearchParams(entry.request.postData.text);
  const placeholder = body.get('password');
  assert.match(placeholder, /^<REDACTED_PASSWORD_\d+>$/);
  assert.deepEqual(body.getAll('note'), ['left', placeholder]);
  assert.equal(entry.response.headers[0].value, entry.response.redirectURL);
  assert.ok(entry.response.redirectURL.startsWith('../finish?'));
  const location = new URL(entry.response.redirectURL, 'https://api.example.invalid/');
  assert.deepEqual(location.searchParams.getAll('note'), [placeholder, 'public']);
  assert.equal(location.searchParams.get('amp'), 'a&b');
  assert.equal(new URLSearchParams(location.hash.slice(1)).get('echo'), placeholder);
});

test('multipart redaction keeps boundaries and removes credentials from both HAR representations', () => {
  const secret = 'form+credential';
  const text = '--example-boundary\r\nContent-Disposition: form-data; name="password"\r\n\r\n' + secret
    + '\r\n--example-boundary\r\nContent-Disposition: form-data; name="note"\r\n\r\ncopy='
    + encodeURIComponent(secret) + '\r\n--example-boundary--\r\n';
  const result = scan(makeHar({ request: { postData: {
    mimeType: 'multipart/form-data; boundary="example-boundary"', text,
    params: [{ name: 'password', value: secret }, { name: 'note', value: 'public' }],
  } } }));
  const postData = result.log.entries[0].request.postData;
  assert.match(postData.params[0].value, /^<REDACTED_PASSWORD_\d+>$/);
  assert.ok(postData.text.includes(`\r\n\r\n${postData.params[0].value}\r\n--example-boundary`));
  assert.ok(postData.text.endsWith('--example-boundary--\r\n'));
  assert.ok(postData.text.includes(`copy=${encodeURIComponent(postData.params[0].value)}`));
  assert.ok(!postData.text.includes(secret));
});

test('multipart boundaries that duplicate a credential are replaced consistently', () => {
  const boundary = 'fixture-boundary-credential';
  const contentType = 'multipart/form-data; boundary=' + boundary;
  const result = scan(makeHar({ request: { headers: [{ name: 'Content-Type', value: contentType }], postData: {
    mimeType: contentType,
    text: `--${boundary}\r\nContent-Disposition: form-data; name="password"\r\n\r\n${boundary}\r\n--${boundary}--\r\n`,
  } } }));
  const request = result.log.entries[0].request;
  assert.ok(!JSON.stringify(request).includes(boundary));
  const next = request.postData.mimeType.split('boundary=')[1];
  assert.equal(next, 'REDACTED_PASSWORD_1');
  assert.equal(request.headers[0].value, request.postData.mimeType);
  assert.equal(request.postData.text, `--${next}\r\nContent-Disposition: form-data; name="password"\r\n\r\n<REDACTED_PASSWORD_1>\r\n--${next}--\r\n`);
});

test('Set-Cookie redacts values and extension attributes while preserving standard attributes', () => {
  const secret = 'cookie+credential';
  const result = scan(makeHar({
    response: { headers: [{ name: 'Set-Cookie',
      value: `sid="${secret}"; Path=/user/${encodeURIComponent(secret)}; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Secure; HttpOnly; SameSite=Lax; Widget=low-value, extra=second-cookie; Path=/` }],
    cookies: [{ name: 'sid', value: secret, path: '/' }] },
  }));
  const response = result.log.entries[0].response;
  assert.equal(response.cookies[0].value, '<REDACTED_COOKIE_1>');
  assert.equal(response.headers[0].value, 'sid="<REDACTED_COOKIE_1>"; Path=/user/%3CREDACTED_COOKIE_1%3E; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Secure; HttpOnly; SameSite=Lax; Widget=<REDACTED_COOKIE_2>, extra=<REDACTED_COOKIE_3>; Path=/');
});

test('deep JSON and copied escaped secrets survive a structural sweep without mutating input', () => {
  const secret = 'escape+"\\\ncredential';
  const content = { echo: `prefix ${secret} suffix`, [secret]: 'key copy' };
  const har = makeHar({ response: { content: jsonBody(content) } }, {
    request: { postData: { mimeType: 'application/json', text: '['.repeat(1800) + JSON.stringify({ password: secret }) + ']'.repeat(1800) } },
  });
  har.comment = `copy ${secret}`;
  const result = scanAndRedactHar(har);
  const [first, second] = result.sanitizedHar.log.entries;
  const scrubbed = JSON.parse(first.response.content.text);
  assert.equal(scrubbed.echo, 'prefix <REDACTED_PASSWORD_1> suffix');
  assert.equal(scrubbed['<REDACTED_PASSWORD_1>'], 'key copy');
  let nested = JSON.parse(second.request.postData.text);
  for (let depth = 0; depth < 1800; depth++) nested = nested[0];
  assert.equal(nested.password, '<REDACTED_PASSWORD_1>');
  assert.equal(result.sanitizedHar.comment, 'copy <REDACTED_PASSWORD_1>');
  assert.equal(har.comment, `copy ${secret}`);
  assert.deepEqual(scan(result.sanitizedHar), result.sanitizedHar);
});

test('base64 HAR JSON content is sanitized in decoded form', () => {
  const content = jsonBody({ password: 'base64 demo secret' });
  content.text = Buffer.from(content.text).toString('base64');
  content.encoding = 'base64';
  const result = scan(makeHar({ response: { content } }));
  const safe = result.log.entries[0].response.content;
  assert.equal(safe.encoding, 'base64');
  assert.deepEqual(JSON.parse(Buffer.from(safe.text, 'base64').toString('utf8')), { password: '<REDACTED_PASSWORD_1>' });
});

test('encoded credentials correlate with raw metadata and JSON key collisions retain both values', () => {
  const secret = 'qa+test/copy!';
  const expected = '<REDACTED_QUERY_SECRET_1>';
  const result = scan(makeHar({
    request: { url: 'https://api.example.invalid/?token=' + encodeURIComponent(encodeURIComponent(secret)) },
    response: { content: jsonBody({ [secret]: 1, [expected]: 2, echo: secret }) },
  }));
  const entry = result.log.entries[0];
  assert.equal(new URL(entry.request.url).searchParams.get('token'), expected);
  const body = JSON.parse(entry.response.content.text);
  assert.equal(body.echo, expected);
  assert.deepEqual(Object.entries(body).filter(([name]) => name !== 'echo').map(([, value]) => value).sort(), [1, 2]);
  assert.ok(!JSON.stringify(result).includes(secret));
});

test('form detection works without a MIME type and policy scans unstructured metadata', () => {
  const har = makeHar({ request: { postData: { text: 'password=plain-credential&note=public' } } });
  har.log._vendor = { contact: 'person@example.invalid', password: 'metadata credential' };
  const result = scan(har, { policy: { redactEmails: true } });
  const params = new URLSearchParams(result.log.entries[0].request.postData.text);
  assert.equal(params.get('password'), '<REDACTED_PASSWORD_1>');
  assert.equal(params.get('note'), 'public');
  assert.deepEqual(result.log._vendor, { contact: '<REDACTED_EMAIL_1>', password: '<REDACTED_PASSWORD_2>' });
});

test('malformed HAR and structured bodies fail without echoing raw content', () => {
  for (const input of ['{"password":"fixture-private",', null, { log: { entries: [null] } },
    makeHar({ request: { headers: [{ name: 'authorization', value: { token: 'fixture-private' } }] } }),
  ]) {
    for (const action of [parseHar, scanAndRedactHar]) assert.throws(() => action(input), /^Error: Invalid HAR 1\.2/);
  }
  const result = scan(makeHar({ request: { postData: {
    mimeType: 'application/json', text: '{"password":"fixture-private"',
  } } }));
  assert.match(result.log.entries[0].request.postData.text, /^<REDACTED_BODY_\d+>$/);
});

function contractFixture() {
  return makeHar({
    request: {
      method: 'POST', url: `https://api.example.invalid/items/31/related/${UUID}?page=2&tag=a&tag=b`,
      headers: [{ name: 'Authorization', value: `Bearer ${OPAQUE}` }, { name: 'X-Trace', value: 'trace-a' }],
      postData: jsonBody({ amount: 12, metadata: { paid: true }, batch: [] }),
    },
    response: { status: 201, content: jsonBody({ items: [{ id: 9, kind: 'one' }], extra: null }) },
  }, {
    request: {
      method: 'POST', url: `https://api.example.invalid/items/19/related/${UUID}?page=3`,
      headers: [{ name: 'x-trace', value: 'trace-b' }],
      postData: jsonBody({ amount: 1.25, metadata: { paid: false, memo: 'optional' }, batch: [1, 'two'] }),
    },
    response: { status: 201, content: jsonBody({ items: [{ id: 10, approved: true }] }) },
  }, {
    request: { method: 'POST', url: `https://api.example.invalid/items/72/related/${UUID}`, postData: jsonBody(null) },
    response: { status: 400, content: jsonBody({ error: 'invalid' }) },
  }, {
    request: { url: `https://api.example.invalid/items/72/related/${UUID}` },
    response: { status: 204 },
  });
}

test('OpenAPI 3.1 groups observed paths, query/header parameters and response statuses', () => {
  const spec = exporters.inferOpenApiFromHar(scan(contractFixture()), { title: 'Captured Items' });
  assert.deepEqual(JSON.parse(JSON.stringify(spec)), spec);
  assert.equal(spec.openapi, '3.1.0');
  assert.equal(spec.info.title, 'Captured Items');
  assert.deepEqual(spec.servers, [{ url: 'https://api.example.invalid' }]);
  assert.deepEqual(Object.keys(spec.paths), ['/items/{id}/related/{uuid}']);
  const route = spec.paths['/items/{id}/related/{uuid}'];
  assert.deepEqual(route.parameters, [
    { name: 'id', in: 'path', required: true, schema: { type: 'integer' } },
    { name: 'uuid', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } },
  ]);
  assert.deepEqual(Object.keys(route.post.responses), ['201', '400']);
  assert.deepEqual(Object.keys(route.get.responses), ['204']);
  const tag = route.post.parameters.find((p) => p.name === 'tag');
  assert.deepEqual(tag.schema, { type: 'array', items: { type: 'string' } });
  assert.equal(tag.required, false);
  assert.equal(route.post.parameters.filter((p) => p.name === 'x-trace' && p.in === 'header').length, 1);
  assert.equal(route.post.parameters.some((p) => p.name === 'authorization'), false);
  assert.ok(!JSON.stringify(spec).includes(OPAQUE));
});

test('OpenAPI schema inference merges nested properties, nullable bodies and heterogeneous arrays', () => {
  const spec = exporters.inferOpenApiFromHar(scan(contractFixture()));
  const post = spec.paths['/items/{id}/related/{uuid}'].post;
  const request = post.requestBody.content['application/json'].schema;
  const object = request.anyOf.find((schema) => schema.type === 'object');
  assert.deepEqual(request.anyOf.find((schema) => schema.type === 'null'), { type: 'null' });
  assert.deepEqual(object.properties.amount, { type: 'number' });
  assert.deepEqual(object.properties.metadata.required, ['paid']);
  assert.deepEqual(object.properties.batch.items.anyOf, [{ type: 'integer' }, { type: 'string' }]);
  const response = post.responses['201'].content['application/json'].schema;
  assert.deepEqual(response.required, ['items']);
  assert.deepEqual(response.properties.items.items.required, ['id']);
  assert.deepEqual(response.properties.items.items.properties.approved, { type: 'boolean' });
});

test('OpenAPI emits distinct parameters for repeated path IDs and combines equivalent templates', () => {
  const spec = exporters.inferOpenApiFromHar(scan(makeHar(
    { request: { url: 'https://203.0.113.9/items/10/related/20' } },
    { request: { url: `https://203.0.113.9/items/${UUID}/related/20` } },
  ), { policy: { redactIps: true } }));
  assert.deepEqual(Object.keys(spec.paths), ['/items/{id}/related/{id2}']);
  const item = spec.paths['/items/{id}/related/{id2}'];
  assert.deepEqual(item.parameters.map(({ name }) => name), ['id', 'id2']);
  assert.deepEqual(item.parameters[0].schema, { anyOf: [{ type: 'integer' }, { type: 'string', format: 'uuid' }] });
  assert.equal(spec.servers, undefined);
});

test('k6 export is syntax-valid and requires an explicit target with optional auth', () => {
  const code = exporters.exportK6(scan(contractFixture()));
  assert.match(code, /import http from 'k6\/http';/);
  assert.match(code, /import \{ check, sleep \} from 'k6';/);
  assert.match(code, /export default function \(\)/);
  assert.match(code, /__ENV\.BASE_URL/);
  assert.match(code, /__ENV\.API_TOKEN/);
  assert.match(code, /http\.request\(/);
  assert.ok(!code.includes(OPAQUE));
  assert.ok(!code.includes('api.example.invalid'));
  const syntax = spawnSync(process.execPath, ['--input-type=module', '--check'], { input: code, encoding: 'utf8' });
  assert.equal(syntax.status, 0, syntax.stderr);
});

test('CLI --policy applies to sanitize and export, and invalid HAR gives a clean nonzero exit', () => {
  const har = makeHar({ request: { method: 'POST', postData: jsonBody({ internal: 'very private demo value' }) } });
  withTempFiles({ 'input.har': har, 'rules.json': { denyKeys: ['internal'] }, 'bad.har': '{"password":"fixture-private",' }, (dir) => {
    for (const args of [['sanitize'], ['export', '--format', 'curl']]) {
      const out = runCli(...args, path.join(dir, 'input.har'), '--policy', path.join(dir, 'rules.json'));
      assert.equal(out.status, 0, out.stderr);
      assert.match(out.stdout, /<REDACTED_SECRET_1>/);
      assert.ok(!out.stdout.includes('very private demo value'));
    }
    const bad = runCli('sanitize', path.join(dir, 'bad.har'));
    assert.equal(bad.status, 1);
    assert.equal(bad.stdout, '');
    assert.match(bad.stderr, /^Error: Invalid HAR 1\.2/);
    assert.ok(!bad.stderr.includes('fixture-private'));
  });
});

test('CLI infer-openapi writes the requested file and export --format k6 auto-sanitizes', () => {
  withTempFiles({ 'input.har': contractFixture() }, (dir) => {
    const input = path.join(dir, 'input.har');
    const specPath = path.join(dir, 'spec.json');
    const inference = runCli('infer-openapi', input, '--out', specPath);
    assert.equal(inference.status, 0, inference.stderr);
    assert.equal(JSON.parse(fs.readFileSync(specPath, 'utf8')).openapi, '3.1.0');
    const k6 = runCli('export', input, '--format', 'k6');
    assert.equal(k6.status, 0, k6.stderr);
    assert.match(k6.stdout, /__ENV\.API_TOKEN/);
    assert.ok(!k6.stdout.includes(OPAQUE));
    const raw = runCli('export', input, '--format', 'k6', '--raw');
    assert.equal(raw.status, 1);
    assert.equal(raw.stdout, '');
  });
});

test('MCP advertises and calls infer_openapi and the k6 export against sanitized HAR', () => {
  const har_json = JSON.stringify(contractFixture());
  const messages = [
    { id: 1, method: 'tools/list' },
    { id: 2, method: 'tools/call', params: { name: 'infer_openapi', arguments: { har_json } } },
    { id: 3, method: 'tools/call', params: { name: 'export_from_har', arguments: { har_json, format: 'k6' } } },
  ];
  const proc = spawnSync(process.execPath, [path.join(ROOT, 'bin', 'protocollens-mcp.mjs')], {
    input: messages.map((message) => JSON.stringify({ jsonrpc: '2.0', ...message })).join('\n') + '\n',
    encoding: 'utf8', timeout: 10000,
  });
  assert.equal(proc.status, 0, proc.stderr);
  const [list, inference, k6] = proc.stdout.trim().split(/\r?\n/).map(JSON.parse);
  const inferSchema = list.result.tools.find((tool) => tool.name === 'infer_openapi').inputSchema;
  assert.ok(inferSchema.properties.har_json && inferSchema.properties.har_path);
  assert.ok(list.result.tools.find((tool) => tool.name === 'export_from_har').inputSchema.properties.format.enum.includes('k6'));
  const spec = JSON.parse(inference.result.content[0].text);
  assert.equal(spec.openapi, '3.1.0');
  assert.ok(spec.paths['/items/{id}/related/{uuid}'].post);
  assert.match(JSON.parse(k6.result.content[0].text).output, /__ENV\.API_TOKEN/);
  assert.ok(!proc.stdout.includes(OPAQUE));
});

const readProject = (file) => fs.readFileSync(path.join(ROOT, file), 'utf8');
const oauthHar = JSON.parse(readProject('samples/oauth2_pkce_login.har'));
const graphqlHar = JSON.parse(readProject('samples/graphql_workspace.har'));
const replayExporters = [exportCurl, exportPlaywrightTest, exportPytestHttpx, exportTypeScriptClient, exportMockServer];

test('P01 OAuth fixture: scan + 8 exporters, authcode_FAKE_001 occurrences = 0', () => {
  const result = scanAndRedactHar(oauthHar);
  const outputs = [result, exportSanitizedHar(result), ...replayExporters.map(render => render(result.sanitizedHar)),
    exporters.inferOpenApiFromHar(result.sanitizedHar), exporters.exportK6(result.sanitizedHar)];
  assert.deepEqual(outputs.map(output => JSON.stringify(output).split('authcode_FAKE_001').length - 1), Array(9).fill(0));
});

test('P01 isolated redirects, query, JSON, form, metadata and OTP; business code retained', () => {
  const data = makeHar({request: {
    url: 'https://example.invalid/callback?code=queryMARK&sig=sigMARK',
    queryString: [{name:'code', value:'listMARK'}],
    postData: {mimeType:'application/x-www-form-urlencoded', text:'code=formMARK&grant_type=authorization_code',
      params:[{name:'code',value:'paramMARK'},{name:'grant_type',value:'authorization_code'}]},
  }, response: {
    headers:[{name:'Location',value:'/finish?code=headerMARK'}], redirectURL:'../done#code=redirectMARK',
    content:jsonBody({grant_type:'authorization_code', code:'jsonMARK', sessionid:'sessionMARK', otp:936482}),
  }}, {request:{postData:jsonBody({code:'SKU-BLUE'})},response:{content:jsonBody({code:200})}});
  data.log.comment = 'formMARK headerMARK queryMARK';
  const safe = scan(data);
  assert.doesNotMatch(JSON.stringify(safe), /MARK|936482/);
  assert.equal(JSON.parse(safe.log.entries[1].request.postData.text).code, 'SKU-BLUE');
  assert.equal(JSON.parse(safe.log.entries[1].response.content.text).code, 200);
  for (const postData of [jsonBody({code:'bodyMARK',grant_type:'authorization_code'}),
    {mimeType:'application/x-www-form-urlencoded',text:'grant_type=authorization_code&code=bodyMARK'},
    {params:[{name:'code',value:'bodyMARK'},{name:'code_verifier',value:'verifierMARK'}]}]) {
    assert.doesNotMatch(JSON.stringify(scan(makeHar({request:{method:'POST',postData}}))), /MARK/);
  }
});

test('P03/P06/P11 permissions, store feature matrix, Limited Use and temporary storage', () => {
  const manifest = JSON.parse(readProject('extension/manifest.json'));
  assert.deepEqual(manifest.permissions.sort(), ['contextMenus','sidePanel','storage']);
  assert.equal(manifest.version, '0.5.1');
  assert.equal(JSON.parse(readProject('package.json')).version, manifest.version);
  assert.ok(readProject('extension/sidepanel.html').includes('v0.5.1'));
  const listing = readProject('launch/store_listing.md');
  assert.match(listing, /OpenAPI.*only.*TypeScript.*mock/i);
  assert.match(listing, /review.*export/i);
  assert.doesNotMatch(listing, /0 raw credentials leaked|activeTab|storage\.local|Inspect endpoints, parameters/i);
  for (const page of ['landing/index.html','landing/privacy.html']) {
    const html = readProject(page);
    assert.match(html, /Chrome Web Store User Data Policy/);
    assert.match(html, /Limited Use/);
    assert.match(html, /chrome\.storage\.session/);
    assert.doesNotMatch(html, /activeTab|chrome\.storage\.local/);
  }
});

const multipleOrigins = makeHar({request:{url:'https://a.invalid/pay?foo=1&foo=2'}},
  {request:{url:'https://b.invalid/graphql?limit=7', method:'POST'}});
test('P07/P08 Playwright, pytest and TS preserve both origins and repeated query values', () => {
  for (const render of [exportPlaywrightTest, exportPytestHttpx, exportTypeScriptClient]) {
    const code = render(multipleOrigins);
    for (const entry of multipleOrigins.log.entries) assert.ok(code.includes(entry.request.url), render.name);
  }
});

const unusualSpec = {openapi:'3.0.3', info:{title:'Orders\nthrow 42',version:'1'},paths:{
  '/orders/{order-id}': {get:{operationId:'getOrder',summary:'*/\nthrow 42',parameters:[
    {in:'path',name:'order-id',required:true},{in:'query',name:'sort-by'}], responses:{204:{description:'Empty'}}}},
}};
test('P08/P10 TS quoted parameter keys, encoded access, safe comments and empty/text responses', () => {
  const source = exportTypeScriptClient(unusualSpec);
  assert.match(source, /"order-id": string/);
  assert.match(source, /params\["order-id"\]/);
  assert.match(source, /"sort-by"\?: string/);
  assert.doesNotMatch(source, /\nthrow 42/);
  for (const code of [source, exportTypeScriptClient(multipleOrigins)]) {
    assert.match(code, /status === 204/);
    assert.match(code, /headers.get\(['"]content-type['"]\)/i);
    assert.match(code, /res.text\(\)/);
  }
});

test('P09 real GraphQL mock: 2 distinct operations, unknown 404, duplicate warning', () => {
  const safe = scan(graphqlHar);
  const code = exportMockServer(safe, {port:0});
  const script = `
    await new Promise(resolve => server.once('listening', resolve));
    try {
      for (const operationName of ['GetWorkspaceProjects','RotateWebhookSecret','Unknown']) {
        const response = await fetch('http://127.0.0.1:' + server.address().port + '/graphql', {
          method:'POST',body:JSON.stringify({operationName})
        });
        console.log(JSON.stringify([response.status, await response.json()]));
      }
    } finally { server.close(); }
  `;
  const output = execFileSync(process.execPath, ['--input-type=module'], {input:code+script,encoding:'utf8',timeout:10000,env:{...process.env,PORT:'0'}});
  const rows = output.trim().split(/\r?\n/).slice(-3).map(line => JSON.parse(line));
  assert.deepEqual(rows.slice(0,2), safe.log.entries.map(entry => [entry.response.status, JSON.parse(entry.response.content.text)]));
  assert.equal(rows[2][0],404);
  safe.log.entries.push(safe.log.entries[0]);
  assert.match(exportMockServer(safe), /\/\/ WARNING:.*conflict/i);
});

test('P09 anonymous queries select by text; ambiguous duplicates return 409, CORS off', () => {
  const route = key => ({request:{url:'https://example.invalid/graphql',method:'POST',postData:jsonBody({query:`{ ${key} }`})},
    response:{content:jsonBody({data:key})}});
  const code = exportMockServer(makeHar(route('first'), route('second'), route('first')), {port:0});
  const script = `
    await new Promise(resolve => server.once('listening', resolve));
    try {
      for (const query of ['{ first }','{ second }']) {
        const response = await fetch('http://127.0.0.1:' + server.address().port + '/graphql', {method:'POST',body:JSON.stringify({query})});
        console.log(JSON.stringify([response.status,response.headers.get('access-control-allow-origin'),await response.text()]));
      }
    } finally { server.close(); }
  `;
  const output = execFileSync(process.execPath,['--input-type=module'],{input:code+script,encoding:'utf8',timeout:10000,env:{...process.env,PORT:'0'}});
  const [conflict, success] = output.trim().split(/\r?\n/).slice(-2).map(line => JSON.parse(line));
  assert.deepEqual(conflict,[409,null,'Ambiguous mock route']);
  assert.deepEqual(success.slice(0,2),[200,null]);
  assert.deepEqual(JSON.parse(success[2]),{data:'second'});
});

test('P10 reject invalid methods, header injection and unsafe URLs; serialize untrusted literals', () => {
  for (const render of replayExporters) {
    assert.throws(() => render(makeHar({request:{method:'POST; other'}})), /method/i);
    assert.throws(() => render(makeHar({request:{url:'--config=bad'}})), /URL/i);
    assert.throws(() => render(makeHar({request:{headers:[{name:'X-Test',value:'a\r\nOther: bad'}]}})), /header/i);
  }
  const url = 'https://example.invalid/a?q=${marker}`';
  const data = makeHar({request:{method:'POST',url,postData:jsonBody({text:`a'b "$marker"`})}});
  assert.ok(exportPlaywrightTest(data).includes(JSON.stringify(url)));
  assert.ok(exportTypeScriptClient(data).includes(JSON.stringify(url)));
  assert.ok(exportCurl(data).includes("'\\''"));
  const ps = exportCurl(data,{shell:'powershell'});
  assert.ok(ps.includes(`--url '${url}'`));
  assert.ok(ps.includes("a''b"));
  assert.throws(() => exportMockServer(data,{port:'1; other'}), /port/i);
});

test('P12 pytest JSON round-trip preserves true false null inside strings and typed values', () => {
  const body = {message:'true false null',flags:[true,false,null]};
  const py = exportPytestHttpx(makeHar({request:{method:'POST',postData:jsonBody(body)}}));
  const literal = py.match(/payload = json\.loads\((.+)\)/);
  assert.ok(literal);
  assert.deepEqual(JSON.parse(JSON.parse(literal[1])),body);
});

const futureJwt = 'eyJhbGciOiJIUzI1NiJ9.' + Buffer.from('{"nbf":2200000000}').toString('base64url') + '.YQ';
test('P13 nbf independent of exp and explicit signature disclaimer', () => {
  const result = decodeJwt(futureJwt,{nowMs:1700000000000});
  assert.equal(result.expiryStatus,'not_yet_valid');
  for (const code of ['TOKEN_NOT_YET_VALID','NO_EXP_CLAIM']) assert.ok(result.warnings.some(warning => warning.code === code));
  assert.ok(JSON.stringify(result).includes('Decoded only (signature not verified)'));
});

const elements = new Map();
for (const [,id] of readProject('extension/sidepanel.html').matchAll(/id="([^"]+)"/g)) {
  elements.set(id, Object.assign(new EventTarget(), {value:'', classList:{add(){},remove(){},toggle(){}}}));
}
const element = id => elements.get(id);
const fire = (id, event = 'click') => element(id).dispatchEvent(new Event(event));
const upload = (name,text) => {
  element('fileInput').files = [{name,text}];
  fire('fileInput','change');
};
const tick = () => new Promise(resolve => setImmediate(resolve));
const records = {};
const sequence = [];
const messages = [];
const cleanupTimers = [];
const realTimeout = globalThis.setTimeout;
globalThis.setTimeout = (callback, delay) => cleanupTimers.push({callback, delay});
globalThis.crypto ??= webcrypto;
const listeners = {};
const channel = name => ({addListener(callback){listeners[name] = callback;}});
globalThis.document = {getElementById:element,querySelectorAll:() => []};
globalThis.FileReader = class {
  readAsText(file){this.result = file.text; this.onload();}
};
globalThis.chrome = {
  windows:{getCurrent:async () => ({id:17})},
  sidePanel:{open:async ({windowId}) => sequence.push(`open:${windowId}`)},
  contextMenus:{onClicked:channel('menu')},
  runtime:{onInstalled:channel('installed'),onMessage:channel('message'),sendMessage:async message => {
    messages.push(message);
    listeners.message?.(message);
  }},
  storage:{session:{
    async set(items){sequence.push('set');Object.assign(records, structuredClone(items));},
    async get(keys){return structuredClone(keys == null ? records : Object.fromEntries([keys].flat().filter(key => key in records).map(key => [key,records[key]])));},
    async remove(keys){for (const key of [keys].flat()) delete records[key];},
  }},
};
const selectText = (windowId,selectionText) => listeners.menu({menuItemId:'protocollens-decode-selection',selectionText},{windowId});
await import('../extension/background.js');
await test('P02 synchronous open before storage; notification contains no selection', async () => {
  selectText(17,futureJwt);
  assert.deepEqual(sequence,['open:17']);
  await tick();
  assert.equal(Object.values(records)[0].text, futureJwt);
  assert.equal(Object.values(records)[0].windowId, 17);
  assert.equal(messages.length,1);
  assert.ok(!JSON.stringify(messages).includes(futureJwt));
});
await import('../extension/sidepanel.js');
await tick();
await test('P02/P13 cold and live JWT handoff, stale or wrong window never decoded', async () => {
  assert.equal(element('decoderInput').value,futureJwt);
  assert.match(element('decoderModeLabel').textContent,/Decoded only \(signature not verified\)/);
  assert.deepEqual(records,{});
  selectText(18,'0802');
  await tick();
  assert.equal(element('decoderInput').value,futureJwt);
  selectText(17,'0801');
  await tick();
  assert.equal(element('decoderInput').value,'0801');
  assert.deepEqual(Object.values(records).map(item => item.windowId),[18]);
  const listener = listeners.message;
  delete listeners.message;
  selectText(17,'0803');
  await tick();
  Object.values(records).find(item => item.windowId === 17).ts = Date.now()-60001;
  listeners.message = listener;
  listener(messages.at(-1));
  await tick();
  assert.equal(element('decoderInput').value,'0801');
  assert.deepEqual(Object.values(records).map(item => item.windowId),[18]);
  assert.equal(cleanupTimers.length,4);
  for (const timer of cleanupTimers) {
    assert.ok(timer.delay > 0 && timer.delay <= 60000);
    await timer.callback();
  }
  assert.deepEqual(records,{});
});
globalThis.setTimeout = realTimeout;

test('P04 Wire Hex Sample click: fields 1/0, 2/2, 3/2, 4/5', () => {
  fire('btnSampleProto');
  assert.deepEqual(JSON.parse(element('decoderOutput').textContent).fields.map(field => [field.fieldNumber,field.wireType]), [[1,0],[2,2],[3,2],[4,5]]);
});

test('P05 TS to unsupported pytest clears preview and buttons; HAR supersedes spec; invalid imports clear', () => {
  fire('btnLoadSampleSpec');
  fire('btnSpecToTs');
  assert.match(element('exportPreview').textContent,/from OpenAPI/);
  element('exportFormat').value = 'pytest';
  fire('exportFormat','change');
  assert.equal(element('exportPreview').textContent,'');
  for (const id of ['btnCopyExport','btnDlExport']) assert.equal(element(id).disabled,true);
  element('exportFormat').value = 'ts';
  upload('graphql.har',JSON.stringify(graphqlHar));
  assert.match(element('exportPreview').textContent,/CapturedApiClient/);
  assert.equal(element('btnDlExport').disabled,false);
  upload('bad.har','{');
  assert.equal(element('exportPreview').textContent,'');
  for (const id of ['btnCopyExport','btnDlExport','btnCopySafeHar','btnDlSafeHar']) assert.equal(element(id).disabled,true);
});

test('P14/P05 .txt JWT and Protobuf uploads; decoder error invalidates Copy JSON', () => {
  upload('token.txt',futureJwt);
  assert.equal(JSON.parse(element('decoderOutput').textContent).payload.nbf,2200000000);
  upload('wire.TXT','089601');
  assert.equal(JSON.parse(element('decoderOutput').textContent).fields[0].fieldNumber,1);
  assert.equal(element('btnCopyDecode').disabled,false);
  element('decoderInput').value = 'bad';
  fire('btnDecodeJwt');
  assert.equal(element('decoderOutput').textContent,'');
  assert.equal(element('btnCopyDecode').disabled,true);
});

test('MCP prepare_ai_debug_bundle reads har_path locally with 0 raw OAuth secrets leaked', () => {
  const mcp = path.join(ROOT, 'bin', 'protocollens-mcp.mjs');
  const req = JSON.stringify({
    jsonrpc: '2.0',
    id: 77,
    method: 'tools/call',
    params: {
      name: 'prepare_ai_debug_bundle',
      arguments: { har_path: path.join(ROOT, 'samples', 'oauth2_pkce_login.har') },
    },
  }) + '\n';
  const proc = spawnSync(process.execPath, [mcp], { input: req, encoding: 'utf8' });
  assert.equal(proc.status, 0, proc.stderr);
  const reply = JSON.parse(proc.stdout.trim());
  const bundle = JSON.parse(reply.result.content[0].text);
  assert.ok(bundle.secretsRedacted >= 10, 'Expected >=10 redacted findings');
  assert.equal(bundle.keptEntries, 3);
  assert.ok(!reply.result.content[0].text.includes('authcode_FAKE_001'), 'authcode_FAKE_001 leaked in AI debug bundle');
});

console.log(`\nSummary: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
