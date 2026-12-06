#!/usr/bin/env node
/**
 * ProtocolLens v0.5.0 — Comprehensive Zero-Dependency Test Suite
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { parseHar, scanAndRedactHar } from '../extension/lib/har_parser.js';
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

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}\n        ${err.message}`);
  }
}

console.log('ProtocolLens v0.5.0 Test Suite\n');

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
  assert.equal(replies[1].result.tools.length, 4);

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

console.log(`\nSummary: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
