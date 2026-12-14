#!/usr/bin/env node
/**
 * ProtocolLens v0.5.1 — Zero-dependency stdio JSON-RPC 2.0 MCP Server
 * Implements: initialize, notifications/initialized, tools/list, tools/call
 * Tools: sanitize_har, export_from_har, infer_openapi, decode_jwt, decode_protobuf_hex
 */
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { parseHar, scanAndRedactHar } from '../extension/lib/har_parser.js';
import { decodeJwt, decodeProtobufWire } from '../extension/lib/spec_parser.js';
import {
  exportSanitizedHar,
  exportCurl,
  exportPlaywrightTest,
  exportPytestHttpx,
  exportTypeScriptClient,
  exportMockServer,
  exportK6,
  inferOpenApiFromHar,
} from '../extension/lib/exporter.js';

const SERVER_INFO = {
  name: 'protocollens-mcp',
  version: '0.5.1',
};

const POLICY_SCHEMA = {
  type: 'object',
  description: 'Optional local HAR redaction policy',
  properties: {
    customPatterns: {
      type: 'array',
      items: {
        type: 'object',
        properties: { name: { type: 'string' }, regex: { type: 'string' }, flags: { type: 'string' } },
        required: ['name', 'regex'],
      },
    },
    allowKeys: { type: 'array', items: { type: 'string' } },
    denyKeys: { type: 'array', items: { type: 'string' } },
    entropyThreshold: { type: 'number', minimum: 0 },
    detectEntropy: { type: 'boolean' },
    redactEmails: { type: 'boolean' },
    redactIps: { type: 'boolean' },
  },
};

const TOOLS = [
  {
    name: 'sanitize_har',
    description: 'Scan a HAR 1.2 JSON string locally and redact Authorization headers, Cookies, JWTs, AWS/GitHub/Stripe keys, and sensitive fields with deterministic correlated placeholders.',
    inputSchema: {
      type: 'object',
      properties: {
        har_path: { type: 'string', description: 'Local path to a .har file (recommended so raw secrets never enter LLM context)' },
        har_json: { type: 'string', description: 'Raw HAR 1.2 JSON string (used if har_path is omitted)' },
        include_emails: { type: 'boolean', description: 'Also redact email addresses' },
        include_ipv4: { type: 'boolean', description: 'Also redact non-loopback IPv4 addresses' },
        policy: POLICY_SCHEMA,
      },
    },
  },
  {
    name: 'prepare_ai_debug_bundle',
    description: 'Read a local .har file (or har_json), deterministically redact all secrets/OAuth codes/cookies, strip static asset noise and redundant headers, and emit a compact, AI-safe debugging bundle so raw credentials never enter cloud LLM context.',
    inputSchema: {
      type: 'object',
      properties: {
        har_path: { type: 'string', description: 'Local path to a .har file (recommended so raw secrets never enter LLM context)' },
        har_json: { type: 'string', description: 'Raw HAR 1.2 JSON string (used if har_path is omitted)' },
        include_assets: { type: 'boolean', description: 'Keep static assets (images/fonts/CSS/JS); default false' },
        max_body_chars: { type: 'number', description: 'Max response/request body characters per entry (default 600)' },
        include_emails: { type: 'boolean', description: 'Also redact email addresses' },
        include_ipv4: { type: 'boolean', description: 'Also redact non-loopback IPv4 addresses' },
        policy: POLICY_SCHEMA,
      },
    },
  },
  {
    name: 'export_from_har',
    description: 'Auto-sanitize a HAR 1.2 capture and export sanitized HAR, cURL, Playwright, pytest, TypeScript, k6, or a Node mock server.',
    inputSchema: {
      type: 'object',
      properties: {
        har_path: { type: 'string', description: 'Local path to a .har file' },
        har_json: { type: 'string', description: 'HAR 1.2 JSON string (used if har_path is omitted)' },
        policy: POLICY_SCHEMA,
        format: {
          type: 'string',
          enum: ['sanitized_har', 'curl', 'curl_powershell', 'playwright', 'pytest', 'typescript', 'mock', 'k6'],
          description: 'Target export format',
        },
      },
      required: ['format'],
    },
  },
  {
    name: 'infer_openapi',
    description: 'Auto-sanitize a HAR 1.2 capture and infer an OpenAPI 3.1 contract from its observed operations.',
    inputSchema: {
      type: 'object',
      properties: {
        har_path: { type: 'string', description: 'Local path to a .har file' },
        har_json: { type: 'string', description: 'HAR 1.2 JSON string (used if har_path is omitted)' },
        policy: POLICY_SCHEMA,
      },
    },
  },
  {
    name: 'decode_jwt',
    description: 'Offline base64url decode of a JWT header and payload with timestamp interpretation and alg=none / weak-algorithm security warnings.',
    inputSchema: {
      type: 'object',
      properties: {
        token: { type: 'string', description: 'JWT string (with or without Bearer prefix)' },
      },
      required: ['token'],
    },
  },
  {
    name: 'decode_protobuf_hex',
    description: 'Schema-less Protobuf wire-format decoder for hex or base64 payloads (varint, 64-bit, length-delimited strings/nested submessages, 32-bit).',
    inputSchema: {
      type: 'object',
      properties: {
        payload: { type: 'string', description: 'Hex or base64 encoded protobuf wire bytes' },
        encoding: { type: 'string', enum: ['auto', 'hex', 'base64'], description: 'Input encoding (default auto)' },
      },
      required: ['payload'],
    },
  },
];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function loadHarInput(args = {}) {
  if (typeof args.har_path === 'string' && args.har_path.trim()) {
    const abs = path.resolve(args.har_path.trim());
    return fs.readFileSync(abs, 'utf8');
  }
  if (typeof args.har_json === 'string' && args.har_json.trim()) {
    return args.har_json;
  }
  throw new Error('Provide either har_path (recommended) or har_json.');
}

const NOISE_HEADER_RE = /^(?:user-agent|accept|accept-language|accept-encoding|sec-ch-ua.*|sec-fetch-.*|cache-control|pragma|upgrade-insecure-requests|priority|connection|host|content-length|date|etag|vary|age|server|via|x-powered-by)$/i;
const ASSET_EXT_RE = /\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|otf|eot|css|map|mp4|webm)(?:$|\?)/i;
const ASSET_MIME_RE = /^(?:image\/|font\/|text\/css|audio\/|video\/)/i;

function buildAiDebugBundle(rawHar, opts = {}) {
  const scan = scanAndRedactHar(rawHar, {
    includeEmails: Boolean(opts.include_emails),
    includeIpv4: Boolean(opts.include_ipv4),
    policy: opts.policy,
  });
  const parsed = parseHar(scan.sanitizedHar);
  const includeAssets = Boolean(opts.include_assets);
  const maxBody = Math.max(80, Math.min(4000, Number.isFinite(opts.max_body_chars) ? Math.floor(opts.max_body_chars) : 600));

  const kept = [];
  let droppedAssets = 0;
  for (const e of parsed.entries) {
    const mime = e.responseMime || '';
    if (!includeAssets && (ASSET_EXT_RE.test(e.url || '') || ASSET_MIME_RE.test(mime))) {
      droppedAssets++;
      continue;
    }
    const cleanHeaders = (list) =>
      Object.fromEntries((list || []).filter((h) => h?.name && !NOISE_HEADER_RE.test(h.name)).map((h) => [h.name, h.value]));
    const trimBody = (txt) => {
      if (!txt) return undefined;
      const s = String(txt);
      return s.length > maxBody ? `${s.slice(0, maxBody)}... [truncated ${s.length - maxBody} chars]` : s;
    };
    kept.push({
      method: e.method,
      url: e.url,
      status: e.status,
      mime,
      requestHeaders: cleanHeaders(e.requestHeaders),
      requestBody: trimBody(e.requestBody),
      responseHeaders: cleanHeaders(e.responseHeaders),
      responseBody: trimBody(e.responseBody),
    });
  }

  const bundleText = JSON.stringify(kept, null, 2);
  return {
    originalBytes: Buffer.byteLength(rawHar, 'utf8'),
    bundleBytes: Buffer.byteLength(bundleText, 'utf8'),
    secretsRedacted: scan.stats.totalFindings,
    uniqueTokensCorrelated: scan.stats.uniqueSecrets,
    totalEntries: parsed.entries.length,
    keptEntries: kept.length,
    droppedStaticAssets: droppedAssets,
    entries: kept,
    notice: 'Review output before sharing; deterministic redaction covers common credentials, OAuth codes, cookies, JWTs, and high-entropy tokens.',
  };
}

function handleToolCall(name, args = {}) {
  if (name === 'sanitize_har') {
    const rawHar = loadHarInput(args);
    const res = scanAndRedactHar(rawHar, {
      includeEmails: Boolean(args.include_emails),
      includeIpv4: Boolean(args.include_ipv4),
      policy: args.policy,
    });
    return {
      stats: res.stats,
      findings: res.findings,
      sanitized_har_json: exportSanitizedHar(res),
    };
  }
  if (name === 'prepare_ai_debug_bundle') {
    const rawHar = loadHarInput(args);
    return buildAiDebugBundle(rawHar, args);
  }
  if (name === 'infer_openapi') {
    const rawHar = loadHarInput(args);
    const { sanitizedHar } = scanAndRedactHar(rawHar, { policy: args.policy });
    return inferOpenApiFromHar(sanitizedHar);
  }
  if (name === 'export_from_har') {
    const rawHar = loadHarInput(args);
    const scan = scanAndRedactHar(rawHar, { policy: args.policy });
    const parsed = parseHar(scan.sanitizedHar);
    const fmt = args.format;
    let code = '';
    if (fmt === 'sanitized_har') code = exportSanitizedHar(scan);
    else if (fmt === 'curl') code = exportCurl(parsed, { shell: 'bash' });
    else if (fmt === 'curl_powershell') code = exportCurl(parsed, { shell: 'powershell' });
    else if (fmt === 'playwright') code = exportPlaywrightTest(parsed);
    else if (fmt === 'pytest') code = exportPytestHttpx(parsed);
    else if (fmt === 'typescript') code = exportTypeScriptClient(parsed);
    else if (fmt === 'mock') code = exportMockServer(parsed);
    else if (fmt === 'k6') code = exportK6(parsed);
    else throw new Error(`Unsupported format: ${fmt}`);
    return { format: fmt, findingsRedacted: scan.stats.totalFindings, output: code };
  }
  if (name === 'decode_jwt') {
    return decodeJwt(args.token);
  }
  if (name === 'decode_protobuf_hex') {
    return decodeProtobufWire(args.payload, { encoding: args.encoding || 'auto' });
  }
  throw new Error(`Unknown tool: ${name}`);
}

function handleMessage(req) {
  if (!req || req.jsonrpc !== '2.0') return;
  const { id, method, params } = req;

  if (method === 'notifications/initialized' || id === undefined) {
    return;
  }

  try {
    if (method === 'initialize') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
      });
      return;
    }

    if (method === 'ping') {
      send({ jsonrpc: '2.0', id, result: {} });
      return;
    }

    if (method === 'tools/list') {
      send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
      return;
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      const resultObj = handleToolCall(toolName, toolArgs);
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(resultObj, null, 2) }],
          isError: false,
        },
      });
      return;
    }

    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  } catch (err) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32000, message: err.message || String(err) },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    handleMessage(JSON.parse(trimmed));
  } catch (err) {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } });
  }
});
