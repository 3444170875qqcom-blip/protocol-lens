#!/usr/bin/env node
/**
 * ProtocolLens v0.5.0 — Zero-dependency stdio JSON-RPC 2.0 MCP Server
 * Implements: initialize, notifications/initialized, tools/list, tools/call
 * Tools: sanitize_har, export_from_har, infer_openapi, decode_jwt, decode_protobuf_hex
 */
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
  version: '0.5.0',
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
        har_json: { type: 'string', description: 'Raw HAR 1.2 JSON string' },
        include_emails: { type: 'boolean', description: 'Also redact email addresses' },
        include_ipv4: { type: 'boolean', description: 'Also redact non-loopback IPv4 addresses' },
        policy: POLICY_SCHEMA,
      },
      required: ['har_json'],
    },
  },
  {
    name: 'export_from_har',
    description: 'Auto-sanitize a HAR 1.2 capture and export sanitized HAR, cURL, Playwright, pytest, TypeScript, k6, or a Node mock server.',
    inputSchema: {
      type: 'object',
      properties: {
        har_json: { type: 'string', description: 'HAR 1.2 JSON string' },
        policy: POLICY_SCHEMA,
        format: {
          type: 'string',
          enum: ['sanitized_har', 'curl', 'curl_powershell', 'playwright', 'pytest', 'typescript', 'mock', 'k6'],
          description: 'Target export format',
        },
      },
      required: ['har_json', 'format'],
    },
  },
  {
    name: 'infer_openapi',
    description: 'Auto-sanitize a HAR 1.2 capture and infer an OpenAPI 3.1 contract from its observed operations.',
    inputSchema: {
      type: 'object',
      properties: {
        har_json: { type: 'string', description: 'HAR 1.2 JSON string' },
        policy: POLICY_SCHEMA,
      },
      required: ['har_json'],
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

function handleToolCall(name, args = {}) {
  if (name === 'sanitize_har') {
    const res = scanAndRedactHar(args.har_json, {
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
  if (name === 'infer_openapi') {
    const { sanitizedHar } = scanAndRedactHar(args.har_json, { policy: args.policy });
    return inferOpenApiFromHar(sanitizedHar);
  }
  if (name === 'export_from_har') {
    const scan = scanAndRedactHar(args.har_json, { policy: args.policy });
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
