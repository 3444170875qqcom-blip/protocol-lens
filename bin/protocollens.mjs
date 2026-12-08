#!/usr/bin/env node
/**
 * ProtocolLens v0.5.0 CLI — Zero-dependency offline HAR sanitizer, exporter, JWT & Protobuf decoder.
 */
import fs from 'node:fs';
import path from 'node:path';
import { parseHar, scanAndRedactHar } from '../extension/lib/har_parser.js';
import { decodeJwt, decodeProtobufWire, parseProtoSchema, parseOpenApi } from '../extension/lib/spec_parser.js';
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

function printHelp() {
  console.log(`ProtocolLens v0.5.0 — Local-only HAR Sanitizer, API Code Exporter & Wire Decoder

Usage:
  protocollens sanitize <file.har> [--policy rules.json] [--emails] [--ipv4] [--out safe.har]
  protocollens export <file.har|openapi.json> --format <curl|curl-ps|playwright|pytest|ts|mock|k6> [--policy rules.json] [--raw] [--out path]
  protocollens infer-openapi <file.har> [--policy rules.json] [--out spec.json]
  protocollens decode-jwt <jwt>
  protocollens decode-proto <hex|base64> [--encoding auto|hex|base64]
  protocollens inspect <file.har|openapi.json|file.proto>
`);
}

function parseFlags(argv) {
  const positional = [];
  const flags = Object.create(null);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function emitOutput(content, outPath) {
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, content, 'utf8');
    console.error(`Wrote ${Buffer.byteLength(content, 'utf8')} bytes -> ${resolved}`);
  } else {
    process.stdout.write(content.endsWith('\n') ? content : content + '\n');
  }
}

function parseJson(text, label) {
  try {
    return JSON.parse(text);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw new Error('Invalid ' + label + ' JSON');
  }
}

function redactionOptions(flags) {
  let policy;
  if (flags.policy !== undefined) {
    if (typeof flags.policy !== 'string') throw new Error('Missing file path for --policy');
    policy = parseJson(fs.readFileSync(flags.policy, 'utf8'), 'redaction policy');
  }
  return { policy, includeEmails: Boolean(flags.emails), includeIpv4: Boolean(flags.ipv4) };
}

const args = process.argv.slice(2);
if (!args.length || args.includes('-h') || args.includes('--help')) {
  printHelp();
  process.exit(0);
}

const cmd = args[0];
const { positional, flags } = parseFlags(args.slice(1));

try {
  if (cmd === 'sanitize') {
    const filePath = positional[0];
    if (!filePath) throw new Error('Missing <file.har> argument');
    const raw = fs.readFileSync(filePath, 'utf8');
    const result = scanAndRedactHar(raw, redactionOptions(flags));
    const outJson = exportSanitizedHar(result);
    if (flags.out) {
      emitOutput(outJson, flags.out);
      console.log(JSON.stringify(result.stats, null, 2));
    } else {
      emitOutput(outJson);
    }
  } else if (cmd === 'export') {
    const filePath = positional[0];
    if (!filePath) throw new Error('Missing <file.har|openapi.json> argument');
    const format = String(flags.format || '').toLowerCase();
    if (!format) throw new Error('Missing --format <curl|curl-ps|playwright|pytest|ts|mock|k6>');
    const rawText = fs.readFileSync(filePath, 'utf8');
    const json = parseJson(rawText, 'HAR or OpenAPI');

    const isOpenApi = Boolean(json?.openapi || json?.swagger);
    if (format === 'k6' && (isOpenApi || flags.raw)) throw new Error('k6 export requires a sanitized HAR input');
    if (flags.policy !== undefined && (isOpenApi || flags.raw)) {
      throw new Error('--policy requires HAR sanitization');
    }
    if (format === 'k6') {
      emitOutput(exportK6(scanAndRedactHar(json, redactionOptions(flags)).sanitizedHar), flags.out);
    } else {
      const sourceModel = isOpenApi ? parseOpenApi(json)
        : parseHar(flags.raw ? json : scanAndRedactHar(json, redactionOptions(flags)).sanitizedHar);
      let output;
      if (format === 'curl') output = exportCurl(sourceModel, { shell: 'bash' });
      else if (format === 'curl-ps' || format === 'powershell') output = exportCurl(sourceModel, { shell: 'powershell' });
      else if (format === 'playwright') output = exportPlaywrightTest(sourceModel);
      else if (format === 'pytest') output = exportPytestHttpx(sourceModel);
      else if (format === 'ts' || format === 'typescript') output = exportTypeScriptClient(sourceModel);
      else if (format === 'mock') output = exportMockServer(sourceModel, { port: Number(flags.port || 4010) });
      else throw new Error(`Unsupported export format: ${format}`);

      emitOutput(output, flags.out);
    }
  } else if (cmd === 'infer-openapi') {
    const filePath = positional[0];
    if (!filePath) throw new Error('Missing <file.har> argument');
    const { sanitizedHar } = scanAndRedactHar(fs.readFileSync(filePath, 'utf8'), redactionOptions(flags));
    emitOutput(JSON.stringify(inferOpenApiFromHar(sanitizedHar), null, 2), flags.out);
  } else if (cmd === 'decode-jwt') {
    const token = positional[0];
    if (!token) throw new Error('Missing <jwt> argument');
    const decoded = decodeJwt(token);
    emitOutput(JSON.stringify(decoded, null, 2), flags.out);
  } else if (cmd === 'decode-proto') {
    const payload = positional[0];
    if (!payload) throw new Error('Missing <hex|base64> argument');
    const decoded = decodeProtobufWire(payload, { encoding: flags.encoding || 'auto' });
    emitOutput(JSON.stringify(decoded, null, 2), flags.out);
  } else if (cmd === 'inspect') {
    const filePath = positional[0];
    if (!filePath) throw new Error('Missing <file.har|openapi.json|file.proto> argument');
    const rawText = fs.readFileSync(filePath, 'utf8');
    if (filePath.endsWith('.proto')) {
      emitOutput(JSON.stringify(parseProtoSchema(rawText), null, 2), flags.out);
    } else {
      const json = parseJson(rawText, 'HAR or OpenAPI');
      if (json?.openapi || json?.swagger) {
        const spec = parseOpenApi(json);
        emitOutput(JSON.stringify({
          kind: 'openapi',
          title: spec.title,
          version: spec.version,
          specVersion: spec.specVersion,
          servers: spec.servers,
          summary: spec.summary,
          endpoints: spec.endpoints.map((e) => ({ method: e.method, path: e.path, operationId: e.operationId, summary: e.summary })),
        }, null, 2), flags.out);
      } else if (Array.isArray(json?.log?.entries)) {
        const parsed = parseHar(json);
        const scan = scanAndRedactHar(json);
        emitOutput(JSON.stringify({
          kind: 'har',
          version: parsed.version,
          summary: parsed.summary,
          secretScan: scan.stats,
          graphqlOps: parsed.graphqlOps.map((g) => ({ operationType: g.operationType, operationName: g.operationName, status: g.status })),
        }, null, 2), flags.out);
      } else {
        throw new Error('Unrecognized file format (expected .har, OpenAPI JSON, or .proto)');
      }
    }
  } else {
    throw new Error(`Unknown command: ${cmd}`);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
