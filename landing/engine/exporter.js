/**
 * ProtocolLens v0.5.1 — Code & Mock Exporters (Zero external dependencies, pure ESM)
 * Supports: Sanitized HAR, cURL (bash/powershell), Playwright Test, pytest+httpx,
 * TypeScript Client, and zero-dep standalone node:http Mock Server.
 */

import { parseHar, scanAndRedactHar, UUID_RE } from './har_parser.js';
import { parseOpenApi } from './spec_parser.js';

const SKIP_REQUEST_HEADERS = new Set([
  'content-length',
  'host',
  'connection',
  'accept-encoding',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'user-agent',
  ':authority',
  ':method',
  ':path',
  ':scheme',
]);

function normalizeEntries(input) {
  if (Array.isArray(input)) return input;
  if (input && Array.isArray(input.entries)) return input.entries;
  if (input && input.sanitizedHar) return parseHar(input.sanitizedHar).entries;
  if (input && input.log && Array.isArray(input.log.entries)) return parseHar(scanAndRedactHar(input).sanitizedHar).entries;
  throw new Error('Expected HAR entries array or parsed HAR object');
}

function toSafeIdentifier(str, fallback = 'request') {
  const cleaned = String(str || '')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!cleaned) return fallback;
  return /^[0-9]/.test(cleaned) ? `op_${cleaned}` : cleaned;
}

function toPascalCase(str) {
  const name = String(str || 'Model')
    .replace(/[^a-zA-Z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join('') || 'Model';
  return /^\d/.test(name) ? 'Model' + name : name;
}

function toCamelCase(str) {
  const p = toPascalCase(str);
  return p.charAt(0).toLowerCase() + p.slice(1);
}

function filterReplayHeaders(headers = []) {
  return headers.filter((h) => h && h.name && !SKIP_REQUEST_HEADERS.has(h.name.toLowerCase()));
}

function bashSingleQuote(str) {
  return `'${String(str).replace(/'/g, `'\\''`)}'`;
}

function psSingleQuote(str) {
  return "'" + str.replace(/['\u2018-\u201b]/g, '$&$&') + "'";
}

function safeMethod(method) {
  if (typeof method !== 'string' || !/^[A-Z][A-Z0-9-]*$/.test(method)) throw new Error('Invalid HTTP method');
  return method;
}

function replayEntries(input) {
  return normalizeEntries(input).map((entry, index) => {
    safeMethod(entry.method);
    if (typeof entry.url !== 'string' || !/^https?:\/\//i.test(entry.url) || /[\x00-\x1f\x7f]/.test(entry.url) || !capturedUrl(entry)) {
      throw new Error('Invalid HTTP(S) URL');
    }
    for (const { name, value } of filterReplayHeaders(entry.headers)) {
      if (!HEADER_NAME_RE.test(name) || typeof value !== 'string' || /[\x00-\x08\x0a-\x1f\x7f]/.test(value)) {
        throw new Error('Invalid HTTP header');
      }
    }
    if (/[^\t\x20-\x7e\x80-\xff]/.test(entry.mimeType)) throw new Error('Invalid Content-Type header');
    if (entry.status && (!Number.isInteger(entry.status) || entry.status < 100 || entry.status > 599)) throw new Error('Invalid HTTP status');
    const target = entry.url.split('#')[0];
    const url = target.includes('?') || !entry.queryParams?.length ? target :
      target + '?' + new URLSearchParams(entry.queryParams.map(({name, value}) => [name, value]));
    return { ...entry, index, url };
  });
}

function commentText(text) {
  return text.replace(/[\r\n\u2028\u2029]/g, ' ').replaceAll('*/', '* /');
}

/**
 * 1. Export formatted sanitized HAR JSON.
 */
export function exportSanitizedHar(parsedOrRaw, options = {}) {
  if (parsedOrRaw && parsedOrRaw.sanitizedHar) {
    return JSON.stringify(parsedOrRaw.sanitizedHar, null, 2);
  }
  const harObj = parsedOrRaw?.rawHar || parsedOrRaw;
  const { sanitizedHar } = scanAndRedactHar(harObj, options);
  return JSON.stringify(sanitizedHar, null, 2);
}

const OPENAPI_METHODS = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace']);
const OPENAPI_HEADER_EXCLUSIONS = new Set(['accept', 'authorization', 'content-type', 'cookie', 'set-cookie']);
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~\w-]+$/;
const JSON_MIME_RE = /^[\w.-]+\/(?:json|[\w.-]+\+json)$/i;

function capturedUrl(entry) {
  if (!/^(https?:\/\/|\/(?!\/))/i.test(entry.url)) return null;
  try {
    const url = new URL(entry.url, 'http://relative.invalid');
    return { pathname: url.pathname, search: url.search, query: url.searchParams,
      origin: entry.url.startsWith('/') ? null : url.origin };
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    // A sanitized host can be a placeholder. Its relative path is still usable.
    const match = /^https?:\/\/([^/?#]*)([^#]*)/i.exec(entry.url);
    if (!match || !/(?:<|%3c)REDACTED_/i.test(match[1])) return null;
    const relative = match[2].startsWith('/') ? match[2] : '/' + match[2];
    const url = new URL('http://relative.invalid' + relative);
    return { pathname: url.pathname, search: url.search, query: url.searchParams, origin: null };
  }
}

function templatePath(pathname) {
  const parameters = [];
  const counts = { id: 0, uuid: 0 };
  const segments = pathname.split('/').map((segment) => {
    let value;
    try {
      value = decodeURIComponent(segment);
    } catch (error) {
      if (!(error instanceof URIError)) throw error;
      value = segment;
    }
    const kind = /^\d+$/.test(value) ? 'id' : UUID_RE.test(value) ? 'uuid' : null;
    if (!kind) return segment.replaceAll('{', '%7B').replaceAll('}', '%7D');
    const count = ++counts[kind];
    const name = count === 1 ? kind : kind + count;
    parameters.push({ name, kind });
    return '{' + name + '}';
  });
  return { path: segments.join('/'), shape: segments.map((segment) => segment.startsWith('{') ? '{}' : segment).join('/'), parameters };
}

function jsonType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return Number.isInteger(value) ? 'integer' : typeof value;
}

function groupBy(values, keyFor) {
  const groups = new Map();
  for (const value of values) {
    const key = keyFor(value);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(value);
  }
  return groups;
}

function inferJsonSchema(examples) {
  const hasFraction = examples.some((value) => typeof value === 'number' && !Number.isInteger(value));
  const schemas = Array.from(groupBy(examples, (value) => hasFraction && typeof value === 'number' ? 'number' : jsonType(value)),
    ([type, values]) => {
      if (type === 'array') return { type, items: inferJsonSchema(values.flat()) };
      if (type !== 'object') return { type };
      const fields = groupBy(values.flatMap((value) => Object.entries(value)), ([name]) => name);
      const properties = Object.fromEntries(Array.from(fields, ([name, occurrences]) => [
        name, inferJsonSchema(occurrences.map(([, value]) => value)),
      ]));
      const required = Array.from(fields).filter(([, occurrences]) => occurrences.length === values.length).map(([name]) => name);
      return required.length ? { type, properties, required } : { type, properties };
    });
  if (schemas.length > 1) return { anyOf: schemas };
  return schemas[0] ?? {};
}

function queryValue(value) {
  if (value === 'true' || value === 'false') return value === 'true';
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(value)) {
    const number = Number(value);
    if (Number.isFinite(number) && (!Number.isInteger(number) || Number.isSafeInteger(number))) return number;
  }
  return value;
}

function collectParameters(observations, where) {
  const occurrences = new Map();
  for (const { entry, url } of observations) {
    let values;
    if (where === 'query') {
      const fromUrl = Array.from(url.query);
      const names = new Set(url.query.keys());
      values = [...fromUrl, ...entry.queryParams.filter(({ name }) => !names.has(name)).map(({ name, value }) => [name, value])];
    } else {
      values = filterReplayHeaders(entry.headers)
        .filter(({ name }) => HEADER_NAME_RE.test(name) && !OPENAPI_HEADER_EXCLUSIONS.has(name.toLowerCase()))
        .map(({ name, value }) => [name.toLowerCase(), value]);
    }
    const strings = values.filter(([name, value]) => typeof name === 'string' && name && typeof value === 'string');
    for (const [name, group] of groupBy(strings, ([name]) => name)) {
      if (!occurrences.has(name)) occurrences.set(name, []);
      occurrences.get(name).push(group.map(([, value]) => where === 'query' ? queryValue(value) : value));
    }
  }
  return Array.from(occurrences, ([name, samples]) => {
    const items = inferJsonSchema(samples.flat());
    const schema = samples.some((values) => values.length > 1) ? { type: 'array', items } : items;
    return { name, in: where, required: samples.length === observations.length, schema };
  });
}

function collectJsonContent(observations, request) {
  const examples = [];
  for (const { entry } of observations) {
    const text = request ? entry.requestBody : entry.responseBody;
    if (!text) continue;
    const headers = request ? entry.headerMap : entry.responseHeaderMap;
    const mime = request ? entry.requestMimeType : entry.mimeType;
    const header = headers['content-type'];
    const mediaType = (mime || (Array.isArray(header) ? header[0] : header) || '').split(';')[0].trim().toLowerCase();
    if (!JSON_MIME_RE.test(mediaType) && !/^\s*[[{]/.test(text)) continue;
    try {
      examples.push({ mediaType: JSON_MIME_RE.test(mediaType) ? mediaType : 'application/json', value: JSON.parse(text) });
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      // A redacted or invalid captured body has no JSON example to infer from.
    }
  }
  return {
    count: examples.length,
    content: Object.fromEntries(Array.from(groupBy(examples, ({ mediaType }) => mediaType),
      ([mediaType, group]) => [mediaType, { schema: inferJsonSchema(group.map(({ value }) => value)) }])),
  };
}

function observedStatus({ entry }) {
  return Number.isInteger(entry.status) && entry.status >= 100 && entry.status <= 599 ? String(entry.status) : 'default';
}

/** Infer an OpenAPI contract from a sanitized capture without embedding body examples. */
export function inferOpenApiFromHar(sanitizedHar, { title = 'Captured API', version = '1.0.0' } = {}) {
  const paths = {};
  const servers = new Set();
  const routes = new Map();
  for (const entry of normalizeEntries(sanitizedHar)) {
    const url = capturedUrl(entry);
    const method = entry.method.toLowerCase();
    if (!url || !OPENAPI_METHODS.has(method)) continue;
    const template = templatePath(url.pathname);
    if (url.origin) servers.add(url.origin);
    if (!routes.has(template.shape)) routes.set(template.shape, {
      path: template.path, parameters: template.parameters.map(({ name }) => ({ name, kinds: new Set() })), methods: new Map(),
    });
    const route = routes.get(template.shape);
    template.parameters.forEach(({ kind }, index) => route.parameters[index].kinds.add(kind));
    if (!route.methods.has(method)) route.methods.set(method, []);
    route.methods.get(method).push({ entry, url });
  }
  for (const { path, parameters, methods } of routes.values()) {
    const item = {};
    if (parameters.length) item.parameters = parameters.map(({ name, kinds }) => {
      const schemas = Array.from(kinds, (kind) => kind === 'id' ? { type: 'integer' } : { type: 'string', format: 'uuid' });
      return { name, in: 'path', required: true, schema: schemas.length === 1 ? schemas[0] : { anyOf: schemas } };
    });
    for (const [method, observations] of methods) {
      const parameters = [...collectParameters(observations, 'query'), ...collectParameters(observations, 'header')];
      const requestBody = collectJsonContent(observations, true);
      const responses = Object.fromEntries(Array.from(groupBy(observations, observedStatus), ([status, samples]) => {
        const response = { description: status === 'default' ? 'Captured response without an HTTP status' : 'HTTP ' + status };
        const { count, content } = collectJsonContent(samples, false);
        if (count) response.content = content;
        return [status, response];
      }));
      item[method] = { responses };
      if (parameters.length) item[method].parameters = parameters;
      if (requestBody.count) item[method].requestBody = {
        required: requestBody.count === observations.length, content: requestBody.content,
      };
    }
    paths[path] = item;
  }
  const spec = { openapi: '3.1.0', info: { title, version }, paths };
  if (servers.size) spec.servers = Array.from(servers, (url) => ({ url }));
  return spec;
}

const K6_HOP_HEADERS = new Set(['proxy-authorization', 'proxy-connection', 'keep-alive', 'te', 'trailer', 'transfer-encoding', 'upgrade']);

/** Generate an opt-in k6 replay script from sanitized requests. */
export function exportK6(sanitizedHar) {
  const lines = [
    "import http from 'k6/http';",
    "import { check, sleep } from 'k6';",
    '',
    '// Set BASE_URL to the target origin. API_TOKEN can supply a captured bearer or API key header.',
    "const baseUrl = (__ENV.BASE_URL || '').replace(/\\/+$/, '');",
    "if (!/^https?:\\/\\/[^/?#@\\s]+(?:\\/[^?#\\s]*)?$/i.test(baseUrl)) throw new Error('Set BASE_URL to an HTTP(S) target');",
    'const apiToken = __ENV.API_TOKEN;',
    '',
    'export const options = { maxRedirects: 0 };',
    '',
    'export default function () {',
  ];
  for (const entry of normalizeEntries(sanitizedHar)) {
    const url = capturedUrl(entry);
    if (!url || !HEADER_NAME_RE.test(entry.method)) continue;
    const headers = new Map();
    for (const { name, value } of filterReplayHeaders(entry.headers)) {
      const lower = name.toLowerCase();
      if (!HEADER_NAME_RE.test(name) || typeof value !== 'string' || /[\r\n]/.test(value) || K6_HOP_HEADERS.has(lower)) continue;
      headers.set(lower, headers.has(lower) ? headers.get(lower) + (lower === 'cookie' ? '; ' : ', ') + value : value);
    }
    let body = entry.requestBody;
    if (body === null && /^application\/x-www-form-urlencoded\b/i.test(entry.requestMimeType) && entry.requestParams.length) {
      body = new URLSearchParams(entry.requestParams.map(({ name, value }) => [name, value])).toString();
    }
    if (body !== null && entry.requestMimeType && !headers.has('content-type')) {
      headers.set('content-type', entry.requestMimeType);
    }
    const pathname = url.pathname + url.search;
    const status = observedStatus({ entry });
    lines.push('  {', '    const headers = Object.fromEntries(' + JSON.stringify(Array.from(headers)) + ');');
    if (/^Bearer\s+<REDACTED_[A-Z0-9_]+>$/i.test(headers.get('authorization') ?? '')) {
      lines.push("    if (apiToken) headers.authorization = 'Bearer ' + apiToken;");
    }
    for (const key of ['x-api-key', 'api-key', 'apikey']) {
      if (/^<REDACTED_[A-Z0-9_]+>$/.test(headers.get(key) ?? '')) {
        lines.push('    if (apiToken) headers[' + JSON.stringify(key) + '] = apiToken;');
      }
    }
    lines.push(
      '    const response = http.request(' + JSON.stringify(entry.method) + ', baseUrl + ' + JSON.stringify(pathname)
        + ', ' + JSON.stringify(body) + ', { headers });',
      '    check(response, { ' + JSON.stringify(entry.method + ' request ' + (entry.index + 1)) + ': (res) => '
        + (status === 'default' ? 'res.status > 0' : 'res.status === ' + status) + ' });',
      '  }',
    );
  }
  lines.push('  sleep(1);', '}', '');
  return lines.join('\n');
}

/**
 * 2. Export cURL commands for bash or PowerShell.
 */
export function exportCurl(entriesInput, { shell = 'bash' } = {}) {
  const entries = replayEntries(entriesInput);
  const isPs = shell === 'powershell' || shell === 'pwsh';
  const cont = isPs ? ' `' : ' \\';
  const blocks = [];

  for (const entry of entries) {
    const headers = filterReplayHeaders(entry.headers);
    const lines = [];
    const headerComment = `# [${entry.index + 1}] ${entry.method} (HTTP ${entry.status})`;
    lines.push(headerComment);

    const cmd = isPs ? 'curl.exe' : 'curl';
    const quote = isPs ? psSingleQuote : bashSingleQuote;
    const parts = [`${cmd} -X ${entry.method} --globoff --url ${quote(entry.url)}`];

    for (const h of headers) {
      parts.push(`  -H ${quote(`${h.name}: ${h.value}`)}`);
    }
    if (entry.requestBody && !['GET', 'HEAD'].includes(entry.method)) {
      if (entry.requestBody.includes('\0')) throw new Error('Cannot export NUL in a shell argument');
      parts.push(`  --data-raw ${quote(entry.requestBody)}`);
    }
    lines.push(parts.join(`${cont}\n`));
    blocks.push(lines.join('\n'));
  }

  return blocks.join('\n\n') + '\n';
}

/**
 * 3. Export runnable @playwright/test TypeScript API test suite.
 */
export function exportPlaywrightTest(entriesInput) {
  const entries = replayEntries(entriesInput);
  const lines = [
    `import { test, expect } from '@playwright/test';`,
    ``,
    `// Generated by ProtocolLens v0.5.1 — Zero-upload local HAR exporter`,
    ``,
    `test.describe('ProtocolLens Replay Suite', () => {`,
  ];

  for (const entry of entries) {
    const title = `${entry.index + 1}. ${entry.method} ${entry.pathname}`;
    const headers = filterReplayHeaders(entry.headers);
    lines.push(`  test(${JSON.stringify(title)}, async ({ request }) => {`);
    lines.push(`    const response = await request.fetch(${JSON.stringify(entry.url)}, {`);
    lines.push(`      method: ${JSON.stringify(entry.method)},`);
    if (headers.length) {
      lines.push(`      headers: Object.fromEntries(${JSON.stringify(headers.map(({name, value}) => [name, value]))}),`);
    }
    if (entry.requestBody && !['GET', 'HEAD'].includes(entry.method)) {
      lines.push(`      data: ${JSON.stringify(entry.requestBody)},`);
    }
    lines.push(`    });`);
    if (entry.status > 0) {
      lines.push(`    expect(response.status()).toBe(${entry.status});`);
    } else {
      lines.push(`    expect(response.ok()).toBeTruthy();`);
    }
    if (entry.status !== 204 && entry.method !== 'HEAD' && entry.responseBody && entry.mimeType.includes('json')) {
      lines.push(`    const body = await response.json();`);
      lines.push(`    expect(body).toBeTruthy();`);
    }
    lines.push(`  });`);
    lines.push(``);
  }

  lines.push(`});`);
  return lines.join('\n') + '\n';
}

/**
 * 4. Export runnable pytest + httpx Python test module.
 */
export function exportPytestHttpx(entriesInput) {
  const entries = replayEntries(entriesInput);
  const lines = [
    `"""Generated by ProtocolLens v0.5.1 — pytest + httpx API replay suite."""`,
    `import json`,
    `import httpx`,
    `import pytest`,
    ``,
    ``,
    `@pytest.fixture(scope="module")`,
    `def client():`,
    `    with httpx.Client(timeout=15.0) as c:`,
    `        yield c`,
    ``,
  ];

  for (const entry of entries) {
    const fnName = `test_${entry.index + 1}_${toSafeIdentifier(`${entry.method.toLowerCase()}_${entry.pathname}`)}`;
    const headers = filterReplayHeaders(entry.headers);
    const request = `client.request(${JSON.stringify(entry.method)}, ${JSON.stringify(entry.url)}, headers=headers`;

    lines.push(``);
    lines.push(`def ${fnName}(client: httpx.Client):`);
    lines.push(`    headers = ${JSON.stringify(Object.fromEntries(headers.map((h) => [h.name, h.value])), null, 4).replace(/\n/g, '\n    ')}`);
    if (entry.requestBody && !['GET', 'HEAD'].includes(entry.method)) {
      if (entry.requestJson != null || entry.requestBody.trim() === 'null') {
        lines.push(`    payload = json.loads(${JSON.stringify(entry.requestBody)})`);
        lines.push(`    resp = ${request}, content=json.dumps(payload))`);
      } else {
        lines.push(`    resp = ${request}, content=${JSON.stringify(entry.requestBody)})`);
      }
    } else {
      lines.push(`    resp = ${request})`);
    }
    if (entry.status > 0) {
      lines.push(`    assert resp.status_code == ${entry.status}`);
    } else {
      lines.push(`    assert resp.is_success`);
    }
    if (entry.status !== 204 && entry.method !== 'HEAD' && entry.responseBody && entry.mimeType.includes('json')) {
      lines.push(`    assert resp.json() is not None`);
    }
  }

  return lines.join('\n') + '\n';
}

function inferTsTypeFromValue(val, indent = '  ') {
  if (val === null || val === undefined) return 'unknown';
  if (typeof val === 'string') return 'string';
  if (typeof val === 'number') return 'number';
  if (typeof val === 'boolean') return 'boolean';
  if (Array.isArray(val)) {
    if (!val.length) return 'unknown[]';
    return `${inferTsTypeFromValue(val[0], indent)}[]`;
  }
  if (typeof val === 'object') {
    const entries = Object.entries(val);
    if (!entries.length) return 'Record<string, unknown>';
    const inner = entries.map(([k, v]) => `${indent}  ${/^[a-zA-Z_$][\w$]*$/.test(k) ? k : JSON.stringify(k)}: ${inferTsTypeFromValue(v, indent + '  ')};`);
    return `{\n${inner.join('\n')}\n${indent}}`;
  }
  return 'unknown';
}

function openApiSchemaToTs(schema, schemas = {}, indent = '  ') {
  if (!schema || typeof schema !== 'object') return 'unknown';
  if (schema.$ref) {
    const name = schema.$ref.split('/').pop();
    return toPascalCase(name);
  }
  if (Array.isArray(schema.enum)) {
    return schema.enum.map((v) => JSON.stringify(v)).join(' | ');
  }
  if (schema.type === 'string') return 'string';
  if (schema.type === 'integer' || schema.type === 'number') return 'number';
  if (schema.type === 'boolean') return 'boolean';
  if (schema.type === 'array') {
    return `${openApiSchemaToTs(schema.items, schemas, indent)}[]`;
  }
  if (schema.type === 'object' || schema.properties) {
    const req = new Set(schema.required || []);
    const props = Object.entries(schema.properties || {});
    if (!props.length) return 'Record<string, unknown>';
    const inner = props.map(([k, v]) => {
      const opt = req.has(k) ? '' : '?';
      return `${indent}  ${/^[a-zA-Z_$][\w$]*$/.test(k) ? k : JSON.stringify(k)}${opt}: ${openApiSchemaToTs(v, schemas, indent + '  ')};`;
    });
    return `{\n${inner.join('\n')}\n${indent}}`;
  }
  return 'unknown';
}

function isOpenApiInput(specOrHar) {
  if (!specOrHar || typeof specOrHar !== 'object') return false;
  return specOrHar.kind === 'openapi' || typeof specOrHar.openapi === 'string' || typeof specOrHar.swagger === 'string';
}

const RESPONSE_READER = `async function readResponse<T>(res: Response): Promise<T | string | undefined> {
  if (!res.ok) throw new Error('HTTP ' + res.status);
  if (res.status === 204 || res.status === 205) return undefined;
  const text = await res.text();
  if (!text) return undefined;
  const mime = res.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  return mime?.endsWith('/json') || mime?.endsWith('+json') ? JSON.parse(text) as T : text;
}`;

function parameterShape(parameter, optional = false) {
  const key = /^[A-Za-z_$][\w$]*$/.test(parameter.name) ? parameter.name : JSON.stringify(parameter.name);
  return `${key}${optional ? '?' : ''}: ${['integer','number'].includes(parameter.type) ? 'number' : 'string'}`;
}

function tsDeclaration(name, type) {
  return type.startsWith('{') ? `export interface ${name} ${type}` : `export type ${name} = ${type};`;
}

/**
 * 5. Export typed TypeScript interfaces + native fetch ApiClient from OpenAPI or HAR.
 */
export function exportTypeScriptClient(specOrHar) {
  if (isOpenApiInput(specOrHar)) {
    const spec = specOrHar.kind === 'openapi' ? specOrHar : parseOpenApi(specOrHar);
    const lines = [
      commentText(`// Generated by ProtocolLens v0.5.1 from OpenAPI ${spec.specVersion} (${spec.title} v${spec.version})`),
      RESPONSE_READER,
      ``,
    ];

    for (const [name, schema] of Object.entries(spec.schemas || {})) {
      const typeName = toPascalCase(name);
      lines.push(tsDeclaration(typeName, openApiSchemaToTs(schema, spec.schemas, '')));
      lines.push(``);
    }

    lines.push(`export interface ApiClientOptions {`);
    lines.push(`  baseUrl?: string;`);
    lines.push(`  headers?: Record<string, string>;`);
    lines.push(`  fetchImpl?: typeof fetch;`);
    lines.push(`}`);
    lines.push(``);
    lines.push(`export class ApiClient {`);
    lines.push(`  private readonly baseUrl: string;`);
    lines.push(`  private readonly defaultHeaders: Record<string, string>;`);
    lines.push(`  private readonly fetchImpl: typeof fetch;`);
    lines.push(``);
    lines.push(`  constructor(options: ApiClientOptions = {}) {`);
    lines.push(`    this.baseUrl = (options.baseUrl || ${JSON.stringify(spec.servers[0] || 'http://127.0.0.1:4010')}).replace(/\\/$/, '');`);
    lines.push(`    this.defaultHeaders = options.headers || {};`);
    lines.push(`    this.fetchImpl = options.fetchImpl || globalThis.fetch;`);
    lines.push(`  }`);
    lines.push(``);

    const methodNames = new Set(['constructor','baseUrl','defaultHeaders','fetchImpl','then']);
    for (const ep of spec.endpoints) {
      safeMethod(ep.method);
      const baseName = toCamelCase(ep.operationId);
      let methodName = baseName;
      for (let suffix = 2; methodNames.has(methodName); suffix++) methodName = baseName + suffix;
      methodNames.add(methodName);
      const parameters = new Map(ep.parameters.map(param => [`${param.in}:${param.name}`,param]));
      const pathParams = [...parameters.values()].filter(param => param.in === 'path');
      const queryParams = [...parameters.values()].filter(param => param.in === 'query');
      const hasBody = Boolean(ep.requestBodySchema);
      const okResp = ep.responses['200'] || ep.responses['201'] || ep.responses['204'] || Object.values(ep.responses)[0];
      const retType = okResp?.schema ? openApiSchemaToTs(okResp.schema, spec.schemas, '  ') : 'unknown';

      const args = [];
      if (pathParams.length) {
        const shape = pathParams.map(param => parameterShape(param)).join('; ');
        args.push(`params: { ${shape} }`);
      }
      if (hasBody) {
        args.push(`body: ${openApiSchemaToTs(ep.requestBodySchema, spec.schemas, '  ')}`);
      }
      if (queryParams.length) {
        const shape = queryParams.map(param => parameterShape(param, true)).join('; ');
        args.push(`query?: { ${shape} }`);
      }

      const pathExpr = ep.path.split(/(\{[^{}]+\})/g).map(part => {
        const name = part.slice(1,-1);
        return part.startsWith('{') && parameters.has('path:' + name)
          ? `encodeURIComponent(String(params[${JSON.stringify(name)}]))` : JSON.stringify(part);
      }).join(' + ');
      lines.push(`  // ${commentText(`${ep.method} ${ep.path} — ${ep.summary}`)}`);
      lines.push(`  async ${methodName}(${args.join(', ')}): Promise<${retType} | string | undefined> {`);
      if (queryParams.length) {
        lines.push(`    const qs = query ? '?' + new URLSearchParams(Object.entries(query).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])).toString() : '';`);
      }
      lines.push(`    const url = this.baseUrl + ${pathExpr}${queryParams.length ? ' + qs' : ''};`);
      lines.push(`    const res = await this.fetchImpl(url, {`);
      lines.push(`      method: ${JSON.stringify(ep.method)},`);
      lines.push(`      headers: { 'Content-Type': 'application/json', ...this.defaultHeaders },`);
      if (hasBody) {
        lines.push(`      body: JSON.stringify(body),`);
      }
      lines.push(`    });`);
      lines.push(`    return readResponse<${retType}>(res);`);
      lines.push(`  }`);
      lines.push(``);
    }

    lines.push(`}`);
    return lines.join('\n') + '\n';
  }

  // HAR -> TypeScript interfaces + client
  const entries = replayEntries(specOrHar);
  const lines = [
    `// Generated by ProtocolLens v0.5.1 from HAR capture (${entries.length} endpoints)`,
    RESPONSE_READER,
    ``,
  ];

  const seenNames = new Set();
  const methodDefs = [];

  for (const entry of entries) {
    const prefix = toPascalCase(`${entry.method}_${entry.pathname}`);
    let baseName = prefix;
    for (let suffix = 2; seenNames.has(baseName); suffix++) baseName = prefix + suffix;
    seenNames.add(baseName);

    const reqTypeName = `${baseName}Request`;
    const resTypeName = `${baseName}Response`;
    if (entry.requestJson && typeof entry.requestJson === 'object' && !Array.isArray(entry.requestJson)) {
      lines.push(tsDeclaration(reqTypeName, inferTsTypeFromValue(entry.requestJson, '')));
      lines.push(``);
    }
    if (entry.responseJson && typeof entry.responseJson === 'object' && !Array.isArray(entry.responseJson)) {
      lines.push(tsDeclaration(resTypeName, inferTsTypeFromValue(entry.responseJson, '')));
      lines.push(``);
    }
    methodDefs.push({ entry, baseName, reqTypeName, resTypeName });
  }

  lines.push(`export class CapturedApiClient {`);
  lines.push(`  constructor(private readonly origins: Record<string, string> = {}, private readonly headers: Record<string, string> = {}) {}`);
  lines.push(``);

  for (const { entry, baseName, reqTypeName, resTypeName } of methodDefs) {
    const fnName = toCamelCase(baseName);
    const hasReqInterface = entry.requestJson && typeof entry.requestJson === 'object' && !Array.isArray(entry.requestJson);
    const hasResInterface = entry.responseJson && typeof entry.responseJson === 'object' && !Array.isArray(entry.responseJson);
    const argStr = hasReqInterface ? `body: ${reqTypeName}` : '';
    const retStr = hasResInterface ? resTypeName : 'unknown';

    lines.push(`  async ${fnName}(${argStr}): Promise<${retStr} | string | undefined> {`);
    lines.push(`    const url = new URL(${JSON.stringify(entry.url)});`);
    lines.push(`    const origin = this.origins[url.origin] ?? url.origin;`);
    lines.push(`    const res = await fetch(origin + url.pathname + url.search, {`);
    lines.push(`      method: ${JSON.stringify(entry.method)},`);
    lines.push(`      headers: { 'Content-Type': 'application/json', ...this.headers },`);
    if (hasReqInterface) {
      lines.push(`      body: JSON.stringify(body),`);
    }
    lines.push(`    });`);
    lines.push(`    return readResponse<${retStr}>(res);`);
    lines.push(`  }`);
    lines.push(``);
  }

  lines.push(`}`);
  return lines.join('\n') + '\n';
}

function sampleFromOpenApiSchema(schema, schemas = {}, depth = 0) {
  if (!schema || depth > 5) return {};
  if (schema.example !== undefined) return schema.example;
  if (schema.$ref) {
    const name = schema.$ref.split('/').pop();
    return sampleFromOpenApiSchema(schemas[name], schemas, depth + 1);
  }
  if (Array.isArray(schema.enum) && schema.enum.length) return schema.enum[0];
  if (schema.type === 'string') {
    if (schema.format === 'date-time') return '2026-12-06T12:00:00Z';
    if (schema.format === 'uuid') return '00000000-0000-4000-8000-000000000001';
    if (schema.format === 'email') return 'demo@example.invalid';
    return 'sample_string';
  }
  if (schema.type === 'integer') return 42;
  if (schema.type === 'number') return 19.99;
  if (schema.type === 'boolean') return true;
  if (schema.type === 'array') return [sampleFromOpenApiSchema(schema.items, schemas, depth + 1)];
  if (schema.type === 'object' || schema.properties) {
    const out = {};
    for (const [k, v] of Object.entries(schema.properties || {})) {
      out[k] = sampleFromOpenApiSchema(v, schemas, depth + 1);
    }
    return out;
  }
  return {};
}

/**
 * 6. Export zero-dependency standalone node:http mock server (.mjs).
 */
export function exportMockServer(specOrHar, { port = 4010 } = {}) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid mock port');
  const routes = [];

  if (isOpenApiInput(specOrHar)) {
    const spec = specOrHar.kind === 'openapi' ? specOrHar : parseOpenApi(specOrHar);
    for (const ep of spec.endpoints) {
      const statusStr = Object.keys(ep.responses).find((k) => k.startsWith('2')) || '200';
      const status = Number(statusStr) || 200;
      const respObj = ep.responses[statusStr];
      const body = respObj?.schema ? sampleFromOpenApiSchema(respObj.schema, spec.schemas) : { ok: true, operationId: ep.operationId };
      routes.push({
        method: safeMethod(ep.method),
        pathPattern: ep.path.replace(/\{([^}]+)\}/g, ':$1'),
        status,
        contentType: 'application/json; charset=utf-8',
        body,
      });
    }
  } else {
    const entries = replayEntries(specOrHar);
    for (const entry of entries) {
      const operationName = entry.requestJson?.operationName || entry.graphql?.operationName;
      routes.push({
        method: entry.method,
        pathPattern: entry.pathname || '/',
        operationName: operationName === 'AnonymousOperation' ? undefined : operationName,
        query: entry.graphql?.query.trim(),
        status: entry.status || 200,
        contentType: entry.mimeType || 'application/json; charset=utf-8',
        body: entry.responseJson !== null ? entry.responseJson : (entry.responseBody ?? { ok: true }),
      });
    }
  }

  const warnings = [];
  const seen = new Set();
  for (const route of routes) {
    const key = route.method + ' ' + route.pathPattern.replace(/:[^/]+/g, ':param');
    if (seen.has(key)) warnings.push('// WARNING: Route conflict ' + commentText(key) + '; ambiguous matches return 409.');
    seen.add(key);
  }
  return `#!/usr/bin/env node
// Generated by ProtocolLens v0.5.1 — Zero-dependency local mock server
${warnings.join('\n')}
import http from 'node:http';

const PORT = Number(process.env.PORT || ${port});
const ROUTES = JSON.parse(${JSON.stringify(JSON.stringify(routes))});

function matchPath(pattern, pathname) {
  const pSegs = pattern.split('/').filter(Boolean);
  const aSegs = pathname.split('/').filter(Boolean);
  if (pSegs.length !== aSegs.length) return false;
  return pSegs.every((segment, index) => segment.startsWith(':') || segment === aSegs[index]);
}

const server = http.createServer(async (req, res) => {
  if (!req.url.startsWith('/')) return res.writeHead(400).end('Invalid request target');
  const url = new URL('http://127.0.0.1' + req.url);

  if (url.pathname === '/__health') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, routes: ROUTES.length }));
    return;
  }

  let candidates = ROUTES.filter(route => route.method === req.method && matchPath(route.pathPattern, url.pathname));
  if (candidates.some(route => route.operationName || route.query)) {
    let payload;
    try {
      let text = '';
      req.setEncoding('utf8');
      for await (const chunk of req) {
        text += chunk;
        if (text.length > 1048576) return res.writeHead(413).end();
      }
      payload = JSON.parse(text);
    } catch (error) {
      return res.writeHead(400).end('Invalid GraphQL body');
    }
    const operation = Array.isArray(payload) ? payload[0] : payload;
    const query = typeof operation?.query === 'string' ? operation.query.trim() : '';
    const name = operation?.operationName || /^(?:query|mutation|subscription)\\s+(\\w+)/.exec(query)?.[1];
    candidates = candidates.filter(route => name ? route.operationName === name : query && route.query === query);
    if (candidates.length > 1 && query) candidates = candidates.filter(route => route.query === query);
  }
  if (candidates.length > 1) return res.writeHead(409).end('Ambiguous mock route');
  const [matched] = candidates;

  if (!matched) {
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not Found', method: req.method, path: url.pathname }));
    return;
  }

  const payload = typeof matched.body === 'string' ? matched.body : JSON.stringify(matched.body, null, 2);
  res.writeHead(matched.status, { 'Content-Type': matched.contentType });
  res.end(payload);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(\`ProtocolLens mock server listening on http://127.0.0.1:\${server.address().port} (\${ROUTES.length} routes)\`);
});
`;
}
