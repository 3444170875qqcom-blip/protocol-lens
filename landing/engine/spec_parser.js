/**
 * ProtocolLens v0.5.1 — Offline JWT Decoder, Protobuf Wire + .proto Parser, OpenAPI 3.x/Swagger 2.0 Parser
 * Zero external dependencies, pure ESM (browser + Node).
 */

function base64UrlToBytes(str) {
  let b64 = String(str || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  while (b64.length % 4 !== 0) b64 += '=';
  if (typeof atob === 'function') {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

function bytesToUtf8(bytes) {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hexStr) {
  const clean = String(hexStr || '')
    .replace(/0x/gi, '')
    .replace(/[^0-9a-fA-F]/g, '');
  if (!clean.length || clean.length % 2 !== 0) {
    throw new Error('Invalid hex input: must have an even non-zero number of hex characters');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Offline JWT Decoder (no signature verification / zero network calls).
 */
export function decodeJwt(token, { nowMs = Date.now() } = {}) {
  const cleaned = String(token || '').trim().replace(/^Bearer\s+/i, '');
  const parts = cleaned.split('.');
  if (parts.length !== 3) {
    throw new Error(`Invalid JWT format: expected 3 dot-separated segments, got ${parts.length}`);
  }

  const [rawHeader, rawPayload, rawSig] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(bytesToUtf8(base64UrlToBytes(rawHeader)));
  } catch (err) {
    throw new Error(`Failed to decode JWT header JSON: ${err.message}`);
  }
  try {
    payload = JSON.parse(bytesToUtf8(base64UrlToBytes(rawPayload)));
  } catch (err) {
    throw new Error(`Failed to decode JWT payload JSON: ${err.message}`);
  }

  const warnings = [];
  const alg = header?.alg;
  if (!alg || String(alg).toLowerCase() === 'none') {
    warnings.push({
      severity: 'critical',
      code: 'ALG_NONE',
      message: 'JWT uses unsecured algorithm "none" (or missing alg) — signature bypass risk.',
    });
  } else if (/^HS(256|384|512)$/i.test(String(alg))) {
    warnings.push({
      severity: 'info',
      code: 'SYMMETRIC_ALG',
      message: `Symmetric HMAC algorithm (${alg}) requires strong shared secret & algorithm pinning.`,
    });
  } else if (/^RS1|ES1|MD5/i.test(String(alg))) {
    warnings.push({
      severity: 'high',
      code: 'WEAK_ALG',
      message: `Weak cryptographic algorithm detected: ${alg}.`,
    });
  }

  if (!rawSig) {
    warnings.push({
      severity: 'critical',
      code: 'EMPTY_SIGNATURE',
      message: 'JWT signature segment is empty.',
    });
  }

  const nowSec = Math.floor(nowMs / 1000);
  const timestamps = {};
  for (const key of ['iat', 'nbf', 'exp']) {
    if (typeof payload[key] === 'number' && Number.isFinite(payload[key])) {
      timestamps[key] = {
        epoch: payload[key],
        iso: new Date(payload[key] * 1000).toISOString(),
        deltaSec: payload[key] - nowSec,
      };
    }
  }

  let expiryStatus = 'no_exp';
  if (timestamps.exp) {
    if (timestamps.exp.epoch <= nowSec) {
      expiryStatus = 'expired';
      warnings.push({
        severity: 'warning',
        code: 'TOKEN_EXPIRED',
        message: `Token expired at ${timestamps.exp.iso}.`,
      });
    } else {
      expiryStatus = 'valid';
    }
  } else {
    warnings.push({
      severity: 'warning',
      code: 'NO_EXP_CLAIM',
      message: 'Token has no "exp" expiration claim.',
    });
  }

  if (timestamps.nbf && timestamps.nbf.epoch > nowSec) {
    if (expiryStatus !== 'expired') expiryStatus = 'not_yet_valid';
    warnings.push({
      severity: 'warning',
      code: 'TOKEN_NOT_YET_VALID',
      message: `Token is not valid until ${timestamps.nbf.iso}.`,
    });
  }

  const sigBytes = rawSig ? base64UrlToBytes(rawSig) : new Uint8Array(0);

  return {
    verification: 'Decoded only (signature not verified)',
    header,
    payload,
    signature: {
      raw: rawSig,
      byteLength: sigBytes.length,
      hexPreview: bytesToHex(sigBytes.slice(0, 16)) + (sigBytes.length > 16 ? '…' : ''),
    },
    timestamps,
    expiryStatus,
    warnings,
  };
}

/**
 * Schema-less Protobuf Wire Format Decoder (hex or base64).
 */
function readVarint(bytes, offset) {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < bytes.length) {
    const b = bytes[pos++];
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7n;
    if (shift > 64n) {
      throw new Error(`Varint overflow at byte offset ${offset}`);
    }
  }
  throw new Error(`Truncated varint at byte offset ${offset}`);
}

function zigzagDecode(n) {
  return (n >> 1n) ^ -(n & 1n);
}

function isPrintableUtf8(bytes) {
  if (!bytes.length) return false;
  try {
    const str = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    let printable = 0;
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      if (code === 9 || code === 10 || code === 13 || (code >= 32 && code !== 127)) {
        printable++;
      }
    }
    return printable / str.length >= 0.92;
  } catch {
    return false;
  }
}

function decodeWireBytes(bytes, depth = 0, maxDepth = 6) {
  const fields = [];
  let offset = 0;

  while (offset < bytes.length) {
    const startOffset = offset;
    const tagRes = readVarint(bytes, offset);
    offset = tagRes.nextOffset;
    const tag = Number(tagRes.value);
    const wireType = tag & 0x07;
    const fieldNumber = Number(tagRes.value >> 3n);

    if (fieldNumber <= 0 || fieldNumber > 536870911) {
      throw new Error(`Invalid protobuf field number ${fieldNumber} at offset ${startOffset}`);
    }

    if (wireType === 0) {
      const valRes = readVarint(bytes, offset);
      offset = valRes.nextOffset;
      const u = valRes.value;
      const s64 = BigInt.asIntN(64, u);
      const zig = zigzagDecode(u);
      fields.push({
        fieldNumber,
        wireType: 0,
        wireTypeName: 'varint',
        offset: startOffset,
        length: offset - startOffset,
        value: {
          uint64: u.toString(),
          int64: s64.toString(),
          sint64: zig.toString(),
          bool: u === 0n ? false : u === 1n ? true : undefined,
        },
      });
    } else if (wireType === 1) {
      if (offset + 8 > bytes.length) throw new Error(`Truncated 64-bit field at offset ${offset}`);
      const slice = bytes.slice(offset, offset + 8);
      const dv = new DataView(slice.buffer, slice.byteOffset, 8);
      const uint64 = dv.getBigUint64(0, true);
      const int64 = dv.getBigInt64(0, true);
      const float64 = dv.getFloat64(0, true);
      offset += 8;
      fields.push({
        fieldNumber,
        wireType: 1,
        wireTypeName: '64-bit',
        offset: startOffset,
        length: offset - startOffset,
        value: {
          hex: bytesToHex(slice),
          fixed64: uint64.toString(),
          sfixed64: int64.toString(),
          double: Number.isFinite(float64) ? float64 : String(float64),
        },
      });
    } else if (wireType === 2) {
      const lenRes = readVarint(bytes, offset);
      offset = lenRes.nextOffset;
      const byteLen = Number(lenRes.value);
      if (byteLen < 0 || offset + byteLen > bytes.length) {
        throw new Error(`Invalid length-delimited size ${byteLen} at offset ${offset}`);
      }
      const slice = bytes.slice(offset, offset + byteLen);
      offset += byteLen;

      const valueObj = {
        byteLength: byteLen,
        hex: bytesToHex(slice),
      };

      let nested = null;
      if (depth < maxDepth && slice.length >= 2) {
        try {
          const candidate = decodeWireBytes(slice, depth + 1, maxDepth);
          // Heuristic: valid nested message consumes all bytes and has reasonable field numbers
          if (candidate.length > 0 && candidate.every((f) => f.fieldNumber >= 1 && f.fieldNumber <= 10000)) {
            nested = candidate;
          }
        } catch {
          nested = null;
        }
      }

      const printable = isPrintableUtf8(slice);
      if (printable) {
        valueObj.utf8 = bytesToUtf8(slice);
      }
      if (nested && (!printable || nested.some((f) => f.wireType === 2 || f.wireType === 0))) {
        // Avoid treating plain ASCII strings as nested messages unless bytes contain non-ASCII or structure matches cleanly
        const allAsciiAlpha = slice.every((b) => (b >= 32 && b <= 126));
        if (!allAsciiAlpha || nested.length >= 2) {
          valueObj.nested = nested;
        }
      }

      fields.push({
        fieldNumber,
        wireType: 2,
        wireTypeName: 'length-delimited',
        offset: startOffset,
        length: offset - startOffset,
        value: valueObj,
      });
    } else if (wireType === 5) {
      if (offset + 4 > bytes.length) throw new Error(`Truncated 32-bit field at offset ${offset}`);
      const slice = bytes.slice(offset, offset + 4);
      const dv = new DataView(slice.buffer, slice.byteOffset, 4);
      const uint32 = dv.getUint32(0, true);
      const int32 = dv.getInt32(0, true);
      const float32 = dv.getFloat32(0, true);
      offset += 4;
      fields.push({
        fieldNumber,
        wireType: 5,
        wireTypeName: '32-bit',
        offset: startOffset,
        length: offset - startOffset,
        value: {
          hex: bytesToHex(slice),
          fixed32: uint32,
          sfixed32: int32,
          float: Number.isFinite(float32) ? Math.round(float32 * 1e6) / 1e6 : String(float32),
        },
      });
    } else {
      throw new Error(`Unsupported protobuf wireType ${wireType} at offset ${startOffset}`);
    }
  }

  return fields;
}

export function decodeProtobufWire(input, { encoding = 'auto' } = {}) {
  const raw = String(input || '').trim();
  if (!raw) throw new Error('Empty protobuf input');

  let bytes;
  let detectedEncoding = encoding;
  if (encoding === 'hex') {
    bytes = hexToBytes(raw);
  } else if (encoding === 'base64') {
    bytes = base64UrlToBytes(raw);
  } else {
    const stripped = raw.replace(/0x/gi, '').replace(/[\s:,-]+/g, '');
    if (/^[0-9a-fA-F]+$/.test(stripped) && stripped.length % 2 === 0) {
      bytes = hexToBytes(stripped);
      detectedEncoding = 'hex';
    } else {
      bytes = base64UrlToBytes(raw);
      detectedEncoding = 'base64';
    }
  }

  const fields = decodeWireBytes(bytes, 0, 6);
  return {
    encoding: detectedEncoding,
    byteLength: bytes.length,
    hex: bytesToHex(bytes),
    fields,
  };
}

/**
 * Lightweight .proto (proto2/proto3) schema parser.
 */
export function parseProtoSchema(source) {
  const text = String(source || '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');

  const syntaxMatch = text.match(/syntax\s*=\s*["']([^"']+)["']\s*;/);
  const packageMatch = text.match(/package\s+([A-Za-z0-9_.]+)\s*;/);
  const imports = Array.from(text.matchAll(/import\s+(?:public\s+)?["']([^"']+)["']\s*;/g)).map((m) => m[1]);

  function extractBlocks(keyword, src) {
    const blocks = [];
    const re = new RegExp(`\\b${keyword}\\s+([A-Za-z0-9_]+)\\s*\\{`, 'g');
    let match;
    while ((match = re.exec(src)) !== null) {
      const name = match[1];
      let depth = 1;
      let i = re.lastIndex;
      const bodyStart = i;
      while (i < src.length && depth > 0) {
        if (src[i] === '{') depth++;
        else if (src[i] === '}') depth--;
        i++;
      }
      const body = src.slice(bodyStart, i - 1);
      blocks.push({ name, body });
      re.lastIndex = i;
    }
    return blocks;
  }

  const enums = extractBlocks('enum', text).map(({ name, body }) => {
    const values = [];
    for (const line of body.split(';')) {
      const m = line.trim().match(/^([A-Za-z0-9_]+)\s*=\s*(-?\d+)/);
      if (m) values.push({ name: m[1], number: Number(m[2]) });
    }
    return { name, values };
  });

  const messages = extractBlocks('message', text).map(({ name, body }) => {
    const fields = [];
    // Strip nested blocks before scanning top-level fields
    const flatBody = body.replace(/\b(?:message|enum|oneof)\s+[A-Za-z0-9_]+\s*\{[^{}]*\}/g, '');
    for (const rawLine of flatBody.split(';')) {
      const line = rawLine.trim();
      if (!line || line.startsWith('option ') || line.startsWith('reserved ')) continue;
      const mapMatch = line.match(/^map\s*<\s*([^,]+)\s*,\s*([^>]+)\s*>\s+([A-Za-z0-9_]+)\s*=\s*(\d+)/);
      if (mapMatch) {
        fields.push({
          label: 'map',
          type: `map<${mapMatch[1].trim()}, ${mapMatch[2].trim()}>`,
          name: mapMatch[3],
          number: Number(mapMatch[4]),
        });
        continue;
      }
      const fieldMatch = line.match(/^(?:(repeated|optional|required)\s+)?([A-Za-z0-9_.]+)\s+([A-Za-z0-9_]+)\s*=\s*(\d+)/);
      if (fieldMatch) {
        fields.push({
          label: fieldMatch[1] || 'singular',
          type: fieldMatch[2],
          name: fieldMatch[3],
          number: Number(fieldMatch[4]),
        });
      }
    }
    return { name, fields };
  });

  const services = extractBlocks('service', text).map(({ name, body }) => {
    const rpcs = [];
    const rpcRe = /rpc\s+([A-Za-z0-9_]+)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)/g;
    let m;
    while ((m = rpcRe.exec(body)) !== null) {
      rpcs.push({
        name: m[1],
        requestType: m[3],
        requestStreaming: Boolean(m[2]),
        responseType: m[5],
        responseStreaming: Boolean(m[4]),
      });
    }
    return { name, rpcs };
  });

  return {
    syntax: syntaxMatch ? syntaxMatch[1] : 'proto3',
    package: packageMatch ? packageMatch[1] : '',
    imports,
    messages,
    enums,
    services,
  };
}

/**
 * OpenAPI 3.x & Swagger 2.0 JSON Parser.
 */
export function parseOpenApi(input) {
  const doc = typeof input === 'string' ? JSON.parse(input) : input;
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid OpenAPI document');
  }
  const isOpenApi3 = typeof doc.openapi === 'string';
  const isSwagger2 = typeof doc.swagger === 'string';
  if (!isOpenApi3 && !isSwagger2) {
    throw new Error('Unsupported specification: expected "openapi" (3.x) or "swagger" (2.0) field');
  }

  const servers = isOpenApi3
    ? (doc.servers || []).map((s) => s.url)
    : [`${(doc.schemes && doc.schemes[0]) || 'https'}://${doc.host || 'api.example.com'}${doc.basePath || ''}`];

  const schemas = isOpenApi3
    ? (doc.components?.schemas || {})
    : (doc.definitions || {});

  const securitySchemes = isOpenApi3
    ? (doc.components?.securitySchemes || {})
    : (doc.securityDefinitions || {});

  const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
  const endpoints = [];

  for (const [pathStr, pathItem] of Object.entries(doc.paths || {})) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
    for (const method of HTTP_METHODS) {
      const op = pathItem[method];
      if (!op || typeof op !== 'object') continue;
      const parameters = [...sharedParams, ...(Array.isArray(op.parameters) ? op.parameters : [])].map((p) => ({
        name: p.name,
        in: p.in,
        required: Boolean(p.required),
        type: p.schema?.type || p.type || 'string',
        description: p.description || '',
      }));

      let requestBodySchema = null;
      if (isOpenApi3 && op.requestBody?.content) {
        const jsonContent = op.requestBody.content['application/json'] || Object.values(op.requestBody.content)[0];
        requestBodySchema = jsonContent?.schema || null;
      } else if (isSwagger2) {
        const bodyParam = (op.parameters || []).find((p) => p.in === 'body');
        if (bodyParam) requestBodySchema = bodyParam.schema || null;
      }

      const responses = {};
      for (const [code, resp] of Object.entries(op.responses || {})) {
        const schema = isOpenApi3
          ? (resp.content?.['application/json']?.schema || null)
          : (resp.schema || null);
        responses[code] = {
          description: resp.description || '',
          schema,
        };
      }

      endpoints.push({
        method: method.toUpperCase(),
        path: pathStr,
        operationId: op.operationId || `${method}_${pathStr.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_|_$/g, '')}`,
        summary: op.summary || '',
        description: op.description || '',
        tags: op.tags || [],
        parameters,
        requestBodySchema,
        responses,
        security: op.security || doc.security || [],
      });
    }
  }

  return {
    kind: 'openapi',
    specVersion: doc.openapi || doc.swagger,
    title: doc.info?.title || 'Untitled API',
    version: doc.info?.version || '0.0.0',
    description: doc.info?.description || '',
    servers,
    securitySchemes,
    schemas,
    endpoints,
    summary: {
      endpointCount: endpoints.length,
      schemaCount: Object.keys(schemas).length,
      securitySchemeCount: Object.keys(securitySchemes).length,
    },
  };
}
