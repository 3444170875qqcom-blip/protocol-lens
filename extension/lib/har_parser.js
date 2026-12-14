/**
 * ProtocolLens v0.5.1 — Zero-dependency HAR 1.2 Parser & Deterministic Secret/PII Redactor
 * 100% local pure ESM (works in Chrome/Edge/Firefox MV3, Web, Node.js CLI & MCP).
 */

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-session-token',
  'x-access-token',
  'api-key',
  'apikey',
]);

const SENSITIVE_FIELD_NAMES = new Set([
  'password',
  'passwd',
  'passphrase',
  'secret',
  'token',
  'api_key',
  'apikey',
  'access_token',
  'refresh_token',
  'id_token',
  'client_secret',
  'session_id',
  'session_token',
  'private_key',
  'webhook_secret',
  'csrf_token',
  'auth_token',
  'code_verifier',
  'authorization_code',
  'auth_code',
  'sig',
  'signature',
  'sessionid',
  'otp',
]);

const PLACEHOLDER_RE = /^<REDACTED_[A-Z0-9_]+>$/;
const PLACEHOLDER_SOURCE = '<REDACTED_[A-Z0-9_]+>';
export const UUID_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

const INLINE_PATTERNS = [
  { type: 'JWT', re: /eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g },
  { type: 'AWS_KEY', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'GITHUB_TOKEN', re: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { type: 'STRIPE_KEY', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{8,}\b/g },
  { type: 'BEARER', re: /\bBearer\s+([A-Za-z0-9._~+/=-]{8,})/gi, group: 1 },
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const IPV6_RE = /(?<![\w:])(?:[\da-f]*:){2,}[\da-f:.]+(?:%[\w.-]+)?|(?<![\w:])::(?![\w:])/gi;

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNamedValue(value) {
  return isObject(value) && typeof value.name === 'string'
    && (!('value' in value) || typeof value.value === 'string');
}

function readHar(input) {
  let raw = input;
  if (typeof input === 'string') {
    try {
      raw = JSON.parse(input);
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      throw new Error('Invalid HAR 1.2 JSON');
    }
  }
  if (!isObject(raw) || !isObject(raw.log) || !Array.isArray(raw.log.entries)) {
    throw new Error('Invalid HAR 1.2 payload: missing log.entries array');
  }
  for (const [index, entry] of raw.log.entries.entries()) {
    if (!isObject(entry) || ['request', 'response'].some((key) => key in entry && !isObject(entry[key]))) {
      throw new Error(`Invalid HAR 1.2 entry at index ${index}`);
    }
    for (const message of [entry.request, entry.response]) {
      if (!message) continue;
      for (const key of ['headers', 'cookies', 'queryString']) {
        if (key in message && (!Array.isArray(message[key]) || !message[key].every(isNamedValue))) {
          throw new Error(`Invalid HAR 1.2 entry at index ${index}: invalid ${key}`);
        }
      }
      for (const key of ['postData', 'content']) {
        if (key in message && (!isObject(message[key])
          || ['text', 'mimeType'].some((field) => field in message[key] && typeof message[key][field] !== 'string')
          || ('params' in message[key] && (!Array.isArray(message[key].params) || !message[key].params.every(isNamedValue))))) {
          throw new Error(`Invalid HAR 1.2 entry at index ${index}: invalid ${key}`);
        }
      }
      if (['method', 'url', 'redirectURL'].some((key) => key in message && typeof message[key] !== 'string')) {
        throw new Error(`Invalid HAR 1.2 entry at index ${index}: invalid request or redirect URL or method`);
      }
    }
  }
  return raw;
}

function safeParseUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return {
      origin: u.origin,
      host: u.host,
      pathname: u.pathname,
      search: u.search,
      queryParams: Array.from(u.searchParams.entries()).map(([name, value]) => ({ name, value })),
    };
  } catch {
    return {
      origin: '',
      host: '',
      pathname: rawUrl || '/',
      search: '',
      queryParams: [],
    };
  }
}

function headerListToMap(list = []) {
  const out = Object.create(null);
  for (const h of list) {
    if (!h || typeof h.name !== 'string') continue;
    const key = h.name.toLowerCase();
    if (out[key] === undefined) {
      out[key] = h.value ?? '';
    } else if (Array.isArray(out[key])) {
      out[key].push(h.value ?? '');
    } else {
      out[key] = [out[key], h.value ?? ''];
    }
  }
  return out;
}

function detectGraphQL(urlPath, requestBody) {
  if (!requestBody) return null;
  let parsed = null;
  if (typeof requestBody === 'string') {
    const trimmed = requestBody.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        return null;
      }
    }
  } else if (typeof requestBody === 'object') {
    parsed = requestBody;
  }
  if (!parsed) return null;
  const candidate = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!candidate || typeof candidate !== 'object' || typeof candidate.query !== 'string') {
    return null;
  }
  const q = candidate.query.trim();
  const opMatch = q.match(/^(query|mutation|subscription)\s+([A-Za-z0-9_]+)?/i);
  const opType = opMatch ? opMatch[1].toLowerCase() : 'query';
  const operationName = candidate.operationName || (opMatch && opMatch[2]) || 'AnonymousOperation';
  return {
    operationType: opType,
    operationName,
    query: candidate.query,
    variables: candidate.variables ?? {},
    batched: Array.isArray(parsed),
    endpoint: urlPath,
  };
}

/**
 * Parse a HAR 1.2 JSON string or object into a normalized inspection model.
 */
export function parseHar(input) {
  const raw = readHar(input);
  const log = raw.log;
  const methods = {};
  const statusBuckets = {};
  const hosts = new Set();
  const graphqlOps = [];
  let totalTimeMs = 0;

  const entries = log.entries.map((entry, index) => {
    const req = entry.request || {};
    const res = entry.response || {};
    const urlInfo = safeParseUrl(req.url || '');
    const method = (req.method || 'GET').toUpperCase();
    const status = Number(res.status || 0);
    const time = Number(entry.time || 0);

    methods[method] = (methods[method] || 0) + 1;
    const bucket = status ? `${Math.floor(status / 100)}xx` : '0xx';
    statusBuckets[bucket] = (statusBuckets[bucket] || 0) + 1;
    if (urlInfo.host) hosts.add(urlInfo.host);
    totalTimeMs += Number.isFinite(time) ? time : 0;

    const queryParams = Array.isArray(req.queryString) && req.queryString.length
      ? req.queryString.map((q) => ({ name: q.name, value: q.value }))
      : urlInfo.queryParams;

    const reqBodyText = req.postData?.text ?? null;
    const reqMimeType = req.postData?.mimeType ?? '';
    let reqJson = null;
    if (reqBodyText && (reqMimeType.includes('json') || reqBodyText.trim().startsWith('{') || reqBodyText.trim().startsWith('['))) {
      try { reqJson = JSON.parse(reqBodyText); } catch { /* ignore */ }
    }

    const resBodyText = res.content?.encoding === 'base64' && res.content.text
      ? decodeBase64Text(res.content.text)
      : res.content?.text ?? null;
    const resMimeType = res.content?.mimeType ?? '';
    let resJson = null;
    if (resBodyText && (resMimeType.includes('json') || resBodyText.trim().startsWith('{') || resBodyText.trim().startsWith('['))) {
      try { resJson = JSON.parse(resBodyText); } catch { /* ignore */ }
    }

    const graphql = detectGraphQL(urlInfo.pathname, reqJson || reqBodyText);
    if (graphql) {
      graphqlOps.push({ entryIndex: index, ...graphql, url: req.url, status });
    }

    return {
      index,
      startedDateTime: entry.startedDateTime || null,
      time,
      timings: entry.timings || {},
      method,
      url: req.url || '',
      origin: urlInfo.origin,
      host: urlInfo.host,
      pathname: urlInfo.pathname,
      httpVersion: req.httpVersion || 'HTTP/1.1',
      status,
      statusText: res.statusText || '',
      mimeType: resMimeType,
      headers: req.headers || [],
      headerMap: headerListToMap(req.headers || []),
      responseHeaders: res.headers || [],
      responseHeaderMap: headerListToMap(res.headers || []),
      queryParams,
      cookies: req.cookies || [],
      responseCookies: res.cookies || [],
      requestBody: reqBodyText,
      requestJson: reqJson,
      requestMimeType: reqMimeType,
      requestParams: req.postData?.params || [],
      responseBody: resBodyText,
      responseJson: resJson,
      graphql,
    };
  });

  return {
    version: log.version || '1.2',
    creator: log.creator || { name: 'unknown', version: '0' },
    entries,
    graphqlOps,
    rawHar: raw,
    summary: {
      totalEntries: entries.length,
      hosts: Array.from(hosts),
      methods,
      statusBuckets,
      graphqlCount: graphqlOps.length,
      totalTimeMs: Math.round(totalTimeMs * 100) / 100,
    },
  };
}

function normalizeKey(key) {
  return key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/-/g, '_');
}

function keySet(policy, field) {
  const keys = policy[field] === undefined ? [] : policy[field];
  if (!Array.isArray(keys) || keys.some((key) => typeof key !== 'string' || !key)) {
    throw new Error('Expected policy.' + field + ' to be an array of non-empty strings');
  }
  return new Set(keys.map((key) => key.toLowerCase()));
}

function compilePolicy(options) {
  const policy = options.policy === undefined ? {} : options.policy;
  if (!isObject(policy)) throw new Error('Expected policy to be a JSON object');
  const threshold = policy.entropyThreshold === undefined ? options.entropyThreshold ?? 4.2 : policy.entropyThreshold;
  if (!Number.isFinite(threshold) || threshold < 0) {
    throw new Error('Expected policy.entropyThreshold to be a non-negative number');
  }
  for (const field of ['redactEmails', 'redactIps', 'detectEntropy']) {
    if (field in policy && typeof policy[field] !== 'boolean') {
      throw new Error('Expected policy.' + field + ' to be a boolean');
    }
  }
  const custom = policy.customPatterns === undefined ? [] : policy.customPatterns;
  if (!Array.isArray(custom)) throw new Error('Expected policy.customPatterns to be an array');
  const patterns = custom.map((pattern, index) => {
    const field = 'policy.customPatterns[' + index + ']';
    if (!isObject(pattern) || typeof pattern.name !== 'string' || !/^[A-Za-z][A-Za-z0-9_ -]*$/.test(pattern.name)
      || typeof pattern.regex !== 'string' || !pattern.regex
      || ('flags' in pattern && typeof pattern.flags !== 'string')) {
      throw new Error('Expected name, regex, and optional flags in ' + field);
    }
    const flags = pattern.flags ?? '';
    try {
      return { type: pattern.name.toUpperCase().replace(/[ -]/g, '_'),
        re: new RegExp(pattern.regex, flags.includes('g') ? flags : flags + 'g') };
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      throw new Error('Invalid regex or flags for ' + field);
    }
  });
  if (options.includeEmails || policy.redactEmails) patterns.push({ type: 'EMAIL', re: EMAIL_RE });
  if (options.includeIpv4 || policy.redactIps) {
    if (policy.redactIps) patterns.push({ type: 'IPV6', re: IPV6_RE, accept: isPublicIpv6 });
    patterns.push({ type: 'IPV4', re: IPV4_RE, accept: (value) => !['127.0.0.1', '0.0.0.0'].includes(value) });
  }
  return {
    patterns: [...INLINE_PATTERNS, ...patterns],
    allow: keySet(policy, 'allowKeys'),
    deny: keySet(policy, 'denyKeys'),
    entropy: policy.detectEntropy ?? options.detectEntropy ?? true,
    threshold,
  };
}

function isPublicIpv6(value) {
  try {
    const { hostname } = new URL('http://[' + value.split('%')[0] + ']/');
    return hostname !== '[::1]' && hostname !== '[::]';
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    return false;
  }
}

export function computeShannonEntropy(str) {
  const counts = new Map();
  let length = 0;
  for (const char of str) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
    length++;
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

const MEDIA_TYPE_RE = /^(?:application|audio|font|image|message|model|multipart|text|video)\/[\w!#$&.^+-]+(?:\s*;.*)?$/i;
const URL_SCHEME_RE = /^[a-z][a-z\d+.-]*:\/\//i;
const COOKIE_ATTRIBUTES = new Set(['path', 'domain', 'expires', 'max-age', 'samesite', 'priority']);
const COOKIE_FLAGS = new Set(['secure', 'httponly', 'partitioned']);
const COOKIE_DELIMITER_RE = /"(?:\\.|[^"\\])*"|;|,(?=\s*[^\s=;,]+\s*=)/g;
const PERCENT_BYTES_RE = /%[0-7][\da-f]|%[cd][\da-f](?:%[89ab][\da-f])|%e[\da-f](?:%[89ab][\da-f]){2}|%f[0-4](?:%[89ab][\da-f]){3}/gi;

function isOpaqueSecret(value, threshold) {
  if (!/^[A-Za-z0-9._~+/=-]{24,}$/.test(value) || UUID_RE.test(value) || MEDIA_TYPE_RE.test(value)
    || value.startsWith('//') || /^\d{4}-\d{2}-\d{2}(?:T|$)/i.test(value)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[._~+/=-]/].filter((re) => re.test(value)).length;
  return classes >= 2 && /[a-z]/i.test(value) && computeShannonEntropy(value) >= threshold;
}

function isSensitiveKey(key) {
  return SENSITIVE_FIELD_NAMES.has(key) || /(?:^|_)(?:secret|token|apikey|api_key|private_key|sig|signature|sessionid|session_id|otp)$|password|client_secret/.test(key);
}

function oauthUrl(value) {
  return /(?:^|\/)(?:oauth(?:2(?:\.0)?)?|authorize|callback|cb|token|signin-oidc)(?:[/?#]|$)|[?&#](?:state|client_id|redirect_uri|code_verifier|grant_type|response_type)=/i.test(value);
}

function oauthFields(fields) {
  return fields.grant_type === 'authorization_code' || ['code_verifier','redirect_uri','client_id','state'].some(key => Object.hasOwn(fields, key));
}

function fieldType(key, surface) {
  if (key.includes('password')) return 'PASSWORD';
  if (key.includes('api_key') || key.includes('apikey')) return 'API_KEY';
  if (surface === 'header') return /[cx]srf/.test(key) ? 'CSRF_TOKEN' : 'AUTH_HEADER';
  return surface === 'query' ? 'QUERY_SECRET' : 'SECRET';
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function decodePercentMatch(match) {
  try {
    return decodeURIComponent(match);
  } catch (error) {
    if (!(error instanceof URIError)) throw error;
    return match;
  }
}

function decodeComponent(text, form = false) {
  return (form ? text.replaceAll('+', ' ') : text).replace(PERCENT_BYTES_RE, decodePercentMatch);
}

function decodeBase64Text(text) {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
      .decode(Uint8Array.from(atob(text), (char) => char.charCodeAt(0)));
  } catch (error) {
    if (!(error instanceof TypeError) && error.name !== 'InvalidCharacterError') throw error;
    return null;
  }
}

function encodeBase64Text(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  return btoa(binary);
}

function parseJsonBody(text) {
  try {
    return { value: JSON.parse(text) };
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return null;
  }
}

// Visit percent-decoded text with offsets back to the original string, so a match
// can be replaced without decoding surrounding URL delimiters or unrelated data.
function findEncodedMatches(text, visit) {
  let starts;
  let ends;
  for (let depth = 0; ; depth++) {
    visit(text, starts, ends);
    let cursor = 0;
    const nextStarts = [];
    const nextEnds = [];
    for (const match of text.matchAll(PERCENT_BYTES_RE)) {
      const replacement = decodePercentMatch(match[0]);
      if (replacement === match[0]) continue;
      const start = match.index;
      const end = start + match[0].length;
      for (; cursor < start; cursor++) {
        nextStarts.push(starts?.[cursor] ?? cursor);
        nextEnds.push(ends?.[cursor] ?? (cursor + 1));
      }
      for (let index = 0; index < replacement.length; index++) {
        nextStarts.push(starts?.[start] ?? start);
        nextEnds.push(ends?.[end - 1] ?? end);
      }
      cursor = end;
    }
    if (!cursor) return;
    if (depth === 15) throw new Error('HAR percent encoding exceeds 16 layers');
    for (let index = cursor; index < text.length; index++) {
      nextStarts.push(starts?.[index] ?? index);
      nextEnds.push(ends?.[index] ?? (index + 1));
    }
    text = text.replace(PERCENT_BYTES_RE, decodePercentMatch);
    starts = nextStarts;
    ends = nextEnds;
  }
}

function makeSecretSweep(secrets) {
  if (!secrets.size) return (value) => value;
  const candidates = Array.from(secrets.keys()).sort((left, right) => right.length - left.length).map((secret) => {
    const escaped = escapeRegExp(secret);
    // Avoid replacing every occurrence of a short credential inside ordinary words.
    return /^\w{1,5}$/.test(secret) ? '(?<!\\w)' + escaped + '(?!\\w)' : escaped;
  });
  const matcher = new RegExp('(' + PLACEHOLDER_SOURCE + ')|' + candidates.join('|'), 'g');
  return (value) => {
    if (typeof value !== 'string' || !value) return value;
    const replacements = [];
    findEncodedMatches(value, (text, starts, ends) => {
      for (const match of text.matchAll(matcher)) {
        const start = starts?.[match.index] ?? match.index;
        const end = ends?.[match.index + match[0].length - 1] ?? (match.index + match[0].length);
        const placeholder = match[1] ?? secrets.get(match[0]);
        const original = value.slice(start, end);
        replacements.push({ start, end, value: match[1] ? original : original === match[0] ? placeholder : encodeURIComponent(placeholder) });
      }
    });
    replacements.sort((left, right) => left.start - right.start || right.end - left.end);
    let cursor = 0;
    let result = '';
    for (const replacement of replacements) {
      if (replacement.start < cursor) continue;
      result += value.slice(cursor, replacement.start) + replacement.value;
      cursor = replacement.end;
    }
    return result + value.slice(cursor);
  };
}

function renameKeys(object, keys, rename) {
  const changed = keys.map(rename);
  if (keys.every((key, index) => key === changed[index])) return keys;
  const values = keys.map((key) => object[key]);
  const names = new Set(changed);
  const used = new Set();
  for (const key of keys) delete object[key];
  return changed.map((key, index) => {
    let name = key;
    let suffix = 2;
    while (used.has(name)) {
      do {
        name = key + '_' + suffix++;
      } while (names.has(name));
    }
    used.add(name);
    Object.defineProperty(object, name, { value: values[index], writable: true, configurable: true, enumerable: true });
    return name;
  });
}

function rewriteJson(root, transform, rename) {
  const wrapper = { root };
  const pending = [{ container: wrapper, key: 'root', name: '', path: '', inherited: null }];
  while (pending.length) {
    const { container, key, name, path, inherited } = pending.pop();
    const current = container[key];
    const { value, rule } = transform(current, name, path, inherited, container, key);
    container[key] = value;
    if (value && typeof value === 'object') {
      const array = Array.isArray(value);
      const keys = Object.keys(value);
      const outputKeys = !array && rename ? renameKeys(value, keys, rename) : keys;
      for (let index = keys.length - 1; index >= 0; index--) {
        const child = keys[index];
        pending.push({
          container: value, key: outputKeys[index], name: array ? '' : child,
          path: array ? path + '[' + child + ']' : path + '.' + child, inherited: rule,
        });
      }
    }
  }
  return wrapper.root;
}

function redactParams(text, visit) {
  return text.split('&').map((part) => {
    const equals = part.indexOf('=');
    const rawKey = equals < 0 ? part : part.slice(0, equals);
    const key = decodeComponent(rawKey, true);
    const nextKey = visit(key, '', false);
    const outputKey = key === nextKey ? rawKey : encodeURIComponent(nextKey);
    if (equals < 0) return outputKey;
    const rawValue = part.slice(equals + 1);
    const value = decodeComponent(rawValue, true);
    const nextValue = visit(value, key, true);
    if (value === nextValue) return outputKey + '=' + rawValue;
    const decoded = decodeComponent(nextValue);
    return outputKey + '=' + encodeURIComponent(PLACEHOLDER_RE.test(decoded) ? decoded : nextValue);
  }).join('&');
}

function cookieHeader(text, setCookie, handleValue) {
  let cursor = 0;
  let first = true;
  let output = '';
  function part(end) {
    const chunk = text.slice(cursor, end);
    const pair = /^(\s*)([^\s=]+)(\s*=\s*)([\s\S]*?)(\s*)$/.exec(chunk);
    if (!pair) {
      const trimmed = chunk.trim();
      if (!trimmed || (setCookie && !first && COOKIE_FLAGS.has(trimmed.toLowerCase()))) return chunk;
      return chunk.replace(trimmed, () => handleValue(trimmed, '', 'COOKIE'));
    }
    const [, leading, name, equals, value, trailing] = pair;
    const type = setCookie && !first && COOKIE_ATTRIBUTES.has(name.toLowerCase()) ? null : 'COOKIE';
    const quoted = value.startsWith('"') && value.endsWith('"') && value.length >= 2;
    const updated = handleValue(quoted ? value.slice(1, -1) : value, name, type);
    return leading + name + equals + (quoted ? '"' + updated + '"' : updated) + trailing;
  }
  for (const match of text.matchAll(COOKIE_DELIMITER_RE)) {
    const delimiter = match[0];
    if (delimiter !== ';' && !(setCookie && delimiter === ',')) continue;
    output += part(match.index) + delimiter;
    cursor = match.index + 1;
    first = delimiter === ',';
  }
  return output + part(text.length);
}

function multipartBoundary(mime) {
  return /(;\s*boundary\s*=\s*)(?:"([^"\r\n]+)"|([^;\s]+))/i.exec(mime);
}

function multipartBody(text, mime, changePart, malformed, changeBoundary) {
  const declared = multipartBoundary(mime);
  const boundary = declared?.[2] ?? declared?.[3];
  if (!boundary || boundary.length > 70) return malformed();
  const matcher = new RegExp('(^|\\r?\\n)--' + escapeRegExp(boundary) + '(--)?[\\t ]*(?=\\r?\\n|$)', 'g');
  const delimiters = Array.from(text.matchAll(matcher));
  if (delimiters.length < 2 || delimiters[0][2] || !delimiters.at(-1)[2]) return malformed();
  const nextBoundary = changeBoundary(boundary);
  const sections = [];
  for (let index = 0; index < delimiters.length - 1; index++) {
    const delimiter = delimiters[index];
    const start = delimiter.index + delimiter[0].length;
    const end = delimiters[index + 1].index;
    if (delimiter[2]) return malformed();
    const part = /^(\r?\n)([\s\S]*?)(\r?\n\r?\n)([\s\S]*)$/.exec(text.slice(start, end));
    const disposition = part?.[2].match(/^content-disposition:\s*form-data([^\r\n]*)/im);
    const parameter = disposition?.[1].match(/(?:^|;)\s*name\s*=\s*(?:"([^"]*)"|([^;\s]+))/i);
    const name = parameter?.[1] ?? parameter?.[2];
    if (!part || !name) return malformed();
    const contentType = part[2].match(/^content-type:[\t ]*([^\r\n]+)/im)?.[1] ?? '';
    sections.push({ name, contentType, delimiter: delimiter[0].replace('--' + boundary, () => '--' + nextBoundary), part });
  }
  return changePart(text.slice(0, delimiters[0].index), '', '', '')
    + sections.map(({ name, contentType, delimiter, part }) => {
      const [, leading, headers, separator, value] = part;
      return delimiter + leading + changePart(value, name, contentType, headers, separator);
    }).join('')
    + delimiters.at(-1)[0].replace('--' + boundary, () => '--' + nextBoundary)
    + changePart(text.slice(delimiters.at(-1).index + delimiters.at(-1)[0].length), '', '', '');
}

/**
 * Redact a HAR with deterministic placeholders. Explicit deny rules win over
 * allow rules. Allow rules skip name/entropy heuristics; signature rules and
 * the second-pass sweep still apply to those values.
 */
export function scanAndRedactHar(harInput, options = {}) {
  const raw = readHar(harInput);
  const policy = compilePolicy(options);
  const sanitizedHar = JSON.parse(JSON.stringify(raw));
  const secrets = new Map();
  const counters = new Map();
  const findings = [];
  const processed = new WeakMap();
  let sweep;
  let entryIndex;
  let oauthRequest;

  function protect(type, value, location) {
    if (!value || PLACEHOLDER_RE.test(value.trim())) return value;
    const aliases = [];
    findEncodedMatches(value, (decoded) => aliases.push(decoded));
    let placeholder = aliases.map((alias) => secrets.get(alias)).find(Boolean);
    if (placeholder === undefined) {
      const count = (counters.get(type) ?? 0) + 1;
      counters.set(type, count);
      placeholder = '<REDACTED_' + type + '_' + count + '>';
    }
    for (const alias of aliases) secrets.set(alias, placeholder);
    findings.push({ type, location, entryIndex, maskedPreview: '***', placeholder });
    return placeholder;
  }

  function keyRule(name, surface, oauth = false) {
    if (PLACEHOLDER_RE.test(name)) return null;
    const key = normalizeKey(name);
    if (policy.deny.has(name.toLowerCase())) return fieldType(key, surface);
    if (policy.allow.has(name.toLowerCase())) return false;
    if (key === 'code' && oauth) return 'OAUTH_CODE';
    if (isSensitiveKey(key) || (surface === 'header' && SENSITIVE_HEADERS.has(name.toLowerCase()))) {
      return fieldType(key, surface);
    }
    return null;
  }

  function inline(value, location) {
    let output = value;
    const placeholders = new RegExp('(' + PLACEHOLDER_SOURCE + ')', 'g');
    for (const { type, re, group, accept } of policy.patterns) {
      output = output.split(placeholders).map((chunk, index) => index % 2 ? chunk : chunk.replace(re, (full, capture) => {
        const secret = group ? capture : full;
        if (!secret || (accept && !accept(secret))) return full;
        const replacement = protect(type, secret, location);
        return group ? full.slice(0, full.length - secret.length) + replacement : replacement;
      })).join('');
    }
    return output;
  }

  function inspect(value, location, { rule = null, entropy = true, url = true } = {}) {
    if (typeof value !== 'string') return rule && value != null ? protect(rule, String(value), location) : value;
    if (!value.trim() || PLACEHOLDER_RE.test(value.trim())) return value;
    if (sweep) return sweep(value);
    if (rule) {
      const trimmed = value.trim();
      const bearer = /^(Bearer\s+)(\S+)$/i.exec(trimmed);
      if (bearer) {
        const token = bearer[2];
        const redacted = inline(token, location);
        return bearer[1] + (PLACEHOLDER_RE.test(redacted) ? redacted : protect(rule, token, location));
      }
      const redacted = inline(trimmed, location);
      return PLACEHOLDER_RE.test(redacted) ? redacted : protect(rule, trimmed, location);
    }
    if (url && (URL_SCHEME_RE.test(value) || /^(?:\/|\.\.?\/|\?)[^\s]*[?#=]/.test(value))) {
      return redactUrl(value, location);
    }
    let output = value;
    findEncodedMatches(value, (decoded, starts) => {
      const trimmed = decoded.trim();
      if (output !== value || PLACEHOLDER_RE.test(trimmed)) return;
      const redacted = inline(decoded, location);
      if (redacted !== decoded) {
        // The sweep replaces encoded matches in place, preserving the surrounding encoding.
        if (!starts) output = redacted;
      } else if (rule !== false && entropy && policy.entropy && isOpaqueSecret(trimmed, policy.threshold)) {
        output = protect('ENTROPY', trimmed, location);
      }
    });
    return output;
  }

  function redactUrl(url, location, redirect = false) {
    const oauth = redirect || oauthUrl(url) || (location === 'request.url' && oauthRequest);
    const parts = /^((?:[a-z][a-z\d+.-]*:)?\/\/)?([^?#]*)(\?[^#]*)?(#[\s\S]*)?$/i.exec(url);
    if (!parts) return inspect(url, location, { entropy: false, url: false });
    let [, prefix = '', pathname, query = '', fragment = ''] = parts;
    if (prefix) {
      const slash = pathname.indexOf('/');
      const authority = slash < 0 ? pathname : pathname.slice(0, slash);
      pathname = slash < 0 ? '' : pathname.slice(slash);
      const at = authority.lastIndexOf('@');
      let userinfo = '';
      if (at >= 0) {
        userinfo = authority.slice(0, at).split(':').map((part) => {
          const value = decodeComponent(part);
          const updated = inspect(value, location + '.userinfo', { rule: 'PASSWORD' });
          return value === updated ? part : encodeURIComponent(updated);
        }).join(':') + '@';
      }
      const host = inspect(authority.slice(at + 1), location + '.host', { entropy: false, url: false });
      prefix += userinfo + host;
    }
    pathname = pathname.split('/').map((part) => inspect(part, location + '.path', { entropy: false, url: false })).join('/');
    const params = (text) => redactParams(text, (value, key, isValue) => inspect(value, location + '?' + key, {
      rule: isValue ? keyRule(key, 'query', oauth) : null, entropy: isValue,
    }));
    if (query) query = '?' + params(query.slice(1));
    if (fragment) fragment = '#' + (fragment.includes('=') ? params(fragment.slice(1))
      : inspect(fragment.slice(1), location + '.fragment', { entropy: false, url: false }));
    return prefix + pathname + query + fragment;
  }

  function safeBoundary(boundary) {
    if (!sweep) return boundary;
    return sweep(boundary).replace(/(?:<|%3c)(REDACTED_[A-Z0-9_]+)(?:>|%3e)/gi, '$1');
  }

  function redactMime(mime, location) {
    const match = /^multipart\/form-data\b/i.test(mime) && multipartBoundary(mime);
    if (!match) return inspect(mime, location, { entropy: false });
    const [parameter, prefix, quoted, bare] = match;
    const boundary = quoted ?? bare;
    if (!sweep) inspect(boundary, location + '.boundary', { entropy: false, url: false });
    const next = safeBoundary(boundary);
    const suffix = mime.slice(match.index + parameter.length);
    return inspect(mime.slice(0, match.index), location, { entropy: false }) + prefix
      + (quoted ? '"' + next + '"' : next) + inspect(suffix, location, { entropy: false });
  }

  function redactBody(text, mime, location, inherited = null) {
    if (!text || PLACEHOLDER_RE.test(text.trim())) return text;
    if (inherited) return inspect(text, location, { rule: inherited });
    const mediaType = mime.split(';')[0].trim().toLowerCase();
    const isJson = /\/(?:json|[\w.-]+\+json)$/.test(mediaType);
    if (isJson || /^[\s\uFEFF]*[[{]/.test(text)) {
      const parsed = parseJsonBody(text);
      if (parsed) {
        const rewritten = rewriteJson(parsed.value, (value, name, path, parentRule, container) => {
          const authorization = name.toLowerCase() === 'code' && (oauthFields(container) || (oauthRequest && typeof value === 'string'));
          const ownRule = name ? keyRule(name, 'body', authorization) : null;
          const rule = parentRule || (ownRule ?? parentRule ?? inherited);
          const result = value && typeof value === 'object' ? value : inspect(value, location + path, { rule });
          return { value: result, rule };
        }, sweep ?? ((key) => inline(key, location)));
        return JSON.stringify(rewritten);
      }
      if (isJson && !sweep) return protect('BODY', text, location);
    }
    if (mediaType === 'multipart/form-data') {
      return multipartBody(text, mime, (value, name, contentType, headers, separator) => {
        if (!headers) return inspect(value, location, { entropy: false });
        const partLocation = location + '.' + name;
        const safeHeaders = headers.replace(/^([!#$%&'*+.^_`|~\w-]+):([\t ]*)([^\r\n]*)/gm,
          (line, header, whitespace, value) => {
            const location = partLocation + '.' + header;
            const rule = keyRule(header, 'header');
            const result = header.toLowerCase() === 'content-type' && !rule
              ? redactMime(value, location) : inspect(value, location, { rule, entropy: false });
            return header + ':' + whitespace + result;
          });
        return safeHeaders + separator + redactBody(value, contentType, partLocation, keyRule(name, 'body', oauthRequest));
      }, () => sweep ? sweep(text) : protect('BODY', text, location), safeBoundary);
    }
    if (mediaType === 'application/x-www-form-urlencoded' || (!mediaType && /^[^=\s&]+=[^&]*(?:&[^=\s&]+=[^&]*)*$/.test(text))) {
      const oauth = oauthRequest || oauthFields(Object.fromEntries(new URLSearchParams(text)));
      return redactParams(text, (value, key, isValue) => inspect(value, location + '.' + key, {
        rule: isValue ? keyRule(key, 'body', oauth) : null, entropy: isValue,
      }));
    }
    return inspect(text, location, { rule: inherited });
  }

  function process(object, key, transform) {
    if (typeof object[key] !== 'string') return;
    object[key] = transform(object[key]);
    const fields = processed.get(object) ?? new Map();
    fields.set(key, transform);
    processed.set(object, fields);
  }

  function processMessage(message, prefix) {
    if (!message) return;
    const mimeHeader = (message.headers ?? []).find((header) => header.name.toLowerCase() === 'content-type')?.value;
    process(message, 'url', (value) => redactUrl(value, prefix + '.url'));
    process(message, 'redirectURL', (value) => redactUrl(value, prefix + '.redirectURL', true));
    for (const header of message.headers ?? []) {
      const name = header.name;
      const lower = name.toLowerCase();
      const location = prefix + '.headers.' + name;
      process(header, 'value', (value) => {
        if (lower === 'cookie' || lower === 'set-cookie') {
          if (keyRule(name, 'header') === false) return inspect(value, location, { rule: false });
          return cookieHeader(value, lower === 'set-cookie', (text, key, forced) => {
            const decoded = forced ? decodeComponent(text) : text;
            return inspect(decoded, location + '[' + key + ']', { rule: forced ?? keyRule(key, 'cookie') });
          });
        }
        if (['location', 'content-location', 'referer', 'origin'].includes(lower) && !policy.deny.has(lower)) {
          return redactUrl(value, location, lower === 'location');
        }
        const rule = keyRule(name, 'header');
        return lower === 'content-type' && !rule ? redactMime(value, location) : inspect(value, location, { rule });
      });
    }
    for (const cookie of message.cookies ?? []) {
      const location = prefix + '.cookies.' + (cookie.name ?? 'unnamed');
      process(cookie, 'value', (value) => inspect(decodeComponent(value), location, { rule: 'COOKIE' }));
      for (const key of ['path', 'domain', 'expires']) {
        process(cookie, key, (value) => inspect(value, location + '.' + key));
      }
    }
    const body = message.postData ?? message.content;
    for (const [list, surface, label] of [
      [message.queryString, 'query', 'queryString'], [body?.params, 'body', 'postData.params'],
    ]) {
      for (const param of list ?? []) {
        const name = param.name ?? '';
        const location = prefix + '.' + label + '.' + name;
        process(param, 'value', (value) => inspect(value, location, { rule: keyRule(name, surface, oauthRequest) }));
        process(param, 'fileName', (value) => inspect(value, location + '.fileName'));
      }
    }
    if (body) {
      const location = prefix + (message.postData ? '.postData.text' : '.content.text');
      const mime = !body.mimeType || (/^multipart\/form-data\s*$/i.test(body.mimeType) && mimeHeader)
        ? mimeHeader ?? '' : body.mimeType;
      process(body, 'mimeType', (value) => redactMime(value, location + '.mimeType'));
      process(body, 'text', (value) => {
        if (body.encoding !== 'base64' || !value) return redactBody(value, mime, location);
        const decoded = decodeBase64Text(value);
        if (decoded !== null) return encodeBase64Text(redactBody(decoded, mime, location));
        delete body.encoding;
        return sweep ? sweep(value) : protect('BODY', value, location);
      });
    }
  }

  for (const [index, entry] of sanitizedHar.log.entries.entries()) {
    entryIndex = index;
    const request = entry.request;
    oauthRequest = oauthUrl(request?.url ?? '') || [request?.queryString, request?.postData?.params].some(list =>
      list && oauthFields(Object.fromEntries(list.map(({ name, value }) => [name, value]))));
    processMessage(entry.request, 'request');
    processMessage(entry.response, 'response');
  }
  rewriteJson(sanitizedHar, (value, name, path, inherited, container, key) => {
    if (processed.get(container)?.has(key)) return { value };
    const entryPath = /^\.log\.entries\[(\d+)\]/.exec(path);
    entryIndex = entryPath ? Number(entryPath[1]) : null;
    const ownRule = name ? keyRule(name, 'metadata') : null;
    const rule = inherited || (ownRule ?? inherited);
    return { value: value && typeof value === 'object' ? value : inspect(value, path, { rule, entropy: false }), rule };
  });

  // Sweep all HAR string values, including vendor metadata and decoded copies.
  // Structured fields use the same readers so JSON escapes and URL separators stay intact.
  sweep = makeSecretSweep(secrets);
  rewriteJson(sanitizedHar, (value, name, path, inherited, container, key) => {
    const transform = processed.get(container)?.get(key);
    return { value: transform ? transform(value) : sweep(value) };
  });
  const byType = {};
  for (const finding of findings) {
    finding.location = sweep(finding.location);
    byType[finding.type] = (byType[finding.type] ?? 0) + 1;
  }

  return {
    sanitizedHar,
    findings,
    stats: {
      totalEntries: sanitizedHar.log.entries.length,
      totalFindings: findings.length,
      uniqueSecrets: new Set(secrets.values()).size,
      byType,
    },
  };
}
