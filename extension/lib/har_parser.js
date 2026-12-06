/**
 * ProtocolLens v0.5.0 — Zero-dependency HAR 1.2 Parser & Deterministic Secret/PII Redactor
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
  'apiKey',
  'access_token',
  'accessToken',
  'refresh_token',
  'refreshToken',
  'id_token',
  'idToken',
  'client_secret',
  'clientSecret',
  'session_id',
  'sessionId',
  'session_token',
  'private_key',
  'privateKey',
  'webhook_secret',
  'csrf_token',
  'auth_token',
  'code_verifier',
]);

const PLACEHOLDER_RE = /^<REDACTED_[A-Z0-9_]+>$/;

const INLINE_PATTERNS = [
  { type: 'JWT', re: /eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g },
  { type: 'AWS_KEY', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'GITHUB_TOKEN', re: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { type: 'STRIPE_KEY', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{8,}\b/g },
  { type: 'BEARER', re: /\bBearer\s+([A-Za-z0-9._~+/=-]{8,})/gi, group: 1 },
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function maskPreview(raw) {
  const str = String(raw || '');
  if (str.length <= 8) return `${str.slice(0, 2)}***`;
  if (str.length <= 18) return `${str.slice(0, 4)}…${str.slice(-3)}`;
  return `${str.slice(0, 8)}…${str.slice(-4)}`;
}

function isAlreadyPlaceholder(val) {
  return typeof val === 'string' && PLACEHOLDER_RE.test(val.trim());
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
  const out = {};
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
  const raw = typeof input === 'string' ? JSON.parse(input) : input;
  if (!raw || typeof raw !== 'object' || !raw.log || !Array.isArray(raw.log.entries)) {
    throw new Error('Invalid HAR 1.2 payload: missing log.entries array');
  }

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

    const resBodyText = res.content?.text ?? null;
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

function isSensitiveKeyName(key) {
  if (!key) return false;
  const k = String(key);
  if (SENSITIVE_FIELD_NAMES.has(k) || SENSITIVE_FIELD_NAMES.has(k.toLowerCase())) return true;
  const lower = k.toLowerCase();
  return (
    lower.endsWith('_secret') ||
    lower.endsWith('_token') ||
    lower.endsWith('_apikey') ||
    lower.endsWith('_api_key') ||
    lower.includes('password') ||
    lower.includes('client_secret')
  );
}

/**
 * Deterministic Secret & PII Scanner + Redactor for HAR 1.2 files.
 * Repeated identical secrets receive the exact same deterministic placeholder.
 */
export function scanAndRedactHar(harInput, options = {}) {
  const {
    includeEmails = false,
    includeIpv4 = false,
  } = options;

  const rawHar = typeof harInput === 'string' ? JSON.parse(harInput) : harInput;
  if (!rawHar || !rawHar.log || !Array.isArray(rawHar.log.entries)) {
    throw new Error('Invalid HAR 1.2 object for redaction');
  }

  const sanitizedHar = deepClone(rawHar);
  const secretToPlaceholder = new Map();
  const typeCounters = {};
  const findings = [];

  function getPlaceholder(type, rawSecret) {
    const key = String(rawSecret);
    if (secretToPlaceholder.has(key)) {
      return secretToPlaceholder.get(key);
    }
    typeCounters[type] = (typeCounters[type] || 0) + 1;
    const ph = `<REDACTED_${type}_${typeCounters[type]}>`;
    secretToPlaceholder.set(key, ph);
    return ph;
  }

  function recordFinding(type, location, entryIndex, rawSecret, placeholder) {
    findings.push({
      type,
      location,
      entryIndex,
      maskedPreview: maskPreview(rawSecret),
      placeholder,
    });
  }

  function redactInlineString(str, location, entryIndex) {
    if (typeof str !== 'string' || !str) return str;
    let out = str;

    for (const pat of INLINE_PATTERNS) {
      pat.re.lastIndex = 0;
      out = out.replace(pat.re, (fullMatch, g1) => {
        const target = pat.group ? g1 : fullMatch;
        if (!target || isAlreadyPlaceholder(target) || target.startsWith('<REDACTED_')) {
          return fullMatch;
        }
        const ph = getPlaceholder(pat.type, target);
        recordFinding(pat.type, location, entryIndex, target, ph);
        return pat.group ? fullMatch.replace(target, ph) : ph;
      });
    }

    if (includeEmails) {
      EMAIL_RE.lastIndex = 0;
      out = out.replace(EMAIL_RE, (m) => {
        if (m.startsWith('<REDACTED_')) return m;
        const ph = getPlaceholder('EMAIL', m);
        recordFinding('EMAIL', location, entryIndex, m, ph);
        return ph;
      });
    }

    if (includeIpv4) {
      IPV4_RE.lastIndex = 0;
      out = out.replace(IPV4_RE, (m) => {
        if (m === '127.0.0.1' || m === '0.0.0.0') return m;
        const ph = getPlaceholder('IPV4', m);
        recordFinding('IPV4', location, entryIndex, m, ph);
        return ph;
      });
    }

    return out;
  }

  function redactCookieHeaderValue(cookieVal, location, entryIndex, isSetCookie = false) {
    if (typeof cookieVal !== 'string' || !cookieVal) return cookieVal;
    const parts = cookieVal.split(';');
    const cookieAttrs = new Set(['path', 'domain', 'expires', 'max-age', 'samesite', 'secure', 'httponly', 'priority', 'partitioned']);
    const redactedParts = parts.map((part, idx) => {
      const trimmed = part.trim();
      if (!trimmed) return part;
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx === -1) return part;
      const name = trimmed.slice(0, eqIdx).trim();
      const val = trimmed.slice(eqIdx + 1).trim();
      if (!val || isAlreadyPlaceholder(val)) return part;
      if (isSetCookie && idx > 0 && cookieAttrs.has(name.toLowerCase())) {
        return part;
      }
      // Check if value itself contains JWT or structured token first
      const inlineChecked = redactInlineString(val, `${location}[${name}]`, entryIndex);
      if (inlineChecked !== val) {
        return part.replace(val, inlineChecked);
      }
      const ph = getPlaceholder('COOKIE', val);
      recordFinding('COOKIE', `${location}[${name}]`, entryIndex, val, ph);
      return part.replace(val, ph);
    });
    return redactedParts.join(';');
  }

  function redactJsonNode(node, location, entryIndex) {
    if (node === null || node === undefined) return node;
    if (typeof node === 'string') {
      return redactInlineString(node, location, entryIndex);
    }
    if (Array.isArray(node)) {
      return node.map((item, i) => redactJsonNode(item, `${location}[${i}]`, entryIndex));
    }
    if (typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        const childLoc = `${location}.${k}`;
        if (isSensitiveKeyName(k) && typeof v === 'string' && v.trim() && !isAlreadyPlaceholder(v)) {
          const inlineChecked = redactInlineString(v, childLoc, entryIndex);
          if (inlineChecked !== v && inlineChecked.includes('<REDACTED_')) {
            out[k] = inlineChecked;
          } else {
            const phType = k.toLowerCase().includes('password') ? 'PASSWORD'
              : k.toLowerCase().includes('api') ? 'API_KEY'
                : 'SECRET';
            const ph = getPlaceholder(phType, v);
            recordFinding(phType, childLoc, entryIndex, v, ph);
            out[k] = ph;
          }
        } else {
          out[k] = redactJsonNode(v, childLoc, entryIndex);
        }
      }
      return out;
    }
    return node;
  }

  function redactBodyString(text, mimeType, location, entryIndex) {
    if (typeof text !== 'string' || !text) return text;
    const trimmed = text.trim();
    if ((mimeType || '').includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(text);
        const redacted = redactJsonNode(parsed, location, entryIndex);
        return JSON.stringify(redacted);
      } catch {
        // Fall through to form/inline redaction
      }
    }
    if ((mimeType || '').includes('x-www-form-urlencoded') || (/^[^=\s]+=[^&]*(&[^=\s]+=[^&]*)*$/.test(trimmed))) {
      const params = new URLSearchParams(text);
      let mutated = false;
      for (const [k, v] of Array.from(params.entries())) {
        if (!v || isAlreadyPlaceholder(v)) continue;
        if (isSensitiveKeyName(k)) {
          const inlineChecked = redactInlineString(v, `${location}.${k}`, entryIndex);
          if (inlineChecked !== v) {
            params.set(k, inlineChecked);
          } else {
            const ph = getPlaceholder('SECRET', v);
            recordFinding('SECRET', `${location}.${k}`, entryIndex, v, ph);
            params.set(k, ph);
          }
          mutated = true;
        } else {
          const inlineChecked = redactInlineString(v, `${location}.${k}`, entryIndex);
          if (inlineChecked !== v) {
            params.set(k, inlineChecked);
            mutated = true;
          }
        }
      }
      return mutated ? params.toString() : redactInlineString(text, location, entryIndex);
    }
    return redactInlineString(text, location, entryIndex);
  }

  function redactUrlString(rawUrl, location, entryIndex) {
    if (typeof rawUrl !== 'string' || !rawUrl) return rawUrl;
    try {
      const u = new URL(rawUrl);
      let mutated = false;
      if (u.password) {
        const ph = getPlaceholder('PASSWORD', u.password);
        recordFinding('PASSWORD', `${location}.userinfo`, entryIndex, u.password, ph);
        u.password = ph;
        mutated = true;
      }
      for (const [k, v] of Array.from(u.searchParams.entries())) {
        if (!v || isAlreadyPlaceholder(v)) continue;
        if (isSensitiveKeyName(k)) {
          const inlineChecked = redactInlineString(v, `${location}?${k}`, entryIndex);
          if (inlineChecked !== v) {
            u.searchParams.set(k, inlineChecked);
          } else {
            const ph = getPlaceholder('QUERY_SECRET', v);
            recordFinding('QUERY_SECRET', `${location}?${k}`, entryIndex, v, ph);
            u.searchParams.set(k, ph);
          }
          mutated = true;
        } else {
          const inlineChecked = redactInlineString(v, `${location}?${k}`, entryIndex);
          if (inlineChecked !== v) {
            u.searchParams.set(k, inlineChecked);
            mutated = true;
          }
        }
      }
      const rebuilt = mutated ? decodeURIComponent(u.toString()) : rawUrl;
      return redactInlineString(rebuilt, location, entryIndex);
    } catch {
      return redactInlineString(rawUrl, location, entryIndex);
    }
  }

  function redactHeaderArray(headers, prefix, entryIndex) {
    if (!Array.isArray(headers)) return;
    for (const h of headers) {
      if (!h || typeof h.name !== 'string' || typeof h.value !== 'string') continue;
      const lower = h.name.toLowerCase();
      const loc = `${prefix}.headers.${h.name}`;
      if (!h.value.trim() || isAlreadyPlaceholder(h.value)) continue;

      if (lower === 'cookie') {
        h.value = redactCookieHeaderValue(h.value, loc, entryIndex, false);
        continue;
      }
      if (lower === 'set-cookie') {
        h.value = redactCookieHeaderValue(h.value, loc, entryIndex, true);
        continue;
      }
      if (SENSITIVE_HEADERS.has(lower)) {
        const inlineChecked = redactInlineString(h.value, loc, entryIndex);
        if (inlineChecked !== h.value && inlineChecked.includes('<REDACTED_')) {
          h.value = inlineChecked;
        } else {
          const phType = lower.includes('csrf') || lower.includes('xsrf')
            ? 'CSRF_TOKEN'
            : lower.includes('api-key') || lower.includes('apikey')
              ? 'API_KEY'
              : 'AUTH_HEADER';
          const ph = getPlaceholder(phType, h.value);
          recordFinding(phType, loc, entryIndex, h.value, ph);
          h.value = ph;
        }
        continue;
      }
      h.value = redactInlineString(h.value, loc, entryIndex);
    }
  }

  function redactCookieArray(cookies, prefix, entryIndex) {
    if (!Array.isArray(cookies)) return;
    for (const c of cookies) {
      if (!c || typeof c.value !== 'string' || !c.value.trim() || isAlreadyPlaceholder(c.value)) continue;
      const loc = `${prefix}.cookies.${c.name || 'unnamed'}`;
      const inlineChecked = redactInlineString(c.value, loc, entryIndex);
      if (inlineChecked !== c.value) {
        c.value = inlineChecked;
      } else {
        const ph = getPlaceholder('COOKIE', c.value);
        recordFinding('COOKIE', loc, entryIndex, c.value, ph);
        c.value = ph;
      }
    }
  }

  sanitizedHar.log.entries.forEach((entry, entryIndex) => {
    const req = entry.request;
    const res = entry.response;

    if (req) {
      if (typeof req.url === 'string') {
        req.url = redactUrlString(req.url, 'request.url', entryIndex);
      }
      redactHeaderArray(req.headers, 'request', entryIndex);
      redactCookieArray(req.cookies, 'request', entryIndex);

      if (Array.isArray(req.queryString)) {
        for (const q of req.queryString) {
          if (!q || typeof q.value !== 'string' || !q.value.trim() || isAlreadyPlaceholder(q.value)) continue;
          const loc = `request.queryString.${q.name}`;
          if (isSensitiveKeyName(q.name)) {
            const inlineChecked = redactInlineString(q.value, loc, entryIndex);
            if (inlineChecked !== q.value) {
              q.value = inlineChecked;
            } else {
              const ph = getPlaceholder('QUERY_SECRET', q.value);
              recordFinding('QUERY_SECRET', loc, entryIndex, q.value, ph);
              q.value = ph;
            }
          } else {
            q.value = redactInlineString(q.value, loc, entryIndex);
          }
        }
      }

      if (req.postData) {
        if (typeof req.postData.text === 'string') {
          req.postData.text = redactBodyString(
            req.postData.text,
            req.postData.mimeType || '',
            'request.postData.text',
            entryIndex
          );
        }
        if (Array.isArray(req.postData.params)) {
          for (const p of req.postData.params) {
            if (!p || typeof p.value !== 'string' || !p.value.trim() || isAlreadyPlaceholder(p.value)) continue;
            const loc = `request.postData.params.${p.name}`;
            if (isSensitiveKeyName(p.name)) {
              const inlineChecked = redactInlineString(p.value, loc, entryIndex);
              if (inlineChecked !== p.value) {
                p.value = inlineChecked;
              } else {
                const ph = getPlaceholder('SECRET', p.value);
                recordFinding('SECRET', loc, entryIndex, p.value, ph);
                p.value = ph;
              }
            } else {
              p.value = redactInlineString(p.value, loc, entryIndex);
            }
          }
        }
      }
    }

    if (res) {
      redactHeaderArray(res.headers, 'response', entryIndex);
      redactCookieArray(res.cookies, 'response', entryIndex);
      if (typeof res.redirectURL === 'string' && res.redirectURL) {
        res.redirectURL = redactUrlString(res.redirectURL, 'response.redirectURL', entryIndex);
      }
      if (res.content && typeof res.content.text === 'string') {
        res.content.text = redactBodyString(
          res.content.text,
          res.content.mimeType || '',
          'response.content.text',
          entryIndex
        );
      }
    }
  });

  // Final second-pass sweep: replace any residual occurrences of already-discovered raw secrets
  // anywhere in the serialized HAR (e.g. URL-encoded or embedded in free text).
  if (secretToPlaceholder.size > 0) {
    let serialized = JSON.stringify(sanitizedHar);
    const orderedSecrets = Array.from(secretToPlaceholder.entries())
      .filter(([raw]) => raw.length >= 6)
      .sort((a, b) => b[0].length - a[0].length);
    for (const [rawSecret, ph] of orderedSecrets) {
      if (serialized.includes(rawSecret)) {
        serialized = serialized.split(rawSecret).join(ph);
      }
      const enc = encodeURIComponent(rawSecret);
      if (enc !== rawSecret && serialized.includes(enc)) {
        serialized = serialized.split(enc).join(ph);
      }
    }
    const swept = JSON.parse(serialized);
    sanitizedHar.log = swept.log;
  }

  const byType = {};
  for (const f of findings) {
    byType[f.type] = (byType[f.type] || 0) + 1;
  }

  return {
    sanitizedHar,
    findings,
    stats: {
      totalEntries: sanitizedHar.log.entries.length,
      totalFindings: findings.length,
      uniqueSecrets: secretToPlaceholder.size,
      byType,
    },
  };
}
