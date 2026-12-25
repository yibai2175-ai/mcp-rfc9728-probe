/**
 * mcp-rfc9728-probe — Core probing library (Node 22 built-ins only).
 *
 * Probes a remote Streamable HTTP MCP endpoint across 10 RFC 9728 / OAuth 2.1 /
 * Streamable HTTP compliance checks with actionable remediation hints.
 *
 * MIT License — Yibai Studio / ActionBridge Labs
 */

export const VERSION = '1.0.0';
export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_PROTOCOL_VERSION = '2025-03-26';
export const DEFAULT_ORIGIN = 'https://claude.ai';
export const USER_AGENT = `mcp-rfc9728-probe/${VERSION}`;

export const CHECK_IDS = Object.freeze([
  'canonical-https-uri',
  'www-authenticate-challenge',
  'protected-resource-metadata',
  'authorization-server-pkce-s256',
  'cors-preflight-options',
  'cors-expose-mcp-session-id',
  'jsonrpc-initialize',
  'tools-list-schema-annotations',
  'invalid-jsonrpc-32600',
  'trailing-slash-safety',
]);

export const ADVISORY_CHECK_IDS = Object.freeze([
  'HTTPS_DOWNGRADE_REDIRECT',
  'BROWSER_ORIGIN_BLOCKED',
  'SSRF_METADATA_TARGET',
]);

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const ALLOWED_NO_ORIGIN_STATUSES = new Set([200, 204, 401]);

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/**
 * Determine whether a hostname is a local loopback address.
 * @param {string} hostname
 * @returns {boolean}
 */
export function isLoopbackHost(hostname) {
  const lower = String(hostname || '').toLowerCase().replace(/\.+$/, '');
  return LOOPBACK_HOSTS.has(lower) || lower.endsWith('.localhost');
}

/**
 * Validate whether a URL uses HTTPS (or HTTP loopback when explicitly allowed).
 * @param {URL} url
 * @param {boolean} allowHttpLocalhost
 * @returns {boolean}
 */
function isAllowedScheme(url, allowHttpLocalhost) {
  if (url.protocol === 'https:') return true;
  if (url.protocol === 'http:' && allowHttpLocalhost && isLoopbackHost(url.hostname)) {
    return true;
  }
  return false;
}

/**
 * Parse a WWW-Authenticate header value and extract Bearer challenge parameters.
 * @param {string | null} headerValue
 * @returns {{ hasBearer: boolean, resourceMetadata: string | null, quoted: boolean, raw: string | null, error: string | null }}
 */
export function parseWwwAuthenticate(headerValue) {
  if (!headerValue || !headerValue.trim()) {
    return { hasBearer: false, resourceMetadata: null, quoted: false, raw: null, error: null };
  }

  const raw = headerValue.trim();
  const bearerIdx = raw.search(/(?:^|[,\s])Bearer(?:\s+|$)/i);
  if (bearerIdx === -1) {
    return { hasBearer: false, resourceMetadata: null, quoted: false, raw, error: null };
  }

  // Locate parameter region starting after the "Bearer" token.
  const afterBearer = raw.slice(bearerIdx).replace(/^[,\s]*Bearer\b/i, '').trim();

  // Match quoted: resource_metadata="..."
  const quotedMatch = afterBearer.match(/(?:^|[,\s])resource_metadata\s*=\s*"((?:\\.|[^"\\])*)"/i);
  if (quotedMatch) {
    const unescaped = quotedMatch[1].replace(/\\(.)/g, '$1').trim();
    return { hasBearer: true, resourceMetadata: unescaped || null, quoted: true, raw, error: extractParam(afterBearer, 'error') };
  }

  // Match unquoted token: resource_metadata=https://...
  const unquotedMatch = afterBearer.match(/(?:^|[,\s])resource_metadata\s*=\s*([^\s,]+)/i);
  if (unquotedMatch) {
    return { hasBearer: true, resourceMetadata: unquotedMatch[1].trim() || null, quoted: false, raw, error: extractParam(afterBearer, 'error') };
  }

  return { hasBearer: true, resourceMetadata: null, quoted: false, raw, error: extractParam(afterBearer, 'error') };
}

/**
 * Extract an optional auth-param value from a Bearer challenge string.
 * @param {string} paramsText
 * @param {string} name
 * @returns {string | null}
 */
function extractParam(paramsText, name) {
  const re = new RegExp(`(?:^|[,\\s])${name}\\s*=\\s*(?:"((?:\\\\.|[^"\\\\])*)"|([^\\s,]+))`, 'i');
  const m = paramsText.match(re);
  if (!m) return null;
  return (m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2]).trim() || null;
}

/**
 * Parse a comma-separated HTTP header value into lowercase trimmed tokens.
 * @param {string | null} headerValue
 * @returns {string[]}
 */
function parseHeaderList(headerValue) {
  if (!headerValue) return [];
  return headerValue
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

/**
 * Build candidate RFC 9728 Protected Resource Metadata discovery URLs.
 * Per RFC 9728 Section 3.1, path-bearing resources insert /.well-known/oauth-protected-resource
 * between the authority and the resource path.
 * @param {URL} canonicalUrl
 * @returns {string[]}
 */
export function buildProtectedResourceMetadataCandidates(canonicalUrl) {
  const origin = canonicalUrl.origin;
  const pathname = canonicalUrl.pathname;
  const candidates = [];
  if (pathname && pathname !== '/') {
    candidates.push(`${origin}/.well-known/oauth-protected-resource${pathname}`);
  }
  candidates.push(`${origin}/.well-known/oauth-protected-resource`);
  return [...new Set(candidates)];
}

/**
 * Build candidate RFC 8414 / OIDC Authorization Server Metadata discovery URLs.
 * @param {string} issuerStr
 * @returns {string[]}
 */
export function buildAuthServerMetadataCandidates(issuerStr) {
  const issuerUrl = new URL(issuerStr);
  const origin = issuerUrl.origin;
  const cleanPath = issuerUrl.pathname.replace(/\/+$/, '');
  const candidates = [];

  if (cleanPath && cleanPath !== '') {
    // RFC 8414 Section 3 (path insertion)
    candidates.push(`${origin}/.well-known/oauth-authorization-server${cleanPath}`);
    // OIDC Discovery path insertion
    candidates.push(`${origin}/.well-known/openid-configuration${cleanPath}`);
    // OIDC Discovery legacy appended path
    candidates.push(`${origin}${cleanPath}/.well-known/openid-configuration`);
  } else {
    candidates.push(`${origin}/.well-known/oauth-authorization-server`);
    candidates.push(`${origin}/.well-known/openid-configuration`);
  }

  return [...new Set(candidates)];
}

/**
 * Parse a Streamable HTTP MCP response body (either application/json or text/event-stream).
 * @param {Response} response
 * @param {number | string | null} expectedId
 * @returns {Promise<{ kind: 'json' | 'sse' | 'empty' | 'invalid', message: any, rawText: string, error?: string }>}
 */
async function parseMcpResponseBody(response, expectedId = null) {
  const contentType = (response.headers.get('content-type') || '').toLowerCase();
  const rawText = await response.text();
  if (!rawText.trim()) {
    return { kind: 'empty', message: null, rawText };
  }

  if (contentType.includes('text/event-stream')) {
    const messages = [];
    const dataLines = [];

    const flushEvent = () => {
      if (dataLines.length === 0) return;
      const payload = dataLines.join('\n').trim();
      dataLines.length = 0;
      if (!payload || payload === '[DONE]') return;
      try {
        messages.push(JSON.parse(payload));
      } catch {
        // Ignore non-JSON SSE event payloads while scanning for JSON-RPC response.
      }
    };

    for (const line of rawText.split(/\r?\n/)) {
      if (line === '') {
        flushEvent();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    flushEvent();

    if (messages.length === 0) {
      return { kind: 'invalid', message: null, rawText, error: 'SSE stream contained no valid JSON-RPC message' };
    }

    const matched =
      expectedId !== null
        ? messages.find((m) => m && typeof m === 'object' && m.id === expectedId) || messages[messages.length - 1]
        : messages[0];

    return { kind: 'sse', message: matched, rawText };
  }

  try {
    const parsed = JSON.parse(rawText);
    return { kind: 'json', message: parsed, rawText };
  } catch (err) {
    return { kind: 'invalid', message: null, rawText, error: err instanceof Error ? err.message : 'Invalid JSON' };
  }
}

/**
 * Redact any secret token value from arbitrary strings before putting them into reports.
 * @param {string} text
 * @param {string | undefined} token
 * @returns {string}
 */
function sanitize(text, token) {
  if (!text) return text;
  if (!token) return text;
  return text.split(token).join('[REDACTED]');
}

/**
 * Perform a fetch request with pre-flight SSRF egress validation, timeout, and manual redirects.
 * @param {string} url
 * @param {RequestInit} init
 * @param {number} timeoutMs
 * @param {{ allowPrivate?: boolean }} [egressOpts]
 * @returns {Promise<Response>}
 */
async function safeFetch(url, init, timeoutMs, { allowPrivate = false } = {}) {
  const validated = validateProbeTargetUrl(url, { allowPrivate });
  const headers = new Headers(init.headers || {});
  if (!headers.has('user-agent')) {
    headers.set('user-agent', USER_AGENT);
  }
  return fetch(validated.toString(), {
    ...init,
    headers,
    redirect: init.redirect || 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });
}

/**
 * Build a standardized check result object.
 */
function makeCheck({ id, number, title, status, detail, remediation = null, evidence = null }) {
  return {
    id,
    number,
    title,
    status, // 'PASS' | 'FAIL' | 'SKIP'
    detail,
    remediation: status === 'FAIL' ? remediation : null,
    evidence,
  };
}

/**
 * Format an error object cleanly without leaking tokens.
 */
function describeError(err, token) {
  if (!err) return 'Unknown error';
  const msg = err instanceof Error ? err.message : String(err);
  return sanitize(msg, token);
}

/**
 * Evaluate whether an HTTPS trailing-slash endpoint issued a plaintext http:// downgrade redirect.
 * Catches Uvicorn/Render/FastAPI reverse-proxy misconfigurations that ignore X-Forwarded-Proto.
 */
export function evaluateHttpsDowngradeRedirect({
  targetProtocol,
  status,
  location,
  trailingSlashUrl,
  canonicalUrl,
  trailingPath = '/mcp/',
}) {
  if (targetProtocol !== 'https:') {
    return {
      id: 'HTTPS_DOWNGRADE_REDIRECT',
      title: 'HTTPS-to-HTTP downgrade redirect on trailing slash',
      status: 'SKIP',
      severity: 'warning',
      detail: `Skipped HTTPS downgrade check because target uses ${targetProtocol || 'non-HTTPS'}.`,
      remediation: null,
      evidence: { sourceProtocol: targetProtocol || null, status: status ?? null, location: location || null },
    };
  }

  const trimmedLocation = typeof location === 'string' ? location.trim() : '';
  const isRedirect = REDIRECT_STATUSES.has(status);
  const isHttpDowngrade = isRedirect && /^http:\/\//i.test(trimmedLocation);

  if (isHttpDowngrade) {
    return {
      id: 'HTTPS_DOWNGRADE_REDIRECT',
      title: 'HTTPS-to-HTTP downgrade redirect on trailing slash',
      status: 'FAIL',
      severity: 'warning',
      detail: `HTTPS trailing-slash endpoint ${trailingSlashUrl} returned HTTP ${status} redirecting to plaintext "${trimmedLocation}". Reverse proxies (Uvicorn/Render/FastAPI) often emit http:// redirects when forwarded proto headers are not trusted.`,
      remediation: `Trust forwarded proxy headers (e.g. uvicorn --proxy-headers --forwarded-allow-ips='*' or FastAPI redirect_slashes=False) and return HTTP 308 directly to "${canonicalUrl}" or HTTP 404 on ${trailingPath}.`,
      evidence: {
        sourceProtocol: targetProtocol,
        status,
        location: trimmedLocation,
        trailingSlashUrl,
      },
    };
  }

  return {
    id: 'HTTPS_DOWNGRADE_REDIRECT',
    title: 'HTTPS-to-HTTP downgrade redirect on trailing slash',
    status: 'PASS',
    severity: 'warning',
    detail: isRedirect
      ? `Trailing-slash HTTP ${status} redirect does not downgrade to plaintext http:// (Location: "${trimmedLocation || 'none'}").`
      : `No HTTPS-to-HTTP downgrade redirect detected on ${trailingSlashUrl} (HTTP ${status ?? 'none'}).`,
    remediation: null,
    evidence: {
      sourceProtocol: targetProtocol,
      status: status ?? null,
      location: trimmedLocation || null,
    },
  };
}

/**
 * Evaluate whether a server allows requests with no Origin header (200/204/401)
 * but blocks browser MCP client Origin requests with HTTP 403.
 */
export function evaluateBrowserOriginBlocked({
  origin,
  noOriginStatus,
  originStatus,
  originError = null,
}) {
  if (!ALLOWED_NO_ORIGIN_STATUSES.has(noOriginStatus)) {
    return {
      id: 'BROWSER_ORIGIN_BLOCKED',
      title: 'Browser Origin rejected with HTTP 403',
      status: 'SKIP',
      severity: 'warning',
      detail: `No-Origin POST returned HTTP ${noOriginStatus ?? 'none'} (expected 200/204/401 for baseline comparison); browser Origin check skipped.`,
      remediation: null,
      evidence: { origin, noOriginStatus: noOriginStatus ?? null, originStatus: originStatus ?? null },
    };
  }

  if (originError) {
    return {
      id: 'BROWSER_ORIGIN_BLOCKED',
      title: 'Browser Origin rejected with HTTP 403',
      status: 'SKIP',
      severity: 'warning',
      detail: `Origin probe with Origin: ${origin} failed: ${originError}`,
      remediation: null,
      evidence: { origin, noOriginStatus, originStatus: null },
    };
  }

  if (originStatus === 403) {
    return {
      id: 'BROWSER_ORIGIN_BLOCKED',
      title: 'Browser Origin rejected with HTTP 403',
      status: 'FAIL',
      severity: 'warning',
      detail: `No-Origin POST returned HTTP ${noOriginStatus}, while POST with Origin: ${origin} was blocked with HTTP 403. Strict CORS/Origin allowlists can lock out web-based MCP clients.`,
      remediation: `Allow "${origin}" (and "https://chatgpt.com" if supporting web clients) in your CORS/Origin middleware instead of returning HTTP 403.`,
      evidence: { origin, noOriginStatus, originStatus },
    };
  }

  return {
    id: 'BROWSER_ORIGIN_BLOCKED',
    title: 'Browser Origin rejected with HTTP 403',
    status: 'PASS',
    severity: 'warning',
    detail: `POST with Origin: ${origin} returned HTTP ${originStatus ?? 'none'} (no-Origin baseline: HTTP ${noOriginStatus}).`,
    remediation: null,
    evidence: { origin, noOriginStatus, originStatus: originStatus ?? null },
  };
}

const CLOUD_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
]);

/**
 * Parse a dotted-decimal IPv4 string into four octets [a, b, c, d], or null.
 * @param {string} value
 * @returns {number[] | null}
 */
function parseDottedIpv4(value) {
  const m = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

/**
 * Parse an IPv6 address (with optional embedded dotted IPv4 tail and zone ID)
 * into 8 16-bit hextets, or null if invalid.
 * @param {string} value
 * @returns {number[] | null}
 */
function parseIpv6Hextets(value) {
  const noZone = value.split('%')[0];
  if (!noZone || !noZone.includes(':')) return null;

  const doubleColonParts = noZone.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side, allowIpv4Tail) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (!allowIpv4Tail || i !== tokens.length - 1) return null;
        const v4 = parseDottedIpv4(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0], false);
    const right = parseSide(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...new Array(missing).fill(0), ...right];
  }

  const all = parseSide(doubleColonParts[0], true);
  if (!all || all.length !== 8) return null;
  return all;
}

/**
 * Classify an IPv4 address tuple against blocked SSRF ranges.
 * @param {number[]} octets
 * @param {{ blockLoopback?: boolean }} [opts]
 * @returns {string | null}
 */
function classifyBlockedIpv4Octets(octets, { blockLoopback = false } = {}) {
  const [a, b] = octets;
  if (a === 0) return 'unspecified-ipv4';
  if (blockLoopback && a === 127) return 'loopback-bypass';
  if (a === 10) return 'rfc1918-private';
  if (a === 172 && b >= 16 && b <= 31) return 'rfc1918-private';
  if (a === 192 && b === 168) return 'rfc1918-private';
  if (a === 169 && b === 254) return 'imds-link-local';
  if (a === 100 && b >= 64 && b <= 127) return 'cgnat-rfc6598';
  return null;
}

/**
 * Extract raw scheme, authority, userinfo presence, and unbracketed host from a URL string
 * before WHATWG URL parsing (so IPv6 zone IDs like fe80::1%eth0 can be classified cleanly).
 * @param {string} urlStr
 * @returns {{ scheme: string, authority: string, hasAt: boolean, host: string } | null}
 */
function extractRawAuthority(urlStr) {
  if (typeof urlStr !== 'string') return null;
  const m = urlStr.trim().match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  const hasAt = authority.includes('@');
  const hostPort = hasAt ? authority.slice(authority.lastIndexOf('@') + 1) : authority;
  let host;
  if (hostPort.startsWith('[')) {
    const endBracket = hostPort.indexOf(']');
    host = endBracket !== -1 ? hostPort.slice(1, endBracket) : hostPort.slice(1);
  } else {
    host = hostPort.replace(/:\d+$/, '');
  }
  return { scheme, authority, hasAt, host };
}

/**
 * Normalize a raw hostname or URL string into a lowercase hostname without brackets/trailing dot.
 * Preserves bare IPv6 zone IDs and leverages Node 22 URL parsing for non-canonical IPv4 literals.
 * @param {string} hostOrUrl
 * @returns {string}
 */
function normalizeSsrfHostInput(hostOrUrl) {
  if (typeof hostOrUrl !== 'string') return '';
  let raw = hostOrUrl.trim();
  if (!raw) return '';

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      raw = new URL(raw).hostname;
    } catch {
      const auth = extractRawAuthority(raw);
      raw = auth ? auth.host : '';
    }
    if (!raw) return '';
  } else if (!raw.startsWith('[') && /^[^:]+:\d+$/.test(raw)) {
    raw = raw.slice(0, raw.lastIndexOf(':'));
  }

  if (raw.startsWith('[') && raw.endsWith(']')) {
    raw = raw.slice(1, -1);
  }
  raw = raw.replace(/\.+$/, '').toLowerCase();

  // Keep IPv6 literals intact (URL() rejects zone IDs like fe80::1%eth0 / %25eth0).
  if (raw.includes(':')) {
    return raw;
  }

  // Normalize non-canonical IPv4 forms (decimal, hex, octal/leading-zero, shorthand like 10.1) via WHATWG URL.
  const isCanonicalIpv4 = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(raw);
  if (!isCanonicalIpv4) {
    try {
      const normalized = new URL(`http://${raw}/`).hostname.toLowerCase().replace(/\.+$/, '');
      if (normalized) return normalized;
    } catch {
      // Keep raw value for explicit cloud metadata name checks.
    }
  }

  return raw;
}

/**
 * Classify a hostname or URL as a blocked non-loopback SSRF target.
 *
 * Returns a canonical reason string when blocked, or null when allowed.
 * Explicitly spares dev loopback (localhost, *.localhost, 127.0.0.1, [::1])
 * and public hosts (e.g. mcp.example.com, 100.63.255.254, [64:ff9b::101:101]).
 * Blocks non-127.0.0.1 loopback addresses such as 127.0.0.2.
 *
 * @param {string} hostOrUrl
 * @returns {string | null}
 */
export function classifyBlockedSsrfHost(hostOrUrl) {
  const host = normalizeSsrfHostInput(hostOrUrl);
  if (!host) return null;

  // Explicit dev loopback allowlist
  if (host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1') {
    return null;
  }

  // Cloud metadata hostnames
  if (
    CLOUD_METADATA_HOSTS.has(host) ||
    host.endsWith('.metadata.google.internal') ||
    host.endsWith('.metadata.goog') ||
    host.endsWith('.instance-data')
  ) {
    return 'cloud-metadata-host';
  }

  // IPv4 literal checks (127.0.0.1 already spared above; 127.0.0.2+ blocked)
  const v4 = parseDottedIpv4(host);
  if (v4) {
    return classifyBlockedIpv4Octets(v4, { blockLoopback: true });
  }

  // IPv6 literal checks (handles both Node 22 hex and dotted forms, plus zone IDs)
  const h = parseIpv6Hextets(host);
  if (h) {
    const isAllZero = h.every((part) => part === 0);
    if (isAllZero) return 'unspecified-ipv6';

    const isLoopbackV6 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1;
    if (isLoopbackV6) return null;

    // IPv4-mapped IPv6 ::ffff:0:0/96
    const isIpv4Mapped = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff;
    if (isIpv4Mapped) {
      const embedded = [(h[6] >> 8) & 0xff, h[6] & 0xff, (h[7] >> 8) & 0xff, h[7] & 0xff];
      const reason = classifyBlockedIpv4Octets(embedded, { blockLoopback: true });
      return reason ? `ipv4-mapped-ipv6:${reason}` : null;
    }

    // RFC 6052 well-known NAT64 prefix 64:ff9b::/96
    const isNat64 = h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
    if (isNat64) {
      const embedded = [(h[6] >> 8) & 0xff, h[6] & 0xff, (h[7] >> 8) & 0xff, h[7] & 0xff];
      const reason = classifyBlockedIpv4Octets(embedded, { blockLoopback: true });
      return reason ? `nat64-rfc6052:${reason}` : null;
    }

    // IPv6 Unique Local Address fc00::/7
    if ((h[0] & 0xfe00) === 0xfc00) return 'ipv6-ula';

    // IPv6 Link-Local fe80::/10
    if ((h[0] & 0xffc0) === 0xfe80) return 'ipv6-link-local';
  }

  return null;
}

/**
 * Validate an outbound probe URL before sending any HTTP request.
 * Always rejects non-http(s) schemes, malformed URLs, and credentialed (@) URLs,
 * even when allowPrivate is true. When allowPrivate is false (default), blocks
 * IMDS/cloud-metadata, RFC 1918, CGNAT 100.64/10, 127.0.0.2+ loopback aliases,
 * unspecified 0.0.0.0/[::], IPv6 ULA fc00::/7, IPv6 link-local fe80::/10 (+ zone IDs),
 * and private/loopback IPv4-mapped IPv6 or NAT64 addresses while sparing explicit
 * dev loopback (localhost, *.localhost, 127.0.0.1, [::1]) and public hosts.
 *
 * @param {string} rawUrl
 * @param {{ allowPrivate?: boolean }} [options]
 * @returns {URL}
 */
export function validateProbeTargetUrl(rawUrl, { allowPrivate = false } = {}) {
  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!trimmed) {
    throw new Error('Target MCP URL is required.');
  }

  const authorityInfo = extractRawAuthority(trimmed);
  if (!authorityInfo) {
    const schemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*):/i);
    if (schemeMatch) {
      const scheme = schemeMatch[1].toLowerCase();
      if (scheme !== 'http' && scheme !== 'https') {
        throw new Error(`Blocked unsafe URL scheme (${scheme}:): only http: and https: are allowed.`);
      }
    }
    throw new Error(`Invalid URL: ${trimmed}`);
  }

  if (authorityInfo.scheme !== 'http' && authorityInfo.scheme !== 'https') {
    throw new Error(
      `Blocked unsafe URL scheme (${authorityInfo.scheme}:): only http: and https: are allowed.`,
    );
  }

  if (authorityInfo.hasAt) {
    throw new Error('Blocked credentialed URL containing userinfo (@): remove credentials from the target URL.');
  }

  if (!authorityInfo.host) {
    throw new Error(`Invalid URL (missing hostname): ${trimmed}`);
  }

  // Classify raw authority before new URL() so IPv6 zone IDs (e.g. fe80::1%eth0)
  // report a canonical SSRF reason instead of a generic URL parse error.
  if (!allowPrivate) {
    const rawReason = classifyBlockedSsrfHost(trimmed) || classifyBlockedSsrfHost(authorityInfo.host);
    if (rawReason) {
      throw new Error(
        `Blocked SSRF egress target "${authorityInfo.host}" (${rawReason}). Pass --allow-private (or allowPrivate: true) to override.`,
      );
    }
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (err) {
    throw new Error(`Invalid URL: ${trimmed} (${err instanceof Error ? err.message : String(err)})`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Blocked unsafe URL scheme (${parsed.protocol}): only http: and https: are allowed.`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('Blocked credentialed URL containing userinfo (@): remove credentials from the target URL.');
  }

  if (!allowPrivate) {
    const parsedReason = classifyBlockedSsrfHost(parsed.hostname);
    if (parsedReason) {
      throw new Error(
        `Blocked SSRF egress target "${parsed.hostname}" (${parsedReason}). Pass --allow-private (or allowPrivate: true) to override.`,
      );
    }
  }

  return parsed;
}

/**
 * Build the additive SSRF_METADATA_TARGET advisory check result.
 * @param {object} params
 * @param {Array<{ field: string, url: string, hostname: string, reason: string, fetchSkipped: boolean }>} [params.findings]
 * @param {boolean} [params.checked=true]
 * @param {string | null} [params.skippedReason=null]
 */
export function evaluateSsrfMetadataTarget({
  findings = [],
  checked = true,
  skippedReason = null,
} = {}) {
  if (!checked && findings.length === 0) {
    return {
      id: 'SSRF_METADATA_TARGET',
      title: 'Metadata/discovery URL points to blocked SSRF target',
      status: 'SKIP',
      severity: 'warning',
      detail: skippedReason || 'No OAuth metadata or discovery URLs to inspect.',
      remediation: null,
      evidence: { blockedTargets: [], fetchBlockedCount: 0 },
    };
  }

  if (findings.length > 0) {
    const fetchBlockedCount = findings.filter((f) => f.fetchSkipped).length;
    const summaryList = findings
      .map((f) => `${f.field} -> "${f.url}" (${f.reason}${f.fetchSkipped ? ', fetch blocked' : ''})`)
      .join('; ');
    return {
      id: 'SSRF_METADATA_TARGET',
      title: 'Metadata/discovery URL points to blocked SSRF target',
      status: 'FAIL',
      severity: 'warning',
      detail: `Blocked SSRF target(s) detected in server metadata/discovery fields: ${summaryList}.`,
      remediation: 'Publish only public HTTPS (or explicit dev loopback) URLs in WWW-Authenticate resource_metadata, PRM resource, and PRM authorization_servers[]; never point clients or probes at private RFC 1918, CGNAT, link-local, IMDS, ULA, unspecified, or mapped-private IPv6 addresses.',
      evidence: {
        blockedTargets: findings,
        fetchBlockedCount,
      },
    };
  }

  return {
    id: 'SSRF_METADATA_TARGET',
    title: 'Metadata/discovery URL points to blocked SSRF target',
    status: 'PASS',
    severity: 'warning',
    detail: 'No blocked SSRF/IMDS/private targets detected in WWW-Authenticate resource_metadata, PRM resource, or authorization_servers[].',
    remediation: null,
    evidence: { blockedTargets: [], fetchBlockedCount: 0 },
  };
}

/**
 * Probe a Streamable HTTP MCP server across all 10 compliance checks
 * plus 3 additive advisory checks (HTTPS_DOWNGRADE_REDIRECT, BROWSER_ORIGIN_BLOCKED, SSRF_METADATA_TARGET).
 *
 * @param {string} targetUrl - Target MCP endpoint URL (e.g. https://mcp.example.com/mcp)
 * @param {object} [options]
 * @param {string} [options.token] - Optional OAuth Bearer token for authenticated JSON-RPC checks
 * @param {boolean} [options.publicMcp=false] - Treat endpoint as intentionally public (no OAuth required)
 * @param {boolean} [options.allowHttpLocalhost=false] - Allow http:// scheme for loopback hosts only
 * @param {boolean} [options.allowPrivate=false] - Allow private/IMDS/CGNAT/ULA/link-local/127.0.0.2 targets (never allows non-http(s) or @)
 * @param {number} [options.timeoutMs=10000] - Per-request timeout in milliseconds
 * @param {string} [options.origin='https://claude.ai'] - Origin header sent on CORS preflight check
 * @returns {Promise<object>} Structured probe report
 */
export async function runProbe(targetUrl, options = {}) {
  const token = options.token || undefined;
  const publicMcp = Boolean(options.publicMcp);
  const allowHttpLocalhost = Boolean(options.allowHttpLocalhost);
  const allowPrivate = Boolean(options.allowPrivate);
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
    ? options.timeoutMs
    : DEFAULT_TIMEOUT_MS;
  const origin = options.origin || DEFAULT_ORIGIN;
  const startedAt = new Date().toISOString();

  const checks = [];
  const restMeta = [
    [2, 'www-authenticate-challenge', '401 WWW-Authenticate: Bearer resource_metadata=... challenge header'],
    [3, 'protected-resource-metadata', '/.well-known/oauth-protected-resource JSON validity & resource exact match'],
    [4, 'authorization-server-pkce-s256', 'authorization_servers metadata code_challenge_methods_supported includes S256'],
    [5, 'cors-preflight-options', 'OPTIONS CORS preflight support'],
    [6, 'cors-expose-mcp-session-id', 'Access-Control-Expose-Headers includes Mcp-Session-Id'],
    [7, 'jsonrpc-initialize', 'POST /mcp JSON-RPC initialize response'],
    [8, 'tools-list-schema-annotations', 'tools/list schema & annotations (readOnlyHint/destructiveHint)'],
    [9, 'invalid-jsonrpc-32600', 'Invalid JSON-RPC -32600 error handling'],
    [10, 'trailing-slash-safety', 'Trailing-slash /mcp/ redirect/rejection safety'],
  ];

  const makeBlockedTargetReport = (blockedHost, reason) => {
    const safeTarget = sanitize(String(targetUrl), token);
    const safeHost = sanitize(String(blockedHost || targetUrl), token);
    const detail = `Blocked SSRF egress target "${safeHost}" (${reason}). Pass --allow-private (or allowPrivate: true) to override.`;
    const blockedChecks = [
      makeCheck({
        id: 'canonical-https-uri',
        number: 1,
        title: 'HTTPS + canonical no-trailing-slash /mcp URI',
        status: 'FAIL',
        detail,
        remediation: 'Target a public HTTPS MCP endpoint (or explicit dev loopback localhost/*.localhost/127.0.0.1/[::1]), or pass --allow-private to opt into probing private/internal targets.',
        evidence: { blockedHost: safeHost, reason, fetchSkipped: true },
      }),
      ...restMeta.map(([number, id, title]) =>
        makeCheck({
          id,
          number,
          title,
          status: 'SKIP',
          detail: `Skipped because target URL was blocked by outbound SSRF egress guard (${reason}).`,
        }),
      ),
    ];
    const advisoryChecks = [
      {
        id: 'HTTPS_DOWNGRADE_REDIRECT',
        title: 'HTTPS-to-HTTP downgrade redirect on trailing slash',
        status: 'SKIP',
        severity: 'warning',
        detail: 'Skipped because target URL was blocked by outbound SSRF egress guard.',
        remediation: null,
        evidence: null,
      },
      {
        id: 'BROWSER_ORIGIN_BLOCKED',
        title: 'Browser Origin rejected with HTTP 403',
        status: 'SKIP',
        severity: 'warning',
        detail: 'Skipped because target URL was blocked by outbound SSRF egress guard.',
        remediation: null,
        evidence: null,
      },
      evaluateSsrfMetadataTarget({
        findings: [{
          field: 'target',
          url: safeTarget,
          hostname: safeHost,
          reason,
          fetchSkipped: true,
        }],
        checked: true,
      }),
    ];
    return buildReport({
      targetUrl: safeTarget,
      canonicalUrl: null,
      publicMcp,
      hasToken: Boolean(token),
      startedAt,
      checks: blockedChecks,
      advisoryChecks,
    });
  };

  // Pre-flight SSRF egress guard BEFORE new URL() so IPv6 zone IDs (e.g. fe80::1%eth0)
  // report a canonical SSRF reason and guarantee fetchCount === 0 on blocked targets.
  const trimmedTarget = typeof targetUrl === 'string' ? targetUrl.trim() : '';
  const rawAuthority = extractRawAuthority(trimmedTarget);
  if (!allowPrivate && trimmedTarget) {
    const rawHost = rawAuthority?.host || trimmedTarget;
    const rawSsrfReason = classifyBlockedSsrfHost(trimmedTarget) || (rawAuthority?.host ? classifyBlockedSsrfHost(rawAuthority.host) : null);
    if (rawSsrfReason) {
      return makeBlockedTargetReport(rawHost, rawSsrfReason);
    }
  }

  // ---------------------------------------------------------------------------
  // Check 1: HTTPS + canonical no-trailing-slash /mcp URI
  // ---------------------------------------------------------------------------
  let parsedUrl;
  try {
    parsedUrl = new URL(targetUrl);
  } catch {
    checks.push(
      makeCheck({
        id: 'canonical-https-uri',
        number: 1,
        title: 'HTTPS + canonical no-trailing-slash /mcp URI',
        status: 'FAIL',
        detail: `Invalid URL: "${sanitize(String(targetUrl), token)}"`,
        remediation: 'Provide an absolute HTTPS MCP endpoint URL ending in /mcp with no trailing slash (e.g. https://mcp.example.com/mcp).',
      }),
    );

    // Remaining checks cannot run without a valid URL.
    for (const [number, id, title] of restMeta) {
      checks.push(makeCheck({ id, number, title, status: 'SKIP', detail: 'Skipped because target URL could not be parsed.' }));
    }
    const advisoryChecks = [
      {
        id: 'HTTPS_DOWNGRADE_REDIRECT',
        title: 'HTTPS-to-HTTP downgrade redirect on trailing slash',
        status: 'SKIP',
        severity: 'warning',
        detail: 'Skipped because target URL could not be parsed.',
        remediation: null,
        evidence: null,
      },
      {
        id: 'BROWSER_ORIGIN_BLOCKED',
        title: 'Browser Origin rejected with HTTP 403',
        status: 'SKIP',
        severity: 'warning',
        detail: 'Skipped because target URL could not be parsed.',
        remediation: null,
        evidence: null,
      },
      {
        id: 'SSRF_METADATA_TARGET',
        title: 'Metadata/discovery URL points to blocked SSRF target',
        status: 'SKIP',
        severity: 'warning',
        detail: 'Skipped because target URL could not be parsed.',
        remediation: null,
        evidence: null,
      },
    ];
    return buildReport({ targetUrl: sanitize(String(targetUrl), token), canonicalUrl: null, publicMcp, hasToken: Boolean(token), startedAt, checks, advisoryChecks });
  }

  // Secondary SSRF egress guard after WHATWG URL normalization (belt-and-suspenders).
  if (!allowPrivate) {
    const parsedSsrfReason = classifyBlockedSsrfHost(parsedUrl.hostname);
    if (parsedSsrfReason) {
      return makeBlockedTargetReport(parsedUrl.hostname, parsedSsrfReason);
    }
  }

  const c1Issues = [];
  const schemeOk = isAllowedScheme(parsedUrl, allowHttpLocalhost);
  if (!schemeOk) {
    if (parsedUrl.protocol === 'http:' && isLoopbackHost(parsedUrl.hostname)) {
      c1Issues.push('Uses plain http:// on loopback without --allow-http-localhost');
    } else {
      c1Issues.push(`Uses insecure or unsupported scheme "${parsedUrl.protocol}" (HTTPS required)`);
    }
  }
  if (parsedUrl.username || parsedUrl.password) {
    c1Issues.push('Contains embedded userinfo credentials in URI');
  }
  if (parsedUrl.search) {
    c1Issues.push('Contains query string parameters in canonical resource URI');
  }
  if (parsedUrl.hash) {
    c1Issues.push('Contains fragment (#) in canonical resource URI');
  }
  const hasTrailingSlash = parsedUrl.pathname.length > 1 && parsedUrl.pathname.endsWith('/');
  const cleanPathname = parsedUrl.pathname.replace(/\/+$/, '') || '/mcp';
  if (hasTrailingSlash) {
    c1Issues.push(`Has trailing slash in path ("${parsedUrl.pathname}")`);
  }
  if (!cleanPathname.endsWith('/mcp')) {
    c1Issues.push(`Path "${parsedUrl.pathname}" does not end with canonical /mcp`);
  }

  const canonicalUrlObj = new URL(parsedUrl.origin);
  canonicalUrlObj.pathname = cleanPathname;
  const canonicalUrl = canonicalUrlObj.toString();
  const trailingSlashUrl = `${canonicalUrl}/`;

  checks.push(
    makeCheck({
      id: 'canonical-https-uri',
      number: 1,
      title: 'HTTPS + canonical no-trailing-slash /mcp URI',
      status: c1Issues.length === 0 ? 'PASS' : 'FAIL',
      detail:
        c1Issues.length === 0
          ? `Canonical URI valid: ${canonicalUrl}${parsedUrl.protocol === 'http:' ? ' (loopback HTTP allowed)' : ''}`
          : c1Issues.join('; '),
      remediation: `Serve the MCP endpoint over HTTPS at a canonical URI with no trailing slash, query, or fragment: ${canonicalUrl.replace(/^http:/, 'https:').replace(/\/+$/, '')}${cleanPathname.endsWith('/mcp') ? '' : '/mcp'}.`,
      evidence: { canonicalUrl, scheme: parsedUrl.protocol, hasTrailingSlash },
    }),
  );

  // Shared probe state across subsequent checks
  const initializePayload = {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: DEFAULT_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: {
        name: 'mcp-rfc9728-probe',
        version: VERSION,
      },
    },
  };

  let resourceMetadataUrl = null;
  let unauthInitStatus = null;
  let unauthInitHeaders = null;
  let authGateActive = false;
  let ssrfChecked = false;
  const ssrfFindings = [];
  const ssrfSeenKeys = new Set();

  const recordSsrfFinding = ({ field, url, hostname, reason, fetchSkipped }) => {
    const key = `${field}|${url}`;
    if (ssrfSeenKeys.has(key)) return;
    ssrfSeenKeys.add(key);
    ssrfFindings.push({ field, url, hostname, reason, fetchSkipped: Boolean(fetchSkipped) });
  };

  const inspectRedirectLocation = (requestUrl, res, field) => {
    if (allowPrivate || !res || !REDIRECT_STATUSES.has(res.status)) return null;
    const rawLocation = res.headers?.get('location');
    if (!rawLocation || !rawLocation.trim()) return null;
    const trimmedLoc = rawLocation.trim();
    let resolvedUrl = trimmedLoc;
    let locHost = extractRawAuthority(trimmedLoc)?.host || trimmedLoc;
    try {
      const parsedLoc = new URL(trimmedLoc, requestUrl);
      resolvedUrl = parsedLoc.toString();
      locHost = parsedLoc.hostname;
    } catch {
      // Keep raw location for IPv6 zone-ID classification.
    }
    const locReason = classifyBlockedSsrfHost(resolvedUrl) || classifyBlockedSsrfHost(trimmedLoc) || classifyBlockedSsrfHost(locHost);
    if (!locReason) return null;
    ssrfChecked = true;
    recordSsrfFinding({
      field,
      url: sanitize(resolvedUrl, token),
      hostname: sanitize(locHost, token),
      reason: locReason,
      fetchSkipped: true,
    });
    return { url: resolvedUrl, hostname: locHost, reason: locReason };
  };

  // ---------------------------------------------------------------------------
  // Check 2: 401 WWW-Authenticate: Bearer resource_metadata=... challenge header
  // ---------------------------------------------------------------------------
  try {
    const res = await safeFetch(
      canonicalUrl,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify(initializePayload),
      },
      timeoutMs,
      { allowPrivate },
    );
    inspectRedirectLocation(canonicalUrl, res, 'redirect.Location');
    unauthInitStatus = res.status;
    unauthInitHeaders = res.headers;
    // Drain body so sockets are reused cleanly
    await res.text().catch(() => {});

    const wwwAuthHeader = res.headers.get('www-authenticate');
    const parsedChallenge = parseWwwAuthenticate(wwwAuthHeader);

    if (publicMcp) {
      if (res.status === 401) {
        checks.push(
          makeCheck({
            id: 'www-authenticate-challenge',
            number: 2,
            title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
            status: 'FAIL',
            detail: 'Server returned 401 even though --public-mcp mode was requested.',
            remediation: 'Remove auth requirement for intentionally public endpoints, or re-run without --public-mcp and expose RFC 9728 Protected Resource Metadata.',
            evidence: { status: res.status, wwwAuthenticate: wwwAuthHeader || null },
          }),
        );
      } else {
        checks.push(
          makeCheck({
            id: 'www-authenticate-challenge',
            number: 2,
            title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
            status: 'SKIP',
            detail: `Public MCP mode (--public-mcp): unauthenticated POST returned HTTP ${res.status}.`,
            evidence: { status: res.status },
          }),
        );
      }
    } else if (res.status === 401) {
      authGateActive = true;
      if (!parsedChallenge.hasBearer) {
        checks.push(
          makeCheck({
            id: 'www-authenticate-challenge',
            number: 2,
            title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
            status: 'FAIL',
            detail: wwwAuthHeader
              ? `HTTP 401 returned, but WWW-Authenticate does not use Bearer scheme: "${wwwAuthHeader}"`
              : 'HTTP 401 returned, but WWW-Authenticate header is missing.',
            remediation: `Return header: WWW-Authenticate: Bearer resource_metadata="${canonicalUrlObj.origin}/.well-known/oauth-protected-resource${cleanPathname}" (replace static API keys with OAuth 2.1 Bearer discovery).`,
            evidence: { status: res.status, wwwAuthenticate: wwwAuthHeader || null },
          }),
        );
      } else if (!parsedChallenge.resourceMetadata) {
        checks.push(
          makeCheck({
            id: 'www-authenticate-challenge',
            number: 2,
            title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
            status: 'FAIL',
            detail: `HTTP 401 Bearer challenge is missing resource_metadata parameter: "${wwwAuthHeader}"`,
            remediation: `Include resource_metadata="<metadata-url>" in WWW-Authenticate, e.g.: WWW-Authenticate: Bearer resource_metadata="${canonicalUrlObj.origin}/.well-known/oauth-protected-resource${cleanPathname}"`,
            evidence: { status: res.status, wwwAuthenticate: wwwAuthHeader },
          }),
        );
      } else {
        let rmUrl;
        try {
          rmUrl = new URL(parsedChallenge.resourceMetadata);
        } catch {
          rmUrl = null;
        }
        if (!allowPrivate) {
          ssrfChecked = true;
          const rmTarget = rmUrl ? rmUrl.toString() : parsedChallenge.resourceMetadata;
          const rmHost = rmUrl
            ? rmUrl.hostname
            : (extractRawAuthority(parsedChallenge.resourceMetadata)?.host || parsedChallenge.resourceMetadata);
          const rmSsrfReason = classifyBlockedSsrfHost(rmTarget) || classifyBlockedSsrfHost(rmHost);
          if (rmSsrfReason) {
            recordSsrfFinding({
              field: 'WWW-Authenticate.resource_metadata',
              url: rmTarget,
              hostname: rmHost,
              reason: rmSsrfReason,
              fetchSkipped: true,
            });
          }
        }
        if (!rmUrl || !isAllowedScheme(rmUrl, allowHttpLocalhost)) {
          checks.push(
            makeCheck({
              id: 'www-authenticate-challenge',
              number: 2,
              title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
              status: 'FAIL',
              detail: `resource_metadata value is not a valid allowed URL: "${parsedChallenge.resourceMetadata}"`,
              remediation: 'Set resource_metadata to an absolute HTTPS URL pointing to your /.well-known/oauth-protected-resource JSON document.',
              evidence: { status: res.status, resourceMetadata: parsedChallenge.resourceMetadata },
            }),
          );
        } else {
          resourceMetadataUrl = rmUrl.toString();
          const quoteNote = parsedChallenge.quoted ? '' : ' (note: quote the URL value per RFC 9728/6750)';
          checks.push(
            makeCheck({
              id: 'www-authenticate-challenge',
              number: 2,
              title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
              status: 'PASS',
              detail: `HTTP 401 with Bearer resource_metadata="${resourceMetadataUrl}"${quoteNote}`,
              evidence: { status: res.status, resourceMetadata: resourceMetadataUrl, quoted: parsedChallenge.quoted },
            }),
          );
        }
      }
    } else {
      checks.push(
        makeCheck({
          id: 'www-authenticate-challenge',
          number: 2,
          title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
          status: 'FAIL',
          detail: `Expected HTTP 401 challenge on unauthenticated POST ${cleanPathname}, got HTTP ${res.status}.`,
          remediation:
            res.status === 403
              ? 'Static API keys / 403 rejections break OAuth 2.1 auto-discovery. Return HTTP 401 with WWW-Authenticate: Bearer resource_metadata="..." instead.'
              : `Protect ${cleanPathname} with OAuth 2.1 and return HTTP 401 with WWW-Authenticate: Bearer resource_metadata="${canonicalUrlObj.origin}/.well-known/oauth-protected-resource${cleanPathname}", or pass --public-mcp if this server is intentionally unauthenticated.`,
          evidence: { status: res.status, wwwAuthenticate: wwwAuthHeader || null },
        }),
      );
    }
  } catch (err) {
    checks.push(
      makeCheck({
        id: 'www-authenticate-challenge',
        number: 2,
        title: '401 WWW-Authenticate: Bearer resource_metadata=... challenge header',
        status: 'FAIL',
        detail: `Request failed: ${describeError(err, token)}`,
        remediation: `Verify ${canonicalUrl} is reachable and responds to POST requests within ${timeoutMs}ms.`,
      }),
    );
  }

  // ---------------------------------------------------------------------------
  // Check 3: /.well-known/oauth-protected-resource JSON validity & resource match
  // ---------------------------------------------------------------------------
  let authorizationServers = [];
  if (publicMcp) {
    checks.push(
      makeCheck({
        id: 'protected-resource-metadata',
        number: 3,
        title: '/.well-known/oauth-protected-resource JSON validity & resource exact match',
        status: 'SKIP',
        detail: 'Public MCP mode (--public-mcp): Protected Resource Metadata not required.',
      }),
    );
  } else {
    const candidates = resourceMetadataUrl
      ? [resourceMetadataUrl]
      : buildProtectedResourceMetadataCandidates(canonicalUrlObj);
    let prmResult = null;
    let lastAttempt = null;

    for (const candidateUrl of candidates) {
      let candidateHost = extractRawAuthority(candidateUrl)?.host || candidateUrl;
      let candidateSsrfReason = null;
      if (!allowPrivate) {
        try {
          candidateHost = new URL(candidateUrl).hostname;
        } catch {
          // Keep extracted raw host for IPv6 zone-ID classification.
        }
        candidateSsrfReason = classifyBlockedSsrfHost(candidateUrl) || classifyBlockedSsrfHost(candidateHost);
      }
      if (candidateSsrfReason) {
        ssrfChecked = true;
        recordSsrfFinding({
          field: 'WWW-Authenticate.resource_metadata',
          url: candidateUrl,
          hostname: candidateHost || candidateUrl,
          reason: candidateSsrfReason,
          fetchSkipped: true,
        });
        lastAttempt = {
          url: candidateUrl,
          status: null,
          error: `Blocked outbound metadata fetch to SSRF target "${candidateHost}" (${candidateSsrfReason})`,
        };
        continue;
      }

      try {
        const res = await safeFetch(
          candidateUrl,
          { method: 'GET', headers: { accept: 'application/json' } },
          timeoutMs,
          { allowPrivate },
        );
        inspectRedirectLocation(candidateUrl, res, 'PRM.redirect.Location');
        const contentType = (res.headers.get('content-type') || '').toLowerCase();
        const bodyText = await res.text();
        lastAttempt = { url: candidateUrl, status: res.status, contentType, bodyText };
        if (res.status === 200) {
          prmResult = lastAttempt;
          break;
        }
      } catch (err) {
        lastAttempt = { url: candidateUrl, status: null, error: describeError(err, token) };
      }
    }

    if (!prmResult) {
      checks.push(
        makeCheck({
          id: 'protected-resource-metadata',
          number: 3,
          title: '/.well-known/oauth-protected-resource JSON validity & resource exact match',
          status: 'FAIL',
          detail: lastAttempt?.error
            ? `Failed to fetch ${lastAttempt.url}: ${lastAttempt.error}`
            : `No valid HTTP 200 metadata document found (tried: ${candidates.join(', ')}; last status: ${lastAttempt?.status ?? 'none'}).`,
          remediation: `Serve a JSON document with Content-Type: application/json at ${candidates[0]} containing exact "resource": "${canonicalUrl}" and non-empty "authorization_servers": ["https://auth.example.com"].`,
          evidence: { tried: candidates, lastStatus: lastAttempt?.status ?? null },
        }),
      );
    } else {
      let json = null;
      let parseErr = null;
      try {
        json = JSON.parse(prmResult.bodyText);
      } catch (err) {
        parseErr = err instanceof Error ? err.message : 'Invalid JSON';
      }

      const issues = [];
      if (!prmResult.contentType.includes('application/json')) {
        issues.push(`Content-Type should include application/json (got "${prmResult.contentType || 'none'}")`);
      }
      if (parseErr || !json || typeof json !== 'object' || Array.isArray(json)) {
        issues.push(`Body is not a valid JSON object (${parseErr || 'unexpected JSON type'})`);
      } else {
        if (typeof json.resource !== 'string' || !json.resource) {
          issues.push('Missing required "resource" string field');
        } else {
          if (!allowPrivate) {
            ssrfChecked = true;
            let resHost = extractRawAuthority(json.resource)?.host || json.resource;
            try {
              resHost = new URL(json.resource).hostname;
            } catch {
              // Keep raw host for IPv6 zone-ID classification; format check runs below.
            }
            const resSsrfReason = classifyBlockedSsrfHost(json.resource) || classifyBlockedSsrfHost(resHost);
            if (resSsrfReason) {
              recordSsrfFinding({
                field: 'PRM.resource',
                url: json.resource,
                hostname: resHost,
                reason: resSsrfReason,
                fetchSkipped: false,
              });
            }
          }
          if (json.resource !== canonicalUrl) {
            issues.push(`"resource" ("${json.resource}") does not exactly match canonical URI ("${canonicalUrl}")`);
          }
        }

        if (!Array.isArray(json.authorization_servers) || json.authorization_servers.length === 0) {
          issues.push('Missing or empty "authorization_servers" array');
        } else {
          const validServers = [];
          for (let srvIdx = 0; srvIdx < json.authorization_servers.length; srvIdx += 1) {
            const srv = json.authorization_servers[srvIdx];
            if (typeof srv !== 'string') {
              issues.push(`Invalid non-string authorization_servers entry: ${String(srv)}`);
              continue;
            }
            let u = null;
            try {
              u = new URL(srv);
            } catch {
              u = null;
            }
            if (!allowPrivate) {
              ssrfChecked = true;
              const srvHost = u ? u.hostname : (extractRawAuthority(srv)?.host || srv);
              const srvSsrfReason = classifyBlockedSsrfHost(srv) || classifyBlockedSsrfHost(srvHost);
              if (srvSsrfReason) {
                recordSsrfFinding({
                  field: `PRM.authorization_servers[${srvIdx}]`,
                  url: srv,
                  hostname: srvHost,
                  reason: srvSsrfReason,
                  fetchSkipped: true,
                });
              }
            }
            if (!u) {
              issues.push(`Invalid authorization_servers URL: "${srv}"`);
            } else if (!isAllowedScheme(u, allowHttpLocalhost)) {
              issues.push(`Authorization server "${srv}" must use HTTPS`);
            } else {
              validServers.push(srv);
            }
          }
          authorizationServers = validServers;
        }
      }

      checks.push(
        makeCheck({
          id: 'protected-resource-metadata',
          number: 3,
          title: '/.well-known/oauth-protected-resource JSON validity & resource exact match',
          status: issues.length === 0 ? 'PASS' : 'FAIL',
          detail:
            issues.length === 0
              ? `Valid RFC 9728 metadata at ${prmResult.url}; resource exact match; ${authorizationServers.length} authorization server(s).`
              : issues.join('; '),
          remediation: `Return valid application/json at ${prmResult.url} with "resource": "${canonicalUrl}" (exact match, no trailing slash) and "authorization_servers": ["https://auth.example.com"].`,
          evidence: {
            url: prmResult.url,
            resource: json?.resource ?? null,
            authorizationServers: json?.authorization_servers ?? null,
          },
        }),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Check 4: authorization_servers metadata code_challenge_methods_supported includes S256
  // ---------------------------------------------------------------------------
  if (publicMcp) {
    checks.push(
      makeCheck({
        id: 'authorization-server-pkce-s256',
        number: 4,
        title: 'authorization_servers metadata code_challenge_methods_supported includes S256',
        status: 'SKIP',
        detail: 'Public MCP mode (--public-mcp): Authorization Server PKCE check not required.',
      }),
    );
  } else if (authorizationServers.length === 0) {
    checks.push(
      makeCheck({
        id: 'authorization-server-pkce-s256',
        number: 4,
        title: 'authorization_servers metadata code_challenge_methods_supported includes S256',
        status: 'FAIL',
        detail: 'No valid authorization_servers discovered from Protected Resource Metadata.',
        remediation: 'Publish a valid "authorization_servers" array in /.well-known/oauth-protected-resource pointing to an OAuth 2.1 / RFC 8414 issuer that advertises "code_challenge_methods_supported": ["S256"].',
      }),
    );
  } else {
    const asIssues = [];
    const checkedServers = [];

    for (const issuer of authorizationServers) {
      const candidates = buildAuthServerMetadataCandidates(issuer);
      let found = null;
      let lastErr = null;
      let lastStatus = null;

      for (const candidateUrl of candidates) {
        let candidateHost = extractRawAuthority(candidateUrl)?.host || candidateUrl;
        let candidateSsrfReason = null;
        if (!allowPrivate) {
          try {
            candidateHost = new URL(candidateUrl).hostname;
          } catch {
            // Keep extracted raw host for IPv6 zone-ID classification.
          }
          candidateSsrfReason = classifyBlockedSsrfHost(candidateUrl) || classifyBlockedSsrfHost(candidateHost);
        }
        if (candidateSsrfReason) {
          ssrfChecked = true;
          lastErr = `Blocked outbound metadata fetch to SSRF target "${candidateHost}" (${candidateSsrfReason})`;
          continue;
        }

        try {
          const res = await safeFetch(
            candidateUrl,
            { method: 'GET', headers: { accept: 'application/json' } },
            timeoutMs,
            { allowPrivate },
          );
          inspectRedirectLocation(candidateUrl, res, 'AS.redirect.Location');
          lastStatus = res.status;
          const text = await res.text();
          if (res.status === 200) {
            try {
              const json = JSON.parse(text);
              found = { url: candidateUrl, json };
              break;
            } catch (err) {
              lastErr = `Invalid JSON at ${candidateUrl}: ${err instanceof Error ? err.message : 'parse error'}`;
            }
          }
        } catch (err) {
          lastErr = `Fetch error at ${candidateUrl}: ${describeError(err, token)}`;
        }
      }

      if (!found) {
        asIssues.push(`Issuer "${issuer}": no HTTP 200 AS metadata found (tried ${candidates.join(', ')}; last status: ${lastStatus ?? 'none'}${lastErr ? `; ${lastErr}` : ''})`);
        continue;
      }

      const meta = found.json;
      if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
        asIssues.push(`Issuer "${issuer}": metadata at ${found.url} is not a JSON object`);
        continue;
      }

      const methods = meta.code_challenge_methods_supported;
      const hasS256 = Array.isArray(methods) && methods.includes('S256');
      const hasAuthEndpoint = typeof meta.authorization_endpoint === 'string' && meta.authorization_endpoint.length > 0;
      const hasTokenEndpoint = typeof meta.token_endpoint === 'string' && meta.token_endpoint.length > 0;
      const normalizedIssuer = issuer.replace(/\/+$/, '');
      const normalizedMetaIssuer = typeof meta.issuer === 'string' ? meta.issuer.replace(/\/+$/, '') : '';
      const issuerMatch = normalizedMetaIssuer === normalizedIssuer;

      checkedServers.push({
        issuer,
        metadataUrl: found.url,
        codeChallengeMethodsSupported: methods ?? null,
        hasS256,
        issuerMatch,
      });

      if (!issuerMatch) {
        asIssues.push(`Issuer "${issuer}": metadata "issuer" mismatch (got "${meta.issuer ?? 'missing'}")`);
      }
      if (!hasAuthEndpoint) {
        asIssues.push(`Issuer "${issuer}": missing authorization_endpoint`);
      }
      if (!hasTokenEndpoint) {
        asIssues.push(`Issuer "${issuer}": missing token_endpoint`);
      }
      if (!hasS256) {
        asIssues.push(`Issuer "${issuer}": code_challenge_methods_supported missing "S256" (got ${JSON.stringify(methods ?? null)})`);
      }
    }

    checks.push(
      makeCheck({
        id: 'authorization-server-pkce-s256',
        number: 4,
        title: 'authorization_servers metadata code_challenge_methods_supported includes S256',
        status: asIssues.length === 0 ? 'PASS' : 'FAIL',
        detail:
          asIssues.length === 0
            ? `Verified ${checkedServers.length} authorization server(s); all advertise PKCE "S256" with authorization_endpoint & token_endpoint.`
            : asIssues.join('; '),
        remediation: 'Expose RFC 8414 metadata at /.well-known/oauth-authorization-server with matching "issuer", "authorization_endpoint", "token_endpoint", and "code_challenge_methods_supported": ["S256"]. Do not allow PKCE "plain" only.',
        evidence: { servers: checkedServers },
      }),
    );
  }

  // ---------------------------------------------------------------------------
  // Check 5: OPTIONS CORS preflight support
  // ---------------------------------------------------------------------------
  let optionsHeaders = null;
  try {
    const requestedHeaders = publicMcp
      ? 'content-type, mcp-protocol-version, mcp-session-id'
      : 'authorization, content-type, mcp-protocol-version, mcp-session-id';
    const res = await safeFetch(
      canonicalUrl,
      {
        method: 'OPTIONS',
        headers: {
          origin,
          'access-control-request-method': 'POST',
          'access-control-request-headers': requestedHeaders,
        },
      },
      timeoutMs,
      { allowPrivate },
    );
    inspectRedirectLocation(canonicalUrl, res, 'OPTIONS.redirect.Location');
    optionsHeaders = res.headers;
    await res.text().catch(() => {});

    const allowOrigin = res.headers.get('access-control-allow-origin');
    const allowMethods = parseHeaderList(res.headers.get('access-control-allow-methods'));
    const allowHeaders = parseHeaderList(res.headers.get('access-control-allow-headers'));

    const corsIssues = [];
    if (res.status < 200 || res.status >= 300) {
      corsIssues.push(`OPTIONS returned HTTP ${res.status} (expected 200 or 204)`);
    }
    if (!allowOrigin || !allowOrigin.trim()) {
      corsIssues.push('Missing Access-Control-Allow-Origin header');
    }
    if (!allowMethods.includes('post') && !allowMethods.includes('*')) {
      corsIssues.push(`Access-Control-Allow-Methods missing POST (got "${res.headers.get('access-control-allow-methods') || 'none'}")`);
    }
    const headersWildcard = allowHeaders.includes('*');
    if (!headersWildcard && !allowHeaders.includes('content-type')) {
      corsIssues.push(`Access-Control-Allow-Headers missing Content-Type (got "${res.headers.get('access-control-allow-headers') || 'none'}")`);
    }
    if (!publicMcp && !headersWildcard && !allowHeaders.includes('authorization')) {
      corsIssues.push(`Access-Control-Allow-Headers missing Authorization (got "${res.headers.get('access-control-allow-headers') || 'none'}")`);
    }

    checks.push(
      makeCheck({
        id: 'cors-preflight-options',
        number: 5,
        title: 'OPTIONS CORS preflight support',
        status: corsIssues.length === 0 ? 'PASS' : 'FAIL',
        detail:
          corsIssues.length === 0
            ? `OPTIONS returned HTTP ${res.status}; ACAO="${allowOrigin}", Methods="${res.headers.get('access-control-allow-methods')}".`
            : corsIssues.join('; '),
        remediation:
          'Handle OPTIONS requests with HTTP 204 and return Access-Control-Allow-Origin, Access-Control-Allow-Methods: POST, GET, DELETE, OPTIONS, and Access-Control-Allow-Headers: Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id.',
        evidence: {
          status: res.status,
          allowOrigin: allowOrigin || null,
          allowMethods: res.headers.get('access-control-allow-methods') || null,
          allowHeaders: res.headers.get('access-control-allow-headers') || null,
        },
      }),
    );
  } catch (err) {
    checks.push(
      makeCheck({
        id: 'cors-preflight-options',
        number: 5,
        title: 'OPTIONS CORS preflight support',
        status: 'FAIL',
        detail: `OPTIONS request failed: ${describeError(err, token)}`,
        remediation: 'Respond to HTTP OPTIONS preflight requests with 204 and CORS headers.',
      }),
    );
  }

  // ---------------------------------------------------------------------------
  // Check 7 (run before Check 6 so we can inspect POST Access-Control-Expose-Headers too)
  // ---------------------------------------------------------------------------
  let sessionId = null;
  let negotiatedProtocolVersion = DEFAULT_PROTOCOL_VERSION;
  let postInitHeaders = null;
  let canRunAuthenticatedRpc = Boolean(token) || publicMcp;
  let check7;
  let check8;
  let check9;

  if (!canRunAuthenticatedRpc && authGateActive) {
    check7 = makeCheck({
      id: 'jsonrpc-initialize',
      number: 7,
      title: 'POST /mcp JSON-RPC initialize response',
      status: 'SKIP',
      detail: 'Skipped authenticated initialize: server correctly enforced HTTP 401. Pass --token <bearer> or --public-mcp to test JSON-RPC lifecycle.',
    });
    check8 = makeCheck({
      id: 'tools-list-schema-annotations',
      number: 8,
      title: 'tools/list schema & annotations (readOnlyHint/destructiveHint)',
      status: 'SKIP',
      detail: 'Skipped authenticated tools/list: pass --token <bearer> or --public-mcp to inspect tool schemas and annotations.',
    });
    check9 = makeCheck({
      id: 'invalid-jsonrpc-32600',
      number: 9,
      title: 'Invalid JSON-RPC -32600 error handling',
      status: 'SKIP',
      detail: 'Skipped invalid JSON-RPC test: auth gate runs before JSON-RPC parsing. Pass --token <bearer> or --public-mcp to verify -32600 handling.',
    });
  } else {
    // Check 7: POST /mcp JSON-RPC initialize
    const authHeaders = token ? { authorization: `Bearer ${token}` } : {};
    let initSucceeded = false;

    try {
      const res = await safeFetch(
        canonicalUrl,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            ...authHeaders,
          },
          body: JSON.stringify(initializePayload),
        },
        timeoutMs,
        { allowPrivate },
      );
      inspectRedirectLocation(canonicalUrl, res, 'initialize.redirect.Location');
      postInitHeaders = res.headers;
      const sid = res.headers.get('mcp-session-id');
      if (sid && sid.trim()) sessionId = sid.trim();

      const parsed = await parseMcpResponseBody(res, 1);
      const msg = parsed.message;
      const issues = [];

      if (res.status !== 200) {
        issues.push(`Expected HTTP 200, got HTTP ${res.status}`);
      }
      if (parsed.kind === 'invalid' || parsed.kind === 'empty') {
        issues.push(parsed.error || 'Empty response body');
      } else if (!msg || typeof msg !== 'object') {
        issues.push('Response is not a JSON-RPC object');
      } else {
        if (msg.jsonrpc !== '2.0') issues.push(`Expected jsonrpc="2.0", got ${JSON.stringify(msg.jsonrpc)}`);
        if (msg.id !== 1) issues.push(`Expected id=1, got ${JSON.stringify(msg.id)}`);
        if (msg.error) {
          issues.push(`Server returned JSON-RPC error ${msg.error.code}: ${sanitize(String(msg.error.message || ''), token)}`);
        } else if (!msg.result || typeof msg.result !== 'object') {
          issues.push('Missing "result" object in initialize response');
        } else {
          if (typeof msg.result.protocolVersion !== 'string' || !msg.result.protocolVersion) {
            issues.push('Missing result.protocolVersion string');
          } else {
            negotiatedProtocolVersion = msg.result.protocolVersion;
          }
          if (!msg.result.capabilities || typeof msg.result.capabilities !== 'object' || Array.isArray(msg.result.capabilities)) {
            issues.push('Missing result.capabilities object');
          }
          if (!msg.result.serverInfo || typeof msg.result.serverInfo.name !== 'string' || !msg.result.serverInfo.name) {
            issues.push('Missing result.serverInfo.name string');
          }
        }
      }

      initSucceeded = issues.length === 0;
      check7 = makeCheck({
        id: 'jsonrpc-initialize',
        number: 7,
        title: 'POST /mcp JSON-RPC initialize response',
        status: initSucceeded ? 'PASS' : 'FAIL',
        detail: initSucceeded
          ? `Initialized via ${parsed.kind.toUpperCase()} (${msg.result.serverInfo.name} / protocol ${negotiatedProtocolVersion}${sessionId ? '; Mcp-Session-Id issued' : ''}).`
          : issues.join('; '),
        remediation:
          'Accept POST JSON-RPC 2.0 "initialize" requests (with Accept: application/json, text/event-stream) and return HTTP 200 with jsonrpc:"2.0", matching id, result.protocolVersion, result.capabilities, and result.serverInfo.name.',
        evidence: {
          status: res.status,
          transport: parsed.kind,
          protocolVersion: msg?.result?.protocolVersion ?? null,
          serverName: msg?.result?.serverInfo?.name ?? null,
          hasSessionId: Boolean(sessionId),
        },
      });
    } catch (err) {
      check7 = makeCheck({
        id: 'jsonrpc-initialize',
        number: 7,
        title: 'POST /mcp JSON-RPC initialize response',
        status: 'FAIL',
        detail: `Initialize request failed: ${describeError(err, token)}`,
        remediation: `Ensure POST ${canonicalUrl} accepts JSON-RPC initialize requests and responds within ${timeoutMs}ms.`,
      });
    }

    // Best-effort notifications/initialized per MCP lifecycle
    const sessionHeaders = {
      ...(sessionId ? { 'mcp-session-id': sessionId } : {}),
      'mcp-protocol-version': negotiatedProtocolVersion,
    };
    if (initSucceeded) {
      await safeFetch(
        canonicalUrl,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            ...authHeaders,
            ...sessionHeaders,
          },
          body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
        },
        timeoutMs,
        { allowPrivate },
      )
        .then((r) => r.text().catch(() => {}))
        .catch(() => {});
    }

    // Check 8: tools/list schema & annotations (readOnlyHint/destructiveHint)
    try {
      const res = await safeFetch(
        canonicalUrl,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            ...authHeaders,
            ...sessionHeaders,
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
        },
        timeoutMs,
        { allowPrivate },
      );
      inspectRedirectLocation(canonicalUrl, res, 'tools_list.redirect.Location');
      const parsed = await parseMcpResponseBody(res, 2);
      const msg = parsed.message;
      const issues = [];
      let toolCount = 0;

      if (res.status !== 200) {
        issues.push(`Expected HTTP 200, got HTTP ${res.status}`);
      } else if (parsed.kind === 'invalid' || parsed.kind === 'empty') {
        issues.push(parsed.error || 'Empty response body');
      } else if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
        issues.push('Response is not a valid JSON-RPC 2.0 object');
      } else if (msg.error) {
        issues.push(`Server returned JSON-RPC error ${msg.error.code}: ${sanitize(String(msg.error.message || ''), token)}`);
      } else if (!msg.result || !Array.isArray(msg.result.tools)) {
        issues.push('Missing result.tools array');
      } else {
        toolCount = msg.result.tools.length;
        for (let i = 0; i < msg.result.tools.length; i += 1) {
          const tool = msg.result.tools[i];
          const label = tool && typeof tool.name === 'string' && tool.name ? `"${tool.name}"` : `tools[${i}]`;
          if (!tool || typeof tool !== 'object') {
            issues.push(`${label}: not an object`);
            continue;
          }
          if (typeof tool.name !== 'string' || !tool.name.trim()) {
            issues.push(`${label}: missing non-empty string name`);
          }
          if (typeof tool.description !== 'string' || !tool.description.trim()) {
            issues.push(`${label}: missing non-empty string description`);
          }
          if (!tool.inputSchema || typeof tool.inputSchema !== 'object' || tool.inputSchema.type !== 'object') {
            issues.push(`${label}: inputSchema must be an object with type: "object"`);
          }
          const ann = tool.annotations;
          if (!ann || typeof ann !== 'object' || Array.isArray(ann)) {
            issues.push(`${label}: missing annotations object (readOnlyHint, destructiveHint)`);
          } else {
            if (typeof ann.readOnlyHint !== 'boolean') {
              issues.push(`${label}: missing boolean annotations.readOnlyHint`);
            }
            if (typeof ann.destructiveHint !== 'boolean') {
              issues.push(`${label}: missing boolean annotations.destructiveHint`);
            }
          }
        }
      }

      check8 = makeCheck({
        id: 'tools-list-schema-annotations',
        number: 8,
        title: 'tools/list schema & annotations (readOnlyHint/destructiveHint)',
        status: issues.length === 0 ? 'PASS' : 'FAIL',
        detail:
          issues.length === 0
            ? `Validated ${toolCount} tool(s); all define name, description, object inputSchema, readOnlyHint, and destructiveHint.`
            : issues.join('; '),
        remediation:
          'Return result.tools where every tool includes name, description, inputSchema: { type: "object", properties: ... }, and annotations: { readOnlyHint: boolean, destructiveHint: boolean } for directory review compliance.',
        evidence: { status: res.status, toolCount },
      });
    } catch (err) {
      check8 = makeCheck({
        id: 'tools-list-schema-annotations',
        number: 8,
        title: 'tools/list schema & annotations (readOnlyHint/destructiveHint)',
        status: 'FAIL',
        detail: `tools/list request failed: ${describeError(err, token)}`,
        remediation: 'Ensure POST tools/list returns valid JSON-RPC tool definitions with readOnlyHint and destructiveHint annotations.',
      });
    }

    // Check 9: Invalid JSON-RPC -32600 error handling
    try {
      const res = await safeFetch(
        canonicalUrl,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            ...authHeaders,
            ...sessionHeaders,
          },
          body: JSON.stringify({ foo: 'bar' }),
        },
        timeoutMs,
        { allowPrivate },
      );
      inspectRedirectLocation(canonicalUrl, res, 'invalid_rpc.redirect.Location');
      const parsed = await parseMcpResponseBody(res, null);
      const msg = parsed.message;
      const issues = [];

      if (res.status !== 400 && res.status !== 200) {
        issues.push(`Expected HTTP 400 (or 200) with JSON-RPC error, got HTTP ${res.status}`);
      }
      if (!msg || typeof msg !== 'object') {
        issues.push(parsed.error || 'Response body is not valid JSON-RPC error object');
      } else {
        if (msg.jsonrpc !== '2.0') {
          issues.push(`Expected jsonrpc="2.0", got ${JSON.stringify(msg.jsonrpc)}`);
        }
        if (!msg.error || typeof msg.error !== 'object') {
          issues.push('Missing "error" object for invalid JSON-RPC payload');
        } else {
          if (msg.error.code !== -32600) {
            issues.push(`Expected error.code=-32600 (Invalid Request), got ${JSON.stringify(msg.error.code)}`);
          }
          if (typeof msg.error.message !== 'string' || !msg.error.message.trim()) {
            issues.push('Missing string error.message');
          }
        }
      }

      check9 = makeCheck({
        id: 'invalid-jsonrpc-32600',
        number: 9,
        title: 'Invalid JSON-RPC -32600 error handling',
        status: issues.length === 0 ? 'PASS' : 'FAIL',
        detail:
          issues.length === 0
            ? `HTTP ${res.status} returned JSON-RPC -32600 ("${msg.error.message}").`
            : issues.join('; '),
        remediation:
          'When a POST body is valid JSON but not a valid JSON-RPC 2.0 Request object, return HTTP 400 with {"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid Request"},"id":null}.',
        evidence: { status: res.status, errorCode: msg?.error?.code ?? null },
      });
    } catch (err) {
      check9 = makeCheck({
        id: 'invalid-jsonrpc-32600',
        number: 9,
        title: 'Invalid JSON-RPC -32600 error handling',
        status: 'FAIL',
        detail: `Invalid JSON-RPC probe failed: ${describeError(err, token)}`,
        remediation: 'Handle malformed JSON-RPC objects gracefully by returning HTTP 400 and error code -32600.',
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Check 6: Access-Control-Expose-Headers includes Mcp-Session-Id
  // ---------------------------------------------------------------------------
  const optExposeRaw = optionsHeaders?.get('access-control-expose-headers') || null;
  const postExposeRaw =
    postInitHeaders?.get('access-control-expose-headers') ||
    unauthInitHeaders?.get('access-control-expose-headers') ||
    null;
  const optExpose = parseHeaderList(optExposeRaw);
  const postExpose = parseHeaderList(postExposeRaw);

  const exposedOnPost = postExpose.includes('mcp-session-id');
  const exposedOnOptions = optExpose.includes('mcp-session-id');

  if (exposedOnPost || exposedOnOptions) {
    const where =
      exposedOnPost && exposedOnOptions
        ? 'OPTIONS and POST'
        : exposedOnPost
          ? 'POST'
          : 'OPTIONS (tip: also include on POST responses for credentialed Fetch calls)';
    checks.push(
      makeCheck({
        id: 'cors-expose-mcp-session-id',
        number: 6,
        title: 'Access-Control-Expose-Headers includes Mcp-Session-Id',
        status: 'PASS',
        detail: `Mcp-Session-Id exposed on ${where}.`,
        evidence: { optionsExposeHeaders: optExposeRaw, postExposeHeaders: postExposeRaw },
      }),
    );
  } else {
    const usesWildcard = postExpose.includes('*') || optExpose.includes('*');
    checks.push(
      makeCheck({
        id: 'cors-expose-mcp-session-id',
        number: 6,
        title: 'Access-Control-Expose-Headers includes Mcp-Session-Id',
        status: 'FAIL',
        detail: usesWildcard
          ? 'Access-Control-Expose-Headers uses "*" instead of explicit "Mcp-Session-Id" (ignored on credentialed requests).'
          : `Mcp-Session-Id missing from Access-Control-Expose-Headers (OPTIONS: "${optExposeRaw || 'none'}", POST: "${postExposeRaw || 'none'}").`,
        remediation:
          'Add header "Access-Control-Expose-Headers: Mcp-Session-Id" explicitly on both OPTIONS and POST responses so browser-based MCP clients can read session IDs.',
        evidence: { optionsExposeHeaders: optExposeRaw, postExposeHeaders: postExposeRaw },
      }),
    );
  }

  // Push Checks 7, 8, 9 in canonical order.
  checks.push(check7, check8, check9);

  // ---------------------------------------------------------------------------
  // Check 10: Trailing-slash /mcp/ redirect/rejection safety
  // ---------------------------------------------------------------------------
  let trailingSlashStatus = null;
  let trailingSlashLocation = null;
  try {
    const res = await safeFetch(
      trailingSlashUrl,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(initializePayload),
        redirect: 'manual',
      },
      timeoutMs,
      { allowPrivate },
    );
    inspectRedirectLocation(trailingSlashUrl, res, 'trailing-slash.Location');
    await res.text().catch(() => {});

    const location = res.headers.get('location');
    trailingSlashStatus = res.status;
    trailingSlashLocation = location;
    if (res.status === 400 || res.status === 404 || res.status === 405 || res.status === 421) {
      checks.push(
        makeCheck({
          id: 'trailing-slash-safety',
          number: 10,
          title: 'Trailing-slash /mcp/ redirect/rejection safety',
          status: 'PASS',
          detail: `Trailing-slash POST ${canonicalUrlObj.pathname}/ explicitly rejected with HTTP ${res.status}.`,
          evidence: { status: res.status, location: location || null },
        }),
      );
    } else if (res.status === 308) {
      let resolvedTarget = null;
      try {
        resolvedTarget = location ? new URL(location, trailingSlashUrl).toString() : null;
      } catch {
        resolvedTarget = null;
      }
      if (resolvedTarget === canonicalUrl) {
        checks.push(
          makeCheck({
            id: 'trailing-slash-safety',
            number: 10,
            title: 'Trailing-slash /mcp/ redirect/rejection safety',
            status: 'PASS',
            detail: `Trailing-slash POST returned safe HTTP 308 Permanent Redirect to exact canonical URI (${canonicalUrl}).`,
            evidence: { status: res.status, location: resolvedTarget },
          }),
        );
      } else {
        checks.push(
          makeCheck({
            id: 'trailing-slash-safety',
            number: 10,
            title: 'Trailing-slash /mcp/ redirect/rejection safety',
            status: 'FAIL',
            detail: `HTTP 308 redirect Location ("${location || 'missing'}") does not match canonical URI ("${canonicalUrl}").`,
            remediation: `Redirect trailing-slash requests with HTTP 308 to the exact same-origin canonical URI "${canonicalUrl}", or reject them with HTTP 404.`,
            evidence: { status: res.status, location: location || null },
          }),
        );
      }
    } else if (res.status === 301 || res.status === 302 || res.status === 303 || res.status === 307) {
      checks.push(
        makeCheck({
          id: 'trailing-slash-safety',
          number: 10,
          title: 'Trailing-slash /mcp/ redirect/rejection safety',
          status: 'FAIL',
          detail: `Unsafe HTTP ${res.status} redirect on POST ${canonicalUrlObj.pathname}/ (Location: "${location || 'none'}"). ${res.status === 307 ? 'Temporary 307 redirect is ambiguous for canonical resource identity.' : 'Clients may downgrade POST to GET or strip Authorization headers.'}`,
          remediation: `Replace HTTP ${res.status} with HTTP 404 (preferred) or HTTP 308 Permanent Redirect to exact same-origin "${canonicalUrl}".`,
          evidence: { status: res.status, location: location || null },
        }),
      );
    } else if (res.status >= 200 && res.status < 300) {
      checks.push(
        makeCheck({
          id: 'trailing-slash-safety',
          number: 10,
          title: 'Trailing-slash /mcp/ redirect/rejection safety',
          status: 'FAIL',
          detail: `Trailing-slash POST ${canonicalUrlObj.pathname}/ returned HTTP ${res.status}, serving a duplicate non-canonical endpoint.`,
          remediation: `Reject trailing-slash "${canonicalUrlObj.pathname}/" with HTTP 404 (or HTTP 308 to "${canonicalUrl}") so RFC 9728 exact resource matching stays unambiguous.`,
          evidence: { status: res.status },
        }),
      );
    } else {
      checks.push(
        makeCheck({
          id: 'trailing-slash-safety',
          number: 10,
          title: 'Trailing-slash /mcp/ redirect/rejection safety',
          status: 'FAIL',
          detail: `Unexpected HTTP ${res.status} on trailing-slash POST ${canonicalUrlObj.pathname}/ (expected 404/400/405/421 or 308 to canonical URI).`,
          remediation: `Handle trailing-slash "${canonicalUrlObj.pathname}/" before auth middleware by returning HTTP 404 or HTTP 308 Permanent Redirect to "${canonicalUrl}".`,
          evidence: { status: res.status, location: location || null },
        }),
      );
    }
  } catch (err) {
    checks.push(
      makeCheck({
        id: 'trailing-slash-safety',
        number: 10,
        title: 'Trailing-slash /mcp/ redirect/rejection safety',
        status: 'FAIL',
        detail: `Trailing-slash request failed: ${describeError(err, token)}`,
        remediation: `Ensure ${trailingSlashUrl} cleanly returns HTTP 404 or HTTP 308 to ${canonicalUrl}.`,
      }),
    );
  }

  // ---------------------------------------------------------------------------
  // Additive Advisory Checks (do not alter canonical 10-check scoring)
  // ---------------------------------------------------------------------------
  const httpsDowngradeCheck = evaluateHttpsDowngradeRedirect({
    targetProtocol: parsedUrl.protocol,
    status: trailingSlashStatus,
    location: trailingSlashLocation,
    trailingSlashUrl,
    canonicalUrl,
    trailingPath: `${canonicalUrlObj.pathname}/`,
  });

  let originProbeStatus = null;
  let originProbeError = null;
  if (ALLOWED_NO_ORIGIN_STATUSES.has(unauthInitStatus)) {
    try {
      const originRes = await safeFetch(
        canonicalUrl,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            origin,
          },
          body: JSON.stringify(initializePayload),
        },
        timeoutMs,
        { allowPrivate },
      );
      inspectRedirectLocation(canonicalUrl, originRes, 'origin_probe.redirect.Location');
      originProbeStatus = originRes.status;
      await originRes.text().catch(() => {});
    } catch (err) {
      originProbeError = describeError(err, token);
    }
  }

  const browserOriginCheck = evaluateBrowserOriginBlocked({
    origin,
    noOriginStatus: unauthInitStatus,
    originStatus: originProbeStatus,
    originError: originProbeError,
  });

  const ssrfMetadataCheck = evaluateSsrfMetadataTarget({
    findings: ssrfFindings,
    checked: !publicMcp && !allowPrivate && ssrfChecked,
    skippedReason: allowPrivate
      ? 'Outbound SSRF egress guard disabled via --allow-private.'
      : publicMcp
        ? 'Public MCP mode (--public-mcp): no OAuth metadata or discovery URLs inspected.'
        : 'No OAuth metadata or discovery URLs returned to inspect.',
  });

  const advisoryChecks = [httpsDowngradeCheck, browserOriginCheck, ssrfMetadataCheck];

  checks.sort((a, b) => a.number - b.number);

  return buildReport({
    targetUrl: sanitize(String(targetUrl), token),
    canonicalUrl,
    publicMcp,
    hasToken: Boolean(token),
    startedAt,
    checks,
    advisoryChecks,
  });
}

/**
 * Compute summary totals and wrap checks into the final report object.
 */
function buildReport({ targetUrl, canonicalUrl, publicMcp, hasToken, startedAt, checks, advisoryChecks = [] }) {
  const passed = checks.filter((c) => c.status === 'PASS').length;
  const failed = checks.filter((c) => c.status === 'FAIL').length;
  const skipped = checks.filter((c) => c.status === 'SKIP').length;
  const applicable = passed + failed;
  const total = checks.length;
  const allPassed = failed === 0;
  const score = `${passed}/${applicable}`;
  const warnings = advisoryChecks.filter((c) => c.status === 'FAIL');

  return {
    tool: 'mcp-rfc9728-probe',
    version: VERSION,
    timestamp: startedAt,
    target: targetUrl,
    canonicalUrl,
    mode: publicMcp ? 'public' : hasToken ? 'oauth+token' : 'oauth',
    summary: {
      passed,
      failed,
      skipped,
      applicable,
      total,
      score,
      allPassed,
    },
    checks,
    advisoryChecks,
    warnings,
  };
}

/**
 * Render report as concise terminal text.
 * @param {object} report
 * @returns {string}
 */
export function formatTextReport(report) {
  const lines = [];
  const badge = report.summary.allPassed ? 'PASS' : 'FAIL';
  lines.push(`mcp-rfc9728-probe v${report.version}`);
  lines.push(`Target: ${report.target} (mode: ${report.mode})`);
  lines.push('');

  for (const check of report.checks) {
    const num = String(check.number).padStart(2, ' ');
    const status = check.status.padEnd(4, ' ');
    lines.push(`[${status}] ${num}. ${check.title}`);
    lines.push(`          ${check.detail}`);
    if (check.remediation) {
      lines.push(`          FIX: ${check.remediation}`);
    }
  }

  const warnings = Array.isArray(report.warnings) ? report.warnings : [];
  if (warnings.length > 0) {
    lines.push('');
    lines.push('Advisory Warnings:');
    for (const warn of warnings) {
      lines.push(`[FAIL] [WARN] ${warn.id}: ${warn.title}`);
      lines.push(`          ${warn.detail}`);
      if (warn.remediation) {
        lines.push(`          FIX: ${warn.remediation}`);
      }
    }
  }

  lines.push('');
  lines.push(
    `Result: ${badge} (${report.summary.passed}/${report.summary.applicable} applicable checks passed, ${report.summary.failed} failed, ${report.summary.skipped} skipped)`,
  );
  return lines.join('\n');
}

/**
 * Escape pipe characters and newlines for Markdown table cells.
 * @param {string} value
 * @returns {string}
 */
function mdCell(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

/**
 * Supported stacks for --fix-snippet middleware generation.
 */
export const FIX_SNIPPET_STACKS = Object.freeze(['express', 'cloudflare', 'fastapi']);

const TOP_FAILURE_IDS = new Set([
  'cors-expose-mcp-session-id',
  'cors-preflight-options',
  'trailing-slash-safety',
  'protected-resource-metadata',
]);

/**
 * Render a GitHub-ready shields.io compliance badge for Markdown reports.
 * @param {object} report
 * @returns {string}
 */
export function formatComplianceBadge(report) {
  const status = report.summary.allPassed ? 'PASS' : 'FAIL';
  const color = report.summary.allPassed ? 'brightgreen' : 'red';
  const encodedScore = encodeURIComponent(`${report.summary.passed}/${report.summary.applicable} ${status}`);
  return `![MCP RFC 9728 Compliance](https://img.shields.io/badge/MCP%20RFC%209728-${encodedScore}-${color})`;
}

/**
 * Render report as GitHub-flavored Markdown (ideal for $GITHUB_STEP_SUMMARY and PR comments).
 * @param {object} report
 * @returns {string}
 */
export function formatMarkdownReport(report) {
  const icon = report.summary.allPassed ? 'PASS' : 'FAIL';
  const lines = [];
  lines.push(`## MCP RFC 9728 Compliance Report — ${icon} (${report.summary.score})`);
  lines.push('');
  lines.push(formatComplianceBadge(report));
  lines.push('');
  lines.push(`- **Target:** \`${report.target}\``);
  lines.push(`- **Mode:** \`${report.mode}\``);
  lines.push(`- **Passed:** ${report.summary.passed} | **Failed:** ${report.summary.failed} | **Skipped:** ${report.summary.skipped}`);
  lines.push('');
  lines.push('| # | Status | Check | Details |');
  lines.push('|---:|:------:|-------|---------|');

  for (const check of report.checks) {
    const statusTag = check.status === 'PASS' ? '`PASS`' : check.status === 'FAIL' ? '`FAIL`' : '`SKIP`';
    lines.push(`| ${check.number} | ${statusTag} | ${mdCell(check.title)} | ${mdCell(check.detail)} |`);
  }

  const failures = report.checks.filter((c) => c.status === 'FAIL' && c.remediation);
  if (failures.length > 0) {
    lines.push('');
    lines.push('### Remediation Hints');
    lines.push('');
    for (const check of failures) {
      lines.push(`- **${check.number}. ${check.title}:** ${check.remediation}`);
    }
    if (failures.some((c) => TOP_FAILURE_IDS.has(c.id))) {
      lines.push('');
      lines.push(
        '> **Quick middleware fix:** Run `mcp-rfc9728-probe --fix-snippet express|cloudflare|fastapi` or use the interactive [CORS / HTTP 308 / RFC 9728 Middleware Generator](https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/).',
      );
    }
  }

  const warnings = Array.isArray(report.warnings) ? report.warnings : [];
  if (warnings.length > 0) {
    lines.push('');
    lines.push('### Advisory Warnings');
    lines.push('');
    for (const warn of warnings) {
      lines.push(`- \`FAIL\` **\`${warn.id}\` — ${warn.title}:** ${warn.detail}`);
      if (warn.remediation) {
        lines.push(`  - **Fix:** ${warn.remediation}`);
      }
    }
  }

  lines.push('');
  lines.push(
    `_Generated by [mcp-rfc9728-probe](https://github.com/yibai2175-ai/mcp-rfc9728-probe) v${report.version} — Free online linter: [actionbridge-mcp](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app) | [RFC 9728 Generator](https://yibai2175-ai.github.io/tools/rfc9728-generator/) | [Middleware Generator](https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/)_`,
  );
  return lines.join('\n');
}

/**
 * Derive canonical origin, resource path, and metadata paths from a target URL.
 * Falls back to placeholder values when no URL is supplied.
 */
function resolveSnippetEndpoints(targetUrl, authServer) {
  const defaultOrigin = 'https://mcp.example.com';
  const defaultPath = '/mcp';
  const cleanAuthServer = (authServer || 'https://auth.example.com').replace(/\/+$/, '');

  if (!targetUrl) {
    const canonicalUrl = `${defaultOrigin}${defaultPath}`;
    return {
      origin: defaultOrigin,
      resourcePath: defaultPath,
      canonicalUrl,
      prmPath: `/.well-known/oauth-protected-resource${defaultPath}`,
      authServer: cleanAuthServer,
    };
  }

  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error(`Invalid target URL for --fix-snippet: "${targetUrl}"`);
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, '') || defaultPath;
  const canonicalUrl = `${parsed.origin}${cleanPath}`;
  const prmPath = `/.well-known/oauth-protected-resource${cleanPath === '/' ? '' : cleanPath}`;
  return {
    origin: parsed.origin,
    resourcePath: cleanPath,
    canonicalUrl,
    prmPath,
    authServer: cleanAuthServer,
  };
}

/**
 * Generate copy-paste middleware fixing the top 4 measured Streamable HTTP MCP failures:
 * - cors-expose-mcp-session-id (85.0% missing in 40-server 2026 benchmark)
 * - cors-preflight-options (57.5% failing)
 * - trailing-slash-safety (55.0% failing)
 * - protected-resource-metadata (17.9% failing across OAuth servers)
 *
 * @param {'express' | 'cloudflare' | 'fastapi'} stack
 * @param {{ targetUrl?: string | null, authServer?: string, origin?: string }} [options]
 * @returns {string}
 */
export function generateFixSnippet(stack, options = {}) {
  const normalizedStack = String(stack || '').trim().toLowerCase();
  if (!FIX_SNIPPET_STACKS.includes(normalizedStack)) {
    throw new Error(
      `Unsupported --fix-snippet stack "${stack}". Expected one of: ${FIX_SNIPPET_STACKS.join(', ')}.`,
    );
  }

  const ep = resolveSnippetEndpoints(options.targetUrl, options.authServer);
  const defaultAllowOrigin = options.origin || DEFAULT_ORIGIN;
  const trailingPath = `${ep.resourcePath}/`;

  if (normalizedStack === 'express') {
    return `// mcp-rfc9728-probe --fix-snippet express
// Fixes the top 4 measured Streamable HTTP MCP failures:
//   1. cors-expose-mcp-session-id  (85.0% failing)
//   2. cors-preflight-options      (57.5% failing)
//   3. trailing-slash-safety       (55.0% failing)
//   4. protected-resource-metadata (17.9% failing)
// Interactive generator: https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/

const CANONICAL_RESOURCE = ${JSON.stringify(ep.canonicalUrl)};
const RESOURCE_PATH = ${JSON.stringify(ep.resourcePath)};
const PRM_PATH = ${JSON.stringify(ep.prmPath)};
const AUTH_SERVERS = [${JSON.stringify(ep.authServer)}];
const ALLOWED_ORIGINS = new Set([
  ${JSON.stringify(defaultAllowOrigin)},
  'https://chatgpt.com',
]);

const PROTECTED_RESOURCE_METADATA = {
  resource: CANONICAL_RESOURCE,
  authorization_servers: AUTH_SERVERS,
  bearer_methods_supported: ['header'],
  scopes_supported: ['mcp:read', 'mcp:write'],
};

function applyMcpCorsHeaders(req, res) {
  const reqOrigin = req.headers.origin;
  if (reqOrigin && ALLOWED_ORIGINS.has(reqOrigin)) {
    res.setHeader('Access-Control-Allow-Origin', reqOrigin);
    res.setHeader('Vary', 'Origin');
  } else {
    res.setHeader('Access-Control-Allow-Origin', ${JSON.stringify(defaultAllowOrigin)});
  }
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, DELETE, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
  );
  // Explicit header required for browser clients (wildcard "*" fails credentialed requests).
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
  res.setHeader('Access-Control-Max-Age', '86400');
}

// Register BEFORE auth middleware so OPTIONS, /mcp/, and /.well-known/* always succeed.
export function registerMcpComplianceMiddleware(app) {
  // Fix: trailing-slash-safety (HTTP 308 preserves POST method & Authorization header)
  app.use((req, res, next) => {
    if (req.path === ${JSON.stringify(trailingPath)}) {
      res.setHeader('Location', CANONICAL_RESOURCE);
      return res.status(308).end();
    }
    return next();
  });

  // Fix: cors-preflight-options + cors-expose-mcp-session-id
  app.use((req, res, next) => {
    if (req.path === RESOURCE_PATH || req.path.startsWith('/.well-known/oauth-protected-resource')) {
      applyMcpCorsHeaders(req, res);
      if (req.method === 'OPTIONS') {
        return res.status(204).end();
      }
    }
    return next();
  });

  // Fix: protected-resource-metadata (RFC 9728 Section 3.1 path-inserted + root fallback)
  app.get([PRM_PATH, '/.well-known/oauth-protected-resource'], (_req, res) => {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.status(200).json(PROTECTED_RESOURCE_METADATA);
  });
}

// Helper: use in your auth middleware when Bearer token is missing or invalid.
export function sendMcpUnauthorized(req, res) {
  applyMcpCorsHeaders(req, res);
  res.setHeader(
    'WWW-Authenticate',
    \`Bearer resource_metadata="\${new URL(PRM_PATH, CANONICAL_RESOURCE).toString()}"\`,
  );
  return res.status(401).json({ error: 'unauthorized' });
}
`;
  }

  if (normalizedStack === 'cloudflare') {
    return `// mcp-rfc9728-probe --fix-snippet cloudflare
// Fixes the top 4 measured Streamable HTTP MCP failures:
//   1. cors-expose-mcp-session-id  (85.0% failing)
//   2. cors-preflight-options      (57.5% failing)
//   3. trailing-slash-safety       (55.0% failing)
//   4. protected-resource-metadata (17.9% failing)
// Interactive generator: https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/

const CANONICAL_RESOURCE = ${JSON.stringify(ep.canonicalUrl)};
const RESOURCE_PATH = ${JSON.stringify(ep.resourcePath)};
const PRM_PATH = ${JSON.stringify(ep.prmPath)};
const PRM_URL = ${JSON.stringify(`${ep.origin}${ep.prmPath}`)};
const AUTH_SERVERS = [${JSON.stringify(ep.authServer)}];
const ALLOWED_ORIGINS = new Set([
  ${JSON.stringify(defaultAllowOrigin)},
  'https://chatgpt.com',
]);

function buildMcpCorsHeaders(request) {
  const reqOrigin = request.headers.get('origin');
  const headers = new Headers({
    'Access-Control-Allow-Origin': reqOrigin && ALLOWED_ORIGINS.has(reqOrigin)
      ? reqOrigin
      : ${JSON.stringify(defaultAllowOrigin)},
    'Access-Control-Allow-Methods': 'POST, GET, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
    // Explicit header required for browser clients (wildcard "*" fails credentialed requests).
    'Access-Control-Expose-Headers': 'Mcp-Session-Id',
    'Access-Control-Max-Age': '86400',
  });
  if (reqOrigin && ALLOWED_ORIGINS.has(reqOrigin)) {
    headers.set('Vary', 'Origin');
  }
  return headers;
}

function withCors(response, request) {
  const nextHeaders = new Headers(response.headers);
  for (const [key, value] of buildMcpCorsHeaders(request).entries()) {
    nextHeaders.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: nextHeaders,
  });
}

export function mcpUnauthorizedResponse(request) {
  const headers = buildMcpCorsHeaders(request);
  headers.set('Content-Type', 'application/json');
  headers.set('WWW-Authenticate', \`Bearer resource_metadata="\${PRM_URL}"\`);
  return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401, headers });
}

export function wrapMcpHandler(handler) {
  return async function fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Fix: trailing-slash-safety (HTTP 308 preserves POST method & Authorization header)
    if (url.pathname === ${JSON.stringify(trailingPath)}) {
      return new Response(null, {
        status: 308,
        headers: { Location: CANONICAL_RESOURCE },
      });
    }

    // Fix: cors-preflight-options + cors-expose-mcp-session-id
    if (request.method === 'OPTIONS' && (
      url.pathname === RESOURCE_PATH ||
      url.pathname.startsWith('/.well-known/oauth-protected-resource')
    )) {
      return new Response(null, { status: 204, headers: buildMcpCorsHeaders(request) });
    }

    // Fix: protected-resource-metadata (RFC 9728 Section 3.1 path-inserted + root fallback)
    if (request.method === 'GET' && (
      url.pathname === PRM_PATH ||
      url.pathname === '/.well-known/oauth-protected-resource'
    )) {
      const headers = buildMcpCorsHeaders(request);
      headers.set('Content-Type', 'application/json');
      headers.set('Cache-Control', 'public, max-age=300');
      return new Response(
        JSON.stringify({
          resource: CANONICAL_RESOURCE,
          authorization_servers: AUTH_SERVERS,
          bearer_methods_supported: ['header'],
          scopes_supported: ['mcp:read', 'mcp:write'],
        }),
        { status: 200, headers },
      );
    }

    const response = await handler(request, env, ctx);
    return url.pathname === RESOURCE_PATH ? withCors(response, request) : response;
  };
}
`;
  }

  return `# mcp-rfc9728-probe --fix-snippet fastapi
# Fixes the top 4 measured Streamable HTTP MCP failures:
#   1. cors-expose-mcp-session-id  (85.0% failing)
#   2. cors-preflight-options      (57.5% failing)
#   3. trailing-slash-safety       (55.0% failing)
#   4. protected-resource-metadata (17.9% failing)
# Interactive generator: https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

CANONICAL_RESOURCE = ${JSON.stringify(ep.canonicalUrl)}
RESOURCE_PATH = ${JSON.stringify(ep.resourcePath)}
TRAILING_PATH = ${JSON.stringify(trailingPath)}
PRM_PATH = ${JSON.stringify(ep.prmPath)}
PRM_URL = ${JSON.stringify(`${ep.origin}${ep.prmPath}`)}
AUTH_SERVERS = [${JSON.stringify(ep.authServer)}]
ALLOWED_ORIGINS = {${JSON.stringify(defaultAllowOrigin)}, "https://chatgpt.com"}


def apply_mcp_cors_headers(request: Request, headers: dict[str, str]) -> dict[str, str]:
    req_origin = request.headers.get("origin")
    if req_origin and req_origin in ALLOWED_ORIGINS:
        headers["Access-Control-Allow-Origin"] = req_origin
        headers["Vary"] = "Origin"
    else:
        headers["Access-Control-Allow-Origin"] = ${JSON.stringify(defaultAllowOrigin)}
    headers["Access-Control-Allow-Methods"] = "POST, GET, DELETE, OPTIONS"
    headers["Access-Control-Allow-Headers"] = (
        "Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id"
    )
    # Explicit header required for browser clients (wildcard "*" fails credentialed requests).
    headers["Access-Control-Expose-Headers"] = "Mcp-Session-Id"
    headers["Access-Control-Max-Age"] = "86400"
    return headers


def register_mcp_compliance_middleware(app: FastAPI) -> None:
    # Set redirect_slashes=False on FastAPI(redirect_slashes=False) so our 308 runs first.
    @app.middleware("http")
    async def mcp_compliance_middleware(request: Request, call_next):
        path = request.url.path

        # Fix: trailing-slash-safety (HTTP 308 preserves POST method & Authorization header)
        if path == TRAILING_PATH:
            return Response(status_code=308, headers={"Location": CANONICAL_RESOURCE})

        is_mcp_route = path == RESOURCE_PATH or path.startswith(
            "/.well-known/oauth-protected-resource"
        )

        # Fix: cors-preflight-options
        if is_mcp_route and request.method == "OPTIONS":
            return Response(status_code=204, headers=apply_mcp_cors_headers(request, {}))

        response = await call_next(request)

        # Fix: cors-expose-mcp-session-id
        if is_mcp_route:
            cors_headers = apply_mcp_cors_headers(request, {})
            for key, value in cors_headers.items():
                response.headers[key] = value
        return response

    # Fix: protected-resource-metadata (RFC 9728 Section 3.1 path-inserted + root fallback)
    metadata = {
        "resource": CANONICAL_RESOURCE,
        "authorization_servers": AUTH_SERVERS,
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:read", "mcp:write"],
    }

    @app.get(PRM_PATH, include_in_schema=False)
    @app.get("/.well-known/oauth-protected-resource", include_in_schema=False)
    async def protected_resource_metadata():
        return JSONResponse(
            content=metadata,
            status_code=200,
            headers={"Cache-Control": "public, max-age=300"},
        )


def mcp_unauthorized_response(request: Request) -> JSONResponse:
    headers = apply_mcp_cors_headers(request, {})
    headers["WWW-Authenticate"] = f'Bearer resource_metadata="{PRM_URL}"'
    return JSONResponse(content={"error": "unauthorized"}, status_code=401, headers=headers)
`;
}

