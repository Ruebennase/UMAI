/**
 * UMAI 0.2 — Reusable Same-Origin HTTP(S) Byte-Stream Relay Adapter (js/umai-spool.js)
 * Zero-dependency browser/Node adapter connecting UmaiRelay to the same-origin
 * /relay/* routes exposed by pkg/umaispool.Handler (no WebSocket requirement).
 */
(function (root, factory) {
  const exportsObj = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = exportsObj;
  }
  root.UMAI = root.UMAI || {};
  root.UMAI.createHttpRelayAdapter = exportsObj.createHttpRelayAdapter;
  root.UMAI.validateMediaType = exportsObj.validateMediaType;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_MEDIA_TYPE_LENGTH = 127;
  const MEDIA_TOKEN_RE = /^[a-z0-9][a-z0-9!#$&\-\^_.+]*$/;

  function validateMediaType(raw) {
    if (raw === undefined || raw === null) {
      return '';
    }
    if (typeof raw !== 'string') {
      throw new Error('Invalid media_type: expected string');
    }
    const trimmed = raw.trim();
    if (trimmed === '') {
      return '';
    }
    if (trimmed.length > MAX_MEDIA_TYPE_LENGTH) {
      throw new Error('Invalid media_type: exceeds 127 characters');
    }
    for (let i = 0; i < trimmed.length; i++) {
      const code = trimmed.charCodeAt(i);
      if (code <= 32 || code > 126) {
        throw new Error('Invalid media_type: contains control, space, or non-ASCII characters');
      }
    }
    const normalized = trimmed.toLowerCase();
    const slashIdx = normalized.indexOf('/');
    if (slashIdx <= 0 || slashIdx === normalized.length - 1 || normalized.indexOf('/', slashIdx + 1) !== -1) {
      throw new Error('Invalid media_type: expected lowercase type/subtype without parameters');
    }
    const typePart = normalized.slice(0, slashIdx);
    const subPart = normalized.slice(slashIdx + 1);
    if (!MEDIA_TOKEN_RE.test(typePart) || !MEDIA_TOKEN_RE.test(subPart)) {
      throw new Error('Invalid media_type: invalid RFC 6838 token characters');
    }
    return normalized;
  }

  function stripTrailingSlashes(str) {
    let end = str.length;
    while (end > 1 && str.charCodeAt(end - 1) === 47) {
      end--;
    }
    return str.slice(0, end);
  }

  function validateSameOriginBaseUrl(rawBase, allowedOriginOverride) {
    const candidate = (typeof rawBase === 'string' && rawBase.trim() !== '') ? rawBase.trim() : '/api';
    if (candidate.startsWith('//') || candidate.includes('\\')) {
      throw new Error('Invalid baseUrl: protocol-relative or backslash paths are forbidden');
    }
    if (candidate.startsWith('/')) {
      if (candidate.includes('..')) {
        throw new Error('Invalid baseUrl: path traversal segments are forbidden');
      }
      return stripTrailingSlashes(candidate);
    }
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch (_) {
      throw new Error('Invalid baseUrl: must be a root-relative path ("/api") or same-origin HTTP(S) URL');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Invalid baseUrl scheme');
    }
    if (parsed.pathname.includes('..')) {
      throw new Error('Invalid baseUrl: path traversal segments are forbidden');
    }
    const currentOrigin = allowedOriginOverride ||
      (typeof location !== 'undefined' && location && typeof location.origin === 'string' && location.origin !== 'null'
        ? location.origin
        : null);
    if (currentOrigin && parsed.origin !== currentOrigin) {
      throw new Error('Cross-origin baseUrl (' + parsed.origin + ') rejected; relay must target own origin (' + currentOrigin + ')');
    }
    return stripTrailingSlashes(parsed.origin + parsed.pathname);
  }

  function invokeHookSafely(hook, args) {
    if (typeof hook !== 'function') return Promise.resolve();
    try {
      return Promise.resolve(hook.apply(null, args)).catch(function () {});
    } catch (_) {
      return Promise.resolve();
    }
  }

  function createHttpRelayAdapter(options) {
    const opts = options || {};
    const baseUrl = validateSameOriginBaseUrl(opts.baseUrl, opts.expectedOrigin);

    const fetchFn = typeof opts.fetchImpl === 'function'
      ? opts.fetchImpl
      : (typeof fetch === 'function' ? fetch.bind(globalThis) : null);
    if (!fetchFn) {
      throw new Error('UMAI createHttpRelayAdapter requires global fetch or options.fetchImpl');
    }

    const credentials = opts.credentials !== undefined ? opts.credentials : 'include';
    const csrfHeaderName = opts.csrfHeaderName !== undefined ? opts.csrfHeaderName : 'X-UMAI-CSRF';
    const csrfHeaderValue = opts.csrfHeaderValue !== undefined ? opts.csrfHeaderValue : '1';

    function buildHeaders(extra, isMutating) {
      const merged = {};
      const custom = typeof opts.headers === 'function' ? opts.headers() : opts.headers;
      if (custom && typeof custom === 'object') {
        for (const k of Object.keys(custom)) {
          if (custom[k] !== undefined && custom[k] !== null) {
            merged[k] = String(custom[k]);
          }
        }
      }
      if (isMutating && csrfHeaderName) {
        merged[csrfHeaderName] = String(csrfHeaderValue);
      }
      if (extra && typeof extra === 'object') {
        for (const k of Object.keys(extra)) {
          merged[k] = extra[k];
        }
      }
      return merged;
    }

    async function request(path, init, isMutating) {
      const reqInit = Object.assign({}, init || {});
      reqInit.credentials = credentials;
      reqInit.redirect = 'error';
      reqInit.cache = 'no-store';
      reqInit.headers = buildHeaders(reqInit.headers, Boolean(isMutating));
      const res = await fetchFn(baseUrl + path, reqInit);
      if (res && (res.redirected === true || (res.status >= 300 && res.status < 400))) {
        throw new Error('Unexpected HTTP redirect on relay endpoint');
      }
      if (res.status === 401) {
        await invokeHookSafely(opts.onUnauthorized, [res]);
        const err = new Error('Unauthorized (401)');
        err.status = 401;
        throw err;
      }
      return res;
    }

    return {
      async openPath(params) {
        const p = params || {};
        const role = p.role === 'embedded' ? 'embedded' : 'host';
        const res = await request(
          '/relay/open',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ role: role }),
            signal: p.signal
          },
          true
        );
        if (!res.ok) {
          const err = new Error('Failed to open relay path (' + res.status + ')');
          err.status = res.status;
          throw err;
        }
        const data = await res.json();
        if (!data || typeof data.path_id !== 'string' || data.path_id.length === 0) {
          throw new Error('Malformed relay/open response');
        }
        return {
          pathId: data.path_id,
          role: typeof data.role === 'string' ? data.role : role,
          maxFrameBytes: typeof data.max_frame_bytes === 'number' ? data.max_frame_bytes : 2 * 1024 * 1024,
          pollTimeoutMs: typeof data.poll_timeout_ms === 'number' ? data.poll_timeout_ms : 15000
        };
      },

      async readChunk(pathId, params) {
        if (typeof pathId !== 'string' || pathId.length === 0) {
          throw new Error('Invalid pathId for readChunk');
        }
        const p = params || {};
        let readPath = '/relay/' + encodeURIComponent(pathId) + '/read';
        if (typeof p.maxBytes === 'number' && Number.isSafeInteger(p.maxBytes) && p.maxBytes > 0) {
          readPath += '?max_bytes=' + p.maxBytes;
        }
        const res = await request(
          readPath,
          {
            method: 'GET',
            signal: p.signal
          },
          true
        );
        if (res.status === 204) {
          return { closed: false, data: null };
        }
        if (res.status === 410 || res.status === 404) {
          return { closed: true, data: null };
        }
        if (!res.ok) {
          const err = new Error('Relay read failed (' + res.status + ')');
          err.status = res.status;
          throw err;
        }
        const buf = await res.arrayBuffer();
        if (typeof p.maxBytes === 'number' && buf.byteLength > p.maxBytes) {
          throw new Error('Relay read exceeded maxBytes (' + buf.byteLength + ' > ' + p.maxBytes + ')');
        }
        return { closed: false, data: buf };
      },

      async writeChunk(pathId, seq, arrayBuffer, params) {
        if (typeof pathId !== 'string' || pathId.length === 0) {
          throw new Error('Invalid pathId for writeChunk');
        }
        if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) {
          throw new Error('Invalid sequence number for writeChunk');
        }
        const p = params || {};
        const res = await request(
          '/relay/' + encodeURIComponent(pathId) + '/write',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/octet-stream',
              'X-UMAI-Seq': String(seq)
            },
            body: arrayBuffer,
            signal: p.signal
          },
          true
        );
        if (res.status === 410 || res.status === 404) {
          return { accepted: false, closed: true };
        }
        if (!res.ok) {
          const err = new Error('Relay write rejected (' + res.status + ')');
          err.status = res.status;
          throw err;
        }
        const ack = await res.json();
        if (!ack || ack.accepted_seq !== seq) {
          throw new Error('Ambiguous or mismatched accepted_seq in relay write response');
        }
        return { accepted: true, acceptedSeq: seq };
      },

      async notifyWake(pathId) {
        if (typeof pathId !== 'string' || pathId.length === 0) return false;
        const res = await request(
          '/relay/' + encodeURIComponent(pathId) + '/wake',
          { method: 'POST' },
          true
        );
        return res.ok;
      },

      async closePath(pathId, closeOpts) {
        if (typeof pathId !== 'string' || pathId.length === 0) return;
        const init = { method: 'POST' };
        if (closeOpts && closeOpts.keepalive === true) {
          init.keepalive = true;
        }
        try {
          await request(
            '/relay/' + encodeURIComponent(pathId) + '/close',
            init,
            true
          );
        } catch (_) {}
      }
    };
  }

  return {
    createHttpRelayAdapter: createHttpRelayAdapter,
    validateMediaType: validateMediaType
  };
});
