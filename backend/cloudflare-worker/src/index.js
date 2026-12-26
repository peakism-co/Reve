// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

/**
 * reve OAuth broker — Cloudflare Worker.
 *
 * Same contract as api/oauth.js (Vercel), so the web app can point at either:
 *
 *   GET  /api/oauth?action=start&client_id=…&origin=…&nonce=…
 *   GET  /api/oauth?code=…&state=…          (GitHub callback)
 *   POST /api/oauth  { "code": "…" }        (native clients, CORS)
 *   GET  /api/oauth?action=health
 *
 * Configure with wrangler secrets:
 *   wrangler secret put GITHUB_CLIENT_ID
 *   wrangler secret put GITHUB_CLIENT_SECRET
 * and optionally:
 *   wrangler secret put ALLOWED_ORIGINS     # https://me.github.io,https://reve.vercel.app
 *   wrangler secret put OAUTH_SCOPE         # defaults to `repo`
 *
 * With no ALLOWED_ORIGINS, only the worker's own origin is served. Native
 * clients send no Origin header and are allowed (rate limited per IP).
 *
 * Register  https://<worker-host>/api/oauth  as the OAuth App callback URL.
 *
 * Copyright (C) 2026  Peakism — GPL-3.0-only
 */

const GH_AUTHORIZE = 'https://github.com/login/oauth/authorize';
const GH_TOKEN = 'https://github.com/login/oauth/access_token';
const GH_DEVICE_CODE = 'https://github.com/login/device/code';
const STATE_TTL_MS = 10 * 60 * 1000;

const RATE_LIMIT = 60; // requests per window per IP
const RATE_WINDOW_MS = 60 * 1000;
const rateBuckets = new Map();
/** Signatures already used by a callback. A state can be consumed once. */
const usedStates = new Map();

const enc = encodeURIComponent;

function b64urlFromBytes(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlEncodeText(text) {
  return b64urlFromBytes(new TextEncoder().encode(text));
}

function b64urlDecodeText(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function randomNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return b64urlFromBytes(bytes);
}

async function sign(payload, secret) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return b64urlFromBytes(sig);
}

function sameString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function makeState({ origin, nonce }, secret) {
  const body = b64urlEncodeText(JSON.stringify({ o: origin, n: nonce, e: Date.now() + STATE_TTL_MS }));
  return `${body}.${await sign(body, secret)}`;
}

async function readState(state, secret) {
  if (!state) throw new Error('Missing state');
  const dot = state.lastIndexOf('.');
  if (dot < 1) throw new Error('Malformed state');
  const body = state.slice(0, dot);
  if (!sameString(state.slice(dot + 1), await sign(body, secret))) throw new Error('Bad state signature');
  const payload = JSON.parse(b64urlDecodeText(body));
  if (!payload.e || Date.now() > payload.e) throw new Error('State expired, please retry');
  if (!payload.o || !payload.n) throw new Error('Incomplete state');
  return payload;
}

function consumeState(sig) {
  const now = Date.now();
  if (usedStates.size > 5000) {
    for (const [key, exp] of usedStates) if (exp <= now) usedStates.delete(key);
  }
  if (usedStates.has(sig)) return false;
  usedStates.set(sig, now + STATE_TTL_MS);
  return true;
}

function rateLimited(ip) {
  const now = Date.now();
  if (rateBuckets.size > 5000) {
    for (const [key, bucket] of rateBuckets) if (bucket.reset <= now) rateBuckets.delete(key);
  }
  let bucket = rateBuckets.get(ip);
  if (!bucket || bucket.reset <= now) {
    bucket = { count: 0, reset: now + RATE_WINDOW_MS };
    rateBuckets.set(ip, bucket);
  }
  bucket.count += 1;
  return bucket.count > RATE_LIMIT;
}

function normalizeOrigin(value) {
  if (typeof value !== 'string') return '';
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return '';
    return url.origin.toLowerCase();
  } catch (_) {
    return '';
  }
}

/**
 * Allowed origins as a list, or '*' when the operator explicitly asked for it.
 * With no ALLOWED_ORIGINS set, only the worker's own origin is allowed.
 */
function allowedOrigins(env, requestOrigin) {
  const raw = (env.ALLOWED_ORIGINS || '').trim();
  if (raw === '*') return '*';
  if (!raw) return [normalizeOrigin(requestOrigin)].filter(Boolean);
  return raw.split(',').map((o) => normalizeOrigin(o.trim())).filter(Boolean);
}

function originAllowed(env, origin, requestOrigin) {
  const allowed = allowedOrigins(env, requestOrigin);
  if (allowed === '*') return true;
  return Boolean(origin) && allowed.includes(normalizeOrigin(origin));
}

/** Value for Access-Control-Allow-Origin, or '' when the origin is refused. */
function corsOrigin(request, env) {
  const origin = normalizeOrigin(request.headers.get('Origin') || '');
  if (!origin) return '';
  const requestOrigin = new URL(request.url).origin;
  return originAllowed(env, origin, requestOrigin) ? origin : '';
}

function corsHeaders(request, env) {
  const allowed = corsOrigin(request, env);
  if (!allowed) return {};
  return { 'Access-Control-Allow-Origin': allowed, Vary: 'Origin' };
}

function scopeAllowed(env, requested) {
  const allowed = (env.OAUTH_SCOPE || 'repo').trim() || 'repo';
  if (!requested) return allowed;
  return requested === allowed ? allowed : null;
}

async function exchangeCode(code, redirectUri, env) {
  const res = await fetch(GH_TOKEN, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: redirectUri,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) {
    throw new Error(data.error_description || data.error || `GitHub token exchange failed (${res.status})`);
  }
  if (!data.access_token) throw new Error('GitHub did not return an access token');
  return data;
}

async function deviceStart(clientId, scope) {
  const res = await fetch(GH_DEVICE_CODE, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_id: clientId, scope }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) {
    throw new Error(data.error_description || data.error || `Could not start device flow (${res.status})`);
  }
  return {
    device_code: data.device_code,
    user_code: data.user_code,
    verification_uri: data.verification_uri || 'https://github.com/login/device',
    interval: data.interval || 5,
    expires_in: data.expires_in || 900,
  };
}

async function devicePoll(clientId, deviceCode) {
  const res = await fetch(GH_TOKEN, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: clientId,
      device_code: deviceCode,
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (data.access_token) {
    return { access_token: data.access_token, token_type: data.token_type, scope: data.scope };
  }
  return { error: data.error || 'unknown_error', error_description: data.error_description || '' };
}

function deviceErrorHint(message) {
  if (/not found/i.test(message)) {
    return 'GitHub returned 404 for this client ID. Check the OAuth App client ID and make sure "Device flow" is enabled in its settings.';
  }
  return message;
}

function clientIdAllowed(clientId, env) {
  if (!env.GITHUB_CLIENT_ID) return true;
  return clientId === env.GITHUB_CLIENT_ID;
}

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      ...extra,
    },
  });
}

/**
 * JSON that is safe inside an inline <script>. JSON.stringify leaves `<` alone,
 * so a value containing `</script>` would end the script element early.
 */
function scriptJson(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function handoffHtml({ token, error, nonce, origin, cspNonce }) {
  const payload = scriptJson({ type: 'reve:oauth', token: token || '', error: error || '', state: nonce || '' });
  const target = scriptJson(origin || '');
  const safeToken = scriptJson(token || '');
  return `<!doctype html>
<meta charset="utf-8">
<meta name="referrer" content="no-referrer">
<title>reve — ${error ? 'sign-in failed' : 'signing you in'}</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:#101014;color:#e5e1e9;
       font:14px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding:24px;text-align:center}
  .box{max-width:440px;width:100%}
  h1{font-size:17px;margin:0 0 8px;font-weight:650}
  p{color:#c8c5d0;font-size:13px;margin:0 0 16px}
  textarea{width:100%;height:86px;background:#1c1c22;color:#e5e1e9;border:1px solid #46464f;
           border-radius:10px;padding:10px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;resize:vertical}
  .dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#3ecf8e;margin-right:7px}
  .err{background:#93000a;color:#ffdad6;border-radius:10px;padding:10px 12px;font-size:12.5px}
  [hidden]{display:none}
</style>
<div class="box">
  <h1 id="title"><span class="dot"></span>Completing sign-in…</h1>
  <p id="msg">This window closes automatically.</p>
  <div id="fallback" hidden>
    <p>Your browser blocked the hand-off. Copy this token and paste it in
       <b>reve → Accounts → OAuth → Paste an OAuth access token</b>.</p>
    <textarea readonly id="tok"></textarea>
  </div>
  <div class="err" id="err" hidden></div>
</div>
<script nonce="${cspNonce}">
  var message = ${payload};
  var targetOrigin = ${target};
  var token = ${safeToken};
  var delivered = false;
  try {
    if (window.opener && !window.opener.closed) {
      window.opener.postMessage(message, targetOrigin || '*');
      delivered = true;
    }
  } catch (e) { delivered = false; }

  if (message.error) {
    document.getElementById('title').textContent = 'Sign-in failed';
    document.getElementById('msg').remove();
    var box = document.getElementById('err');
    box.hidden = false;
    box.textContent = message.error;
  } else if (!delivered) {
    document.getElementById('title').textContent = 'Signed in — manual step needed';
    document.getElementById('msg').hidden = true;
    document.getElementById('fallback').hidden = false;
    document.getElementById('tok').value = token;
    document.getElementById('tok').select();
  } else {
    setTimeout(function () { try { window.close(); } catch (e) {} }, 700);
  }
</script>`;
}

function handoffResponse(status, fields, env) {
  const cspNonce = randomNonce();
  return new Response(handoffHtml({ ...fields, cspNonce }), {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${cspNonce}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const q = url.searchParams;

    if (url.pathname !== '/api/oauth' && url.pathname !== '/') {
      return json({ error: 'Not found', hint: 'Use /api/oauth' }, 404);
    }

    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (rateLimited(ip)) {
      return json({ error: 'Too many requests, please slow down.' }, 429, {
        'Retry-After': String(Math.ceil(RATE_WINDOW_MS / 1000)),
      });
    }

    if (request.method === 'OPTIONS') {
      const cors = corsHeaders(request, env);
      if (!cors['Access-Control-Allow-Origin']) {
        return new Response(null, { status: 204 });
      }
      return new Response(null, {
        status: 204,
        headers: {
          ...cors,
          'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'Access-Control-Max-Age': '86400',
        },
      });
    }

    const configured = Boolean(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET);
    const callbackUri = `${url.origin}/api/oauth`;
    const requestOrigin = url.origin;

    try {
      /* health */
      if (request.method === 'GET' && q.get('action') === 'health') {
        return json({ ok: true, configured, service: 'reve-oauth' });
      }

      /* device flow: start (no secret needed) */
      if (request.method === 'GET' && q.get('action') === 'device_start') {
        const cors = corsHeaders(request, env);
        if (request.headers.get('Origin') && !cors['Access-Control-Allow-Origin']) {
          return json({ error: 'Origin not allowed' }, 403);
        }
        const clientId = q.get('client_id') || env.GITHUB_CLIENT_ID || '';
        if (!clientId) return json({ error: 'client_id is required' }, 400, cors);
        if (!clientIdAllowed(clientId, env)) {
          return json({ error: 'This broker only serves the configured GITHUB_CLIENT_ID' }, 403, cors);
        }
        const scope = scopeAllowed(env, q.get('scope'));
        if (!scope) return json({ error: 'Requested scope is not allowed' }, 400, cors);
        try {
          return json(await deviceStart(clientId, scope), 200, cors);
        } catch (e) {
          return json({ error: deviceErrorHint(e.message) }, 400, cors);
        }
      }

      /* start */
      if (request.method === 'GET' && q.get('action') === 'start') {
        if (!configured) return json({ error: 'Worker is missing GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET' }, 500);

        const clientId = q.get('client_id') || env.GITHUB_CLIENT_ID;
        if (!clientIdAllowed(clientId, env)) {
          return json({ error: 'This broker only serves the configured GITHUB_CLIENT_ID' }, 403);
        }
        const origin = normalizeOrigin(q.get('origin') || '');
        const nonce = q.get('nonce') || '';
        if (!origin || !nonce) return json({ error: 'origin and nonce are required' }, 400);

        const requestHeaderOrigin = request.headers.get('Origin');
        if (requestHeaderOrigin && normalizeOrigin(requestHeaderOrigin) !== origin) {
          return json({ error: 'Origin does not match the request' }, 403);
        }
        if (!originAllowed(env, origin, requestOrigin)) {
          return json({ error: `Origin ${origin} is not allowed` }, 403);
        }
        const scope = scopeAllowed(env, q.get('scope'));
        if (!scope) return json({ error: 'Requested scope is not allowed' }, 400);

        const state = await makeState({ origin, nonce }, env.GITHUB_CLIENT_SECRET);
        const target = `${GH_AUTHORIZE}?client_id=${enc(clientId)}` +
          `&redirect_uri=${enc(callbackUri)}` +
          `&scope=${enc(scope)}` +
          `&state=${enc(state)}`;
        return Response.redirect(target, 302);
      }

      /* callback */
      if (request.method === 'GET' && q.get('code')) {
        if (!configured) return json({ error: 'Worker is not configured' }, 500);
        const rawState = q.get('state');
        let state;
        try {
          state = await readState(rawState, env.GITHUB_CLIENT_SECRET);
        } catch (e) {
          return handoffResponse(400, { error: e.message }, env);
        }
        if (!consumeState(rawState)) {
          return handoffResponse(400, { error: 'This sign-in link was already used, please retry' }, env);
        }
        const origin = normalizeOrigin(state.o);
        if (!originAllowed(env, origin, requestOrigin)) {
          return handoffResponse(403, { error: 'Origin is not allowed' }, env);
        }
        if (q.get('error')) {
          return handoffResponse(200, {
            error: q.get('error_description') || q.get('error'),
            nonce: state.n,
            origin,
          }, env);
        }
        try {
          const data = await exchangeCode(q.get('code'), callbackUri, env);
          return handoffResponse(200, { token: data.access_token, nonce: state.n, origin }, env);
        } catch (e) {
          return handoffResponse(200, { error: e.message, nonce: state.n, origin }, env);
        }
      }

      /* JSON endpoints for native / browser clients */
      if (request.method === 'POST') {
        const cors = corsHeaders(request, env);
        if (request.headers.get('Origin') && !cors['Access-Control-Allow-Origin']) {
          return json({ error: 'Origin not allowed' }, 403);
        }
        const body = await request.json().catch(() => ({}));

        if (body.device_code) {
          const clientId = body.client_id || env.GITHUB_CLIENT_ID || q.get('client_id') || '';
          if (!clientId) return json({ error: 'client_id is required' }, 400, cors);
          if (!clientIdAllowed(clientId, env)) {
            return json({ error: 'This broker only serves the configured GITHUB_CLIENT_ID' }, 403, cors);
          }
          return json(await devicePoll(clientId, body.device_code), 200, cors);
        }

        if (!configured) return json({ error: 'Worker is not configured' }, 500, cors);
        const code = body.code || q.get('code');
        if (!code) return json({ error: 'code or device_code is required' }, 400, cors);
        const data = await exchangeCode(code, callbackUri, env);
        return json({
          access_token: data.access_token,
          token_type: data.token_type,
          scope: data.scope,
        }, 200, cors);
      }

      /* docs */
      if (request.method === 'GET') {
        return json({
          service: 'reve-oauth',
          configured,
          endpoints: {
            start: '/api/oauth?action=start&client_id=…&origin=…&nonce=…',
            callback: '/api/oauth (register this as the OAuth App callback URL)',
            exchange: 'POST /api/oauth {"code":"…"}',
            device_start: '/api/oauth?action=device_start&client_id=…&scope=repo',
            device_poll: 'POST /api/oauth {"client_id":"…","device_code":"…"}',
            health: '/api/oauth?action=health',
          },
        });
      }

      return json({ error: 'Method not allowed' }, 405);
    } catch (e) {
      return json({ error: e.message || 'Unexpected server error' }, 500);
    }
  },
};
