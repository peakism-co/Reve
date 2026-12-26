// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

/**
 * reve OAuth broker — Vercel serverless function.
 *
 * Route: /api/oauth
 *
 *   GET  /api/oauth?action=start&client_id=…&origin=…&nonce=…
 *        -> 302 to github.com/login/oauth/authorize
 *   GET  /api/oauth?code=…&state=…
 *        -> GitHub callback: exchanges the code and hands the token to the
 *           opener window with postMessage (or shows it for manual copy).
 *   POST /api/oauth  { "code": "…" }
 *        -> JSON token exchange for native clients (CORS enabled).
 *
 *   Device flow (public client, no secret required):
 *   GET  /api/oauth?action=device_start&client_id=…&scope=repo
 *        -> JSON { device_code, user_code, verification_uri, interval, expires_in }
 *   POST /api/oauth  { "client_id": "…", "device_code": "…" }
 *        -> JSON { access_token } or { error: 'authorization_pending' | … }
 *
 *   Browsers cannot call github.com/login/device/code directly (no CORS), so the
 *   web client proxies those two calls through this function. Native clients
 *   (Android/iOS) may call GitHub directly with the same client_id.
 *
 * Environment variables (Vercel → Project → Settings → Environment Variables):
 *   GITHUB_CLIENT_ID      required
 *   GITHUB_CLIENT_SECRET  required (popup flow only; device flow needs the id only)
 *   ALLOWED_ORIGINS       optional, comma separated. Defaults to the request's
 *                         own origin (same-origin deploys work with no config).
 *   OAUTH_SCOPE           optional, defaults to `repo`. The only scope this
 *                         broker will ever ask GitHub for.
 *
 * Security notes:
 *   - Browser requests are accepted only from an allowed Origin. Native clients
 *     send no Origin header and are still allowed (they need no CORS).
 *   - `state` is HMAC-signed, short-lived and single-use.
 *   - Every endpoint is rate limited per client IP (best effort per instance).
 *   - The sign-in hand-off page embeds JSON with `<` escaped and runs under a
 *     nonce-based Content-Security-Policy.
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

function base64url(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return Buffer.from(s, 'binary').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64url(str) {
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function randomNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64url(bytes);
}

async function sign(payload, secret) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return base64url(sig);
}

function sameString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function makeState({ origin, nonce }, secret) {
  const body = base64url(Buffer.from(JSON.stringify({
    o: origin,
    n: nonce,
    e: Date.now() + STATE_TTL_MS,
  }), 'utf8'));
  return `${body}.${await sign(body, secret)}`;
}

async function readState(state, secret) {
  if (!state || typeof state !== 'string') throw new Error('Missing state');
  const dot = state.lastIndexOf('.');
  if (dot < 1) throw new Error('Malformed state');
  const body = state.slice(0, dot);
  const sig = state.slice(dot + 1);
  if (!sameString(sig, await sign(body, secret))) throw new Error('Bad state signature');
  const payload = JSON.parse(fromBase64url(body).toString('utf8'));
  if (!payload.e || Date.now() > payload.e) throw new Error('State expired, please retry');
  if (!payload.o || !payload.n) throw new Error('Incomplete state');
  return payload;
}

/* A callback state may be used once. The map is per serverless instance, so it
   is a best-effort replay guard, never the only defence: the signature and the
   10-minute expiry still hold. */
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

function clientIp(req) {
  const forwarded = (req.headers['x-forwarded-for'] || '').toString().split(',')[0].trim();
  return forwarded || (req.socket && req.socket.remoteAddress) || 'unknown';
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
 * With no ALLOWED_ORIGINS set, only the broker's own origin is allowed, so a
 * same-origin Vercel deploy works out of the box while other sites are refused.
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
function corsOrigin(req, env) {
  const origin = normalizeOrigin(req.headers.origin || '');
  if (!origin) return '';
  const requestOrigin = req.headers.host ? `https://${req.headers.host}` : '';
  return originAllowed(env, origin, requestOrigin) ? origin : '';
}

function applyCors(req, res, env) {
  const allowed = corsOrigin(req, env);
  if (allowed) {
    res.setHeader('Access-Control-Allow-Origin', allowed);
    res.setHeader('Vary', 'Origin');
  }
  return allowed;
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

function readJsonBody(body) {
  if (!body) return {};
  if (typeof body === 'object') return body;
  try {
    return JSON.parse(body);
  } catch (_) {
    return {};
  }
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

function htmlHeaders(cspNonce) {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${cspNonce}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  };
}

function sendHandoff(res, status, fields, env) {
  const cspNonce = randomNonce();
  res.status(status);
  for (const [key, value] of Object.entries(htmlHeaders(cspNonce))) res.setHeader(key, value);
  return res.send(handoffHtml({ ...fields, cspNonce }));
}

module.exports = async function handler(req, res) {
  const env = process.env;
  const url = new URL(req.url, `https://${req.headers.host || 'localhost'}`);
  const q = url.searchParams;

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (rateLimited(clientIp(req))) {
    res.setHeader('Retry-After', String(Math.ceil(RATE_WINDOW_MS / 1000)));
    return res.status(429).json({ error: 'Too many requests, please slow down.' });
  }

  if (req.method === 'OPTIONS') {
    const allowed = applyCors(req, res, env);
    if (!allowed) return res.status(204).end();
    res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');
    return res.status(204).end();
  }

  const configured = Boolean(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET);
  const callbackUri = `${url.origin}/api/oauth`;
  const requestOrigin = url.origin;

  try {
    /* ---------- health ---------- */
    if (req.method === 'GET' && q.get('action') === 'health') {
      return res.status(200).json({ ok: true, configured, service: 'reve-oauth' });
    }

    /* ---------- device flow: start ---------- */
    if (req.method === 'GET' && q.get('action') === 'device_start') {
      const allowed = applyCors(req, res, env);
      if (req.headers.origin && !allowed) {
        return res.status(403).json({ error: 'Origin not allowed' });
      }
      const clientId = q.get('client_id') || env.GITHUB_CLIENT_ID || '';
      if (!clientId) return res.status(400).json({ error: 'client_id is required' });
      if (!clientIdAllowed(clientId, env)) {
        return res.status(403).json({ error: 'This broker only serves the configured GITHUB_CLIENT_ID' });
      }
      const scope = scopeAllowed(env, q.get('scope'));
      if (!scope) return res.status(400).json({ error: 'Requested scope is not allowed' });
      try {
        return res.status(200).json(await deviceStart(clientId, scope));
      } catch (e) {
        return res.status(400).json({ error: deviceErrorHint(e.message) });
      }
    }

    /* ---------- start ---------- */
    if (req.method === 'GET' && q.get('action') === 'start') {
      if (!configured) {
        return res.status(500).json({ error: 'Server is missing GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET' });
      }
      const clientId = q.get('client_id') || env.GITHUB_CLIENT_ID;
      if (!clientIdAllowed(clientId, env)) {
        return res.status(403).json({ error: 'This broker only serves the configured GITHUB_CLIENT_ID' });
      }
      const origin = normalizeOrigin(q.get('origin') || '');
      const nonce = q.get('nonce') || '';
      if (!origin || !nonce) return res.status(400).json({ error: 'origin and nonce are required' });

      if (req.headers.origin && normalizeOrigin(req.headers.origin) !== origin) {
        return res.status(403).json({ error: 'Origin does not match the request' });
      }
      if (!originAllowed(env, origin, requestOrigin)) {
        return res.status(403).json({ error: `Origin ${origin} is not allowed` });
      }
      const scope = scopeAllowed(env, q.get('scope'));
      if (!scope) return res.status(400).json({ error: 'Requested scope is not allowed' });

      const state = await makeState({ origin, nonce }, env.GITHUB_CLIENT_SECRET);
      const target = `${GH_AUTHORIZE}?client_id=${enc(clientId)}` +
        `&redirect_uri=${enc(callbackUri)}` +
        `&scope=${enc(scope)}` +
        `&state=${enc(state)}`;
      res.setHeader('Location', target);
      return res.status(302).end();
    }

    /* ---------- callback ---------- */
    if (req.method === 'GET' && q.get('code')) {
      if (!configured) return res.status(500).json({ error: 'Server is not configured' });
      const rawState = q.get('state');
      let state;
      try {
        state = await readState(rawState, env.GITHUB_CLIENT_SECRET);
      } catch (e) {
        return sendHandoff(res, 400, { error: e.message }, env);
      }
      if (!consumeState(rawState)) {
        return sendHandoff(res, 400, { error: 'This sign-in link was already used, please retry' }, env);
      }
      const origin = normalizeOrigin(state.o);
      if (!originAllowed(env, origin, requestOrigin)) {
        return sendHandoff(res, 403, { error: 'Origin is not allowed' }, env);
      }
      if (q.get('error')) {
        return sendHandoff(res, 200, {
          error: q.get('error_description') || q.get('error'),
          nonce: state.n,
          origin,
        }, env);
      }
      try {
        const data = await exchangeCode(q.get('code'), callbackUri, env);
        return sendHandoff(res, 200, { token: data.access_token, nonce: state.n, origin }, env);
      } catch (e) {
        return sendHandoff(res, 200, { error: e.message, nonce: state.n, origin }, env);
      }
    }

    /* ---------- JSON endpoints for native / browser clients ---------- */
    if (req.method === 'POST') {
      const allowed = applyCors(req, res, env);
      if (req.headers.origin && !allowed) {
        return res.status(403).json({ error: 'Origin not allowed' });
      }
      const body = readJsonBody(req.body);

      // Device-flow polling needs no secret, only the public client id.
      if (body.device_code) {
        const clientId = body.client_id || env.GITHUB_CLIENT_ID || q.get('client_id') || '';
        if (!clientId) return res.status(400).json({ error: 'client_id is required' });
        if (!clientIdAllowed(clientId, env)) {
          return res.status(403).json({ error: 'This broker only serves the configured GITHUB_CLIENT_ID' });
        }
        return res.status(200).json(await devicePoll(clientId, body.device_code));
      }

      if (!configured) return res.status(500).json({ error: 'Server is not configured' });
      const code = body.code || q.get('code');
      if (!code) return res.status(400).json({ error: 'code or device_code is required' });
      const data = await exchangeCode(code, callbackUri, env);
      return res.status(200).json({
        access_token: data.access_token,
        token_type: data.token_type,
        scope: data.scope,
      });
    }

    /* ---------- docs ---------- */
    if (req.method === 'GET') {
      return res.status(200).json({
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

    return res.status(405).json({ error: 'Method not allowed' });
  } catch (e) {
    return res.status(500).json({ error: e.message || 'Unexpected server error' });
  }
};
