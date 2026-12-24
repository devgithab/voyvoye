// Voy Voye — Cloudflare Worker: Eskiz SMS + Firebase Phone Auth + weekly owner report
// Required bindings/secrets:
// KV binding: CODES
// Secrets: ESKIZ_EMAIL, ESKIZ_PASSWORD, SESSION_SECRET, FB_EMAIL, FB_KEY
// Optional vars: FB_PROJECT (default voyvoye-aa277), SMS_FROM (default 4546),
// ALLOWED_ORIGIN (default https://devgithab.github.io), OWNER_PHONE, REPORT_KEY
// Cron Trigger must be configured separately in Cloudflare (e.g. 0 8 * * 1).

const DEFAULT_ORIGIN = 'https://devgithab.github.io';
const enc = new TextEncoder();
const json = (data, status = 200, origin = DEFAULT_ORIGIN) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Vary': 'Origin'
    }
  });

function originFor(req, env) {
  const origin = req.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGIN || DEFAULT_ORIGIN).split(',').map(x => x.trim());
  return !origin || allowed.includes(origin) ? (origin || allowed[0] || DEFAULT_ORIGIN) : null;
}
function requireEnv(env, keys) {
  const missing = keys.filter(k => !env[k]);
  if (missing.length) throw new Error('Missing configuration: ' + missing.join(', '));
}
function normalizePhone(value) {
  let p = String(value || '').replace(/[\\s()-]/g, '');
  if (/^998\\d{9}$/.test(p)) p = '+' + p;
  return /^\\+998\\d{9}$/.test(p) ? p : null;
}
function b64u(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
}
function b64s(s) { return b64u(enc.encode(s)); }
async function hmac(key, message) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', k, enc.encode(message)));
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function firebasePrivateKey(env) {
  const pem = String(env.FB_KEY || '').replace(/\\n/g, '\n').replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----/g, '').replace(/\\s+/g, '');
  if (!pem) throw new Error('FB_KEY is missing');
  return Uint8Array.from(atob(pem), c => c.charCodeAt(0));
}
async function signJwt(env, claims) {
  requireEnv(env, ['FB_EMAIL', 'FB_KEY']);
  const header = b64s(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = b64s(JSON.stringify(claims));
  const key = await crypto.subtle.importKey('pkcs8', firebasePrivateKey(env), {
    name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'
  }, false, ['sign']);
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(header + '.' + payload));
  return header + '.' + payload + '.' + b64u(signature);
}
async function fbToken(env, uid) {
  const now = Math.floor(Date.now() / 1000);
  const jwt = await signJwt(env, {
    iss: env.FB_EMAIL,
    sub: env.FB_EMAIL,
    aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
    iat: now,
    exp: now + 3600,
    uid
  });
  return jwt;
}
async function eskizToken(env, force = false) {
  requireEnv(env, ['ESKIZ_EMAIL', 'ESKIZ_PASSWORD']);
  if (!force) {
    const cached = await env.CODES.get('eskiz_token');
    if (cached) return cached;
  }
  const form = new FormData();
  form.append('email', env.ESKIZ_EMAIL);
  form.append('password', env.ESKIZ_PASSWORD);
  const response = await fetch('https://notify.eskiz.uz/api/auth/login', { method: 'POST', body: form });
  const body = await response.json().catch(() => ({}));
  const token = body && body.data && body.data.token;
  if (!response.ok || !token) throw new Error('Eskiz authentication failed');
  await env.CODES.put('eskiz_token', token, { expirationTtl: 60 * 60 * 24 * 20 });
  return token;
}
async function sendSms(env, phone, message) {
  requireEnv(env, ['ESKIZ_EMAIL', 'ESKIZ_PASSWORD']);
  for (let attempt = 0; attempt < 2; attempt++) {
    const token = await eskizToken(env, attempt === 1);
    const form = new FormData();
    form.append('mobile_phone', phone.replace('+', ''));
    form.append('message', message);
    form.append('from', env.SMS_FROM || '4546');
    const response = await fetch('https://notify.eskiz.uz/api/message/sms/send', {
      method: 'POST', headers: { Authorization: 'Bearer ' + token }, body: form
    });
    if (response.status === 401 && attempt === 0) continue;
    const body = await response.json().catch(() => ({}));
    return response.ok && !(body && body.status === 'error');
  }
  return false;
}
function firestoreValue(v) {
  if (v == null) return null;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('stringValue' in v) return v.stringValue;
  if ('booleanValue' in v) return v.booleanValue;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(firestoreValue);
  if ('mapValue' in v) return firestoreFields(v.mapValue.fields || {});
  return null;
}
function firestoreFields(fields) {
  const out = {};
  for (const key of Object.keys(fields || {})) out[key] = firestoreValue(fields[key]);
  return out;
}
async function googleAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  const assertion = await signJwt(env, {
    iss: env.FB_EMAIL,
    scope: 'https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  });
  const response = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + encodeURIComponent(assertion)
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok || !body.access_token) throw new Error('Google access token failed');
  return body.access_token;
}
async function weeklyReport(env) {
  requireEnv(env, ['FB_EMAIL', 'FB_KEY', 'ESKIZ_EMAIL', 'ESKIZ_PASSWORD']);
  const project = env.FB_PROJECT || 'voyvoye-aa277';
  const accessToken = await googleAccessToken(env);
  const base = 'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(project) + '/databases/(default)/documents';
  const headers = { Authorization: 'Bearer ' + accessToken, 'Content-Type': 'application/json' };
  const ownerResponse = await fetch(base + '/owner/settings', { headers });
  if (!ownerResponse.ok) throw new Error('Could not read owner/settings from Firestore');
  const ownerDoc = await ownerResponse.json();
  const owner = ownerDoc.fields ? firestoreFields(ownerDoc.fields) : {};
  const phone = normalizePhone(owner.phone || env.OWNER_PHONE);
  if (!phone) throw new Error('Set owner/settings.phone or OWNER_PHONE to a valid +998 phone');
  const since = Date.now() - 7 * 24 * 60 * 60 * 1000;
  const queryResponse = await fetch(base + ':runQuery', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: 'orders' }],
        where: { fieldFilter: {
          field: { fieldPath: 't' }, op: 'GREATER_THAN_OR_EQUAL',
          value: { integerValue: String(since) }
        } },
        select: { fields: [{ fieldPath: 's' }, { fieldPath: 't' }] }
      }
    })
  });
  if (!queryResponse.ok) throw new Error('Could not query orders from Firestore');
  const rows = await queryResponse.json();
  const history = Array.isArray(owner.hist) && owner.hist.length
    ? owner.hist : [{ from: 0, v: Number(owner.perOrder) || 1000 }];
  let count = 0, commission = 0;
  for (const row of rows) {
    if (!row.document) continue;
    const order = firestoreFields(row.document.fields || {});
    if (Number(order.s) !== 4) continue;
    count++;
    let rate = Number(history[0].v) || 0;
    for (const item of history) if (Number(item.from) <= Number(order.t)) rate = Number(item.v) || 0;
    commission += rate;
  }
  const message = 'Voy Voye: oxirgi 7 kunda ' + count + ' ta yetkazilgan buyurtma. Komissiya: ' + commission + ' so‘m.';
  const sent = await sendSms(env, phone, message);
  if (!sent) throw new Error('Weekly report SMS was not accepted by Eskiz');
  return { ok: true, orders: count, commission, sent: true };
}

export default {
  async fetch(request, env) {
    const origin = originFor(request, env);
    if (!origin) return new Response('Origin not allowed', { status: 403 });
    if (request.method === 'OPTIONS') return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Max-Age': '86400',
        'Vary': 'Origin'
      }
    });
    const url = new URL(request.url);
    try {
      if (!env.CODES) return json({ ok: false, err: 'Cloudflare KV binding CODES sozlanmagan' }, 503, origin);
      if (url.pathname === '/health') return json({ ok: true, service: 'voy-voye-worker' }, 200, origin);

      if (url.pathname === '/report') {
        if (request.method !== 'POST') return json({ ok: false, err: 'POST kerak' }, 405, origin);
        requireEnv(env, ['REPORT_KEY']);
        const body = await request.json().catch(() => ({}));
        if (!safeEqual(String(body.key || ''), String(env.REPORT_KEY))) return json({ ok: false }, 403, origin);
        return json(await weeklyReport(env), 200, origin);
      }
      if (request.method !== 'POST') return json({ ok: false, err: 'POST kerak' }, 405, origin);
      if (url.pathname !== '/send-code' && url.pathname !== '/verify-code') {
        return json({ ok: false, err: 'Endpoint topilmadi' }, 404, origin);
      }
      requireEnv(env, ['SESSION_SECRET']);
      const body = await request.json().catch(() => null);
      if (!body) return json({ ok: false, err: 'JSON noto‘g‘ri' }, 400, origin);
      const phone = normalizePhone(body.phone);
      if (!phone) return json({ ok: false, err: 'Telefon raqam +998XXXXXXXXX formatida bo‘lsin' }, 400, origin);

      if (url.pathname === '/send-code') {
        const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
        const ipKey = 'ip:' + await hmac(env.SESSION_SECRET, ip);
        const attempts = Number(await env.CODES.get(ipKey) || 0);
        if (attempts >= 10) return json({ ok: false, err: 'Juda ko‘p urinish. Bir soatdan keyin qayta urinib ko‘ring' }, 429, origin);
        if (await env.CODES.get('cd:' + phone)) return json({ ok: false, err: 'Yangi kod olishdan oldin 60 soniya kuting' }, 429, origin);

        const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 9000 + 1000);
        const message = 'Voy Voye: tasdiqlash kodi ' + code + '. Kodni hech kimga bermang.';
        const sent = await sendSms(env, phone, message);
        if (!sent) return json({ ok: false, err: 'SMS yuborilmadi. Eskiz hisobini va SMS shablonini tekshiring' }, 502, origin);

        await env.CODES.put('c:' + phone, JSON.stringify({
          hash: await hmac(env.SESSION_SECRET, phone + ':' + code), attempts: 0
        }), { expirationTtl: 300 });
        await env.CODES.put('cd:' + phone, '1', { expirationTtl: 60 });
        await env.CODES.put(ipKey, String(attempts + 1), { expirationTtl: 3600 });
        return json({ ok: true }, 200, origin);
      }

      const code = String(body.code || '').trim();
      if (!/^\\d{4}$/.test(code)) return json({ ok: false, err: '4 xonali kodni kiriting' }, 400, origin);
      const raw = await env.CODES.get('c:' + phone);
      if (!raw) return json({ ok: false, err: 'Kod muddati tugadi. Qaytadan oling' }, 400, origin);
      const record = JSON.parse(raw);
      if (record.attempts >= 5) {
        await env.CODES.delete('c:' + phone);
        return json({ ok: false, err: 'Urinishlar tugadi. Yangi kod oling' }, 429, origin);
      }
      const supplied = await hmac(env.SESSION_SECRET, phone + ':' + code);
      if (!safeEqual(supplied, record.hash)) {
        record.attempts++;
        await env.CODES.put('c:' + phone, JSON.stringify(record), { expirationTtl: 300 });
        return json({ ok: false, err: 'Kod noto‘g‘ri' }, 400, origin);
      }
      await env.CODES.delete('c:' + phone);
      const firebaseToken = await fbToken(env, 'p' + phone.replace('+', ''));
      const expires = Date.now() + 90 * 24 * 60 * 60 * 1000;
      const session = phone + '.' + expires + '.' + await hmac(env.SESSION_SECRET, phone + '.' + expires);
      return json({ ok: true, token: session, fbToken: firebaseToken }, 200, origin);
    } catch (error) {
      console.error('Voy Voye Worker error:', error && error.message);
      return json({ ok: false, err: 'Server sozlamasi yoki tashqi xizmatda xatolik. Cloudflare Logs’ni tekshiring' }, 500, origin);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(weeklyReport(env).catch(error => {
      console.error('Weekly report failed:', error && error.message);
    }));
  }
};