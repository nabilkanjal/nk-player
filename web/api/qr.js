// NK Player QR-login relay (v2.2.28 / Tizen v1.4.3).
//
// The TV shows a QR with a 128-bit random session code and its
// ephemeral ECDH public key. The phone page encrypts the
// credentials to that key (AES-256-GCM) and POSTs only
// ciphertext here. This endpoint keeps the blob in memory for
// at most 3 minutes and deletes it on first read; it never
// sees or logs plaintext credentials. Single-use: a second
// submit for the same code is rejected.
//
// Storage note (honest limitation): the store is in-memory
// per serverless instance. Vercel usually reuses a warm
// instance for this function, and the TV polls every 2 s for
// 3 minutes, so submit->poll normally lands on the same
// instance; it is not guaranteed across cold starts or
// instance churn. The TV regenerates a fresh code on expiry
// and manual login always remains available.
'use strict';

const TTL_MS = 180000;
const CODE_RE = /^[a-f0-9]{32}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_BODY = 8192;
const MAX_CT = 4096;

function store() {
  if (!globalThis.__nkQrStore) globalThis.__nkQrStore = new Map();
  return globalThis.__nkQrStore;
}
function rateStore() {
  if (!globalThis.__nkQrRate) globalThis.__nkQrRate = new Map();
  return globalThis.__nkQrRate;
}

function sweep(now, exceptCode) {
  const s = store();
  for (const [k, v] of s) if (v.exp <= now && k !== exceptCode) s.delete(k);
}

function rateLimited(ip, bucket, limit, now) {
  const r = rateStore();
  const key = bucket + ':' + ip;
  const arr = (r.get(key) || []).filter(t => now - t < 60000);
  if (arr.length >= limit) { r.set(key, arr); return true; }
  arr.push(now);
  r.set(key, arr);
  if (r.size > 5000) r.clear();
  return false;
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd) return fwd.split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function send(res, status, obj) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}

function readBody(req) {
  return new Promise(resolve => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY) { resolve(null); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(null));
  });
}

function validBlob(body) {
  if (!body || typeof body !== 'object') return false;
  const { code, epk, iv, ct } = body;
  if (typeof code !== 'string' || !CODE_RE.test(code)) return false;
  if (typeof ct !== 'string' || ct.length === 0 || ct.length > MAX_CT || !B64URL_RE.test(ct)) return false;
  // epk/iv are present for end-to-end-encrypted submissions;
  // both empty is the legacy plaintext fallback (older TV
  // runtimes without WebCrypto ECDH). Mixed shapes are invalid.
  const hasEpk = typeof epk === 'string' && epk.length > 0;
  const hasIv = typeof iv === 'string' && iv.length > 0;
  if (hasEpk !== hasIv) return false;
  if (hasEpk) {
    if (!B64URL_RE.test(epk) || !B64URL_RE.test(iv)) return false;
    try {
      if (Buffer.from(epk, 'base64url').length !== 65) return false;
      if (Buffer.from(iv, 'base64url').length !== 12) return false;
    } catch (e) { return false; }
  }
  return true;
}

module.exports = async function handler(req, res) {
  const now = Date.now();
  const ip = clientIp(req);

  sweep(now, req.method === 'GET' ? new URL(req.url, 'https://nkplayer.vercel.app').searchParams.get('c') : null);

  if (req.method === 'POST') {
    if (rateLimited(ip, 'submit', 20, now)) return send(res, 429, { error: 'rate_limited' });
    const raw = await readBody(req);
    let body = null;
    try { body = raw ? JSON.parse(raw) : null; } catch (e) { body = null; }
    if (!validBlob(body)) return send(res, 400, { error: 'invalid' });
    const s = store();
    const existing = s.get(body.code);
    if (existing && existing.exp > now) return send(res, 409, { error: 'already_submitted' });
    s.set(body.code, {
      epk: typeof body.epk === 'string' ? body.epk : '',
      iv: typeof body.iv === 'string' ? body.iv : '',
      ct: body.ct,
      exp: now + TTL_MS
    });
    return send(res, 200, { ok: true });
  }

  if (req.method === 'GET') {
    if (rateLimited(ip, 'poll', 180, now)) return send(res, 429, { error: 'rate_limited' });
    const url = new URL(req.url, 'https://nkplayer.vercel.app');
    const code = url.searchParams.get('c') || '';
    if (!CODE_RE.test(code)) return send(res, 400, { error: 'invalid' });
    const s = store();
    const entry = s.get(code);
    if (!entry) return send(res, 404, { error: 'not_found' });
    s.delete(code); // single-use: consumed on first read
    if (entry.exp <= now) return send(res, 410, { error: 'expired' });
    return send(res, 200, { epk: entry.epk, iv: entry.iv, ct: entry.ct });
  }

  return send(res, 405, { error: 'method_not_allowed' });
};

// Exported for the local test harness.
module.exports._test = { store, TTL_MS, validBlob };
