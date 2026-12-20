// Shared helpers for NK Player trial/activation/admin APIs.
'use strict';

const crypto = require('crypto');
const store = require('./_store');

const TRIAL_DAYS = 7;
const DAY_MS = 86400000;
const PRICE_EUR = '5.00';
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // no 0/O/1/I/L
const HASH_RE = /^[a-f0-9]{64}$/;

function sha256Hex(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function timingSafeEq(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function send(res, status, obj) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}

function readBody(req, maxBytes) {
  const limit = maxBytes || 16384;
  return new Promise(resolve => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) { resolve(null); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch (e) { resolve(null); }
    });
    req.on('error', () => resolve(null));
  });
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd) return fwd.split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

// Light per-IP rate limit (in-memory per instance; the admin
// PIN lockout below is store-backed).
function rateStore() {
  if (!globalThis.__nkRate) globalThis.__nkRate = new Map();
  return globalThis.__nkRate;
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

function isValidDeviceHash(h) {
  return typeof h === 'string' && HASH_RE.test(h);
}

// ---- activation codes ----

function generateCode() {
  const bytes = crypto.randomBytes(12);
  let chars = '';
  for (let i = 0; i < 12; i++) chars += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  return 'NK-' + chars.slice(0, 4) + '-' + chars.slice(4, 8) + '-' + chars.slice(8, 12);
}

function normalizeCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function codeHashOf(code) {
  return sha256Hex(normalizeCode(code));
}

function codeDisplaySuffix(code) {
  const n = normalizeCode(code);
  return n.slice(-4);
}

// ---- devices ----

async function getDevice(hash) {
  return store.get('device:' + hash);
}

async function saveDevice(dev) {
  await store.set('device:' + dev.hash, dev);
  await store.sadd('devices:index', dev.hash);
}

async function ensureDevice(hash, meta, now) {
  let dev = await getDevice(hash);
  if (!dev) {
    dev = {
      hash,
      displayId: '',
      idKind: '',
      platform: '',
      model: '',
      appVersion: '',
      label: '',
      firstSeen: now,
      lastSeen: now,
      trialStart: 0,
      activationUntil: 0,
      codeHash: '',
      adminSeen: false
    };
  }
  if (meta) {
    if (meta.displayId) dev.displayId = String(meta.displayId).slice(0, 64);
    if (meta.idKind) dev.idKind = String(meta.idKind).slice(0, 32);
    if (meta.platform) dev.platform = String(meta.platform).slice(0, 64);
    if (meta.model) dev.model = String(meta.model).slice(0, 96);
    if (meta.appVersion) dev.appVersion = String(meta.appVersion).slice(0, 32);
  }
  dev.lastSeen = now;
  await saveDevice(dev);
  return dev;
}

function deviceStatus(dev, now) {
  if (!dev) return { status: 'unknown', trialEndsAt: 0, daysLeft: 0 };
  if (dev.activationUntil > now) {
    return { status: 'active', trialEndsAt: 0, daysLeft: 0 };
  }
  if (dev.trialStart > 0) {
    const ends = dev.trialStart + TRIAL_DAYS * DAY_MS;
    if (now < ends) {
      return {
        status: 'trial',
        trialEndsAt: ends,
        daysLeft: Math.ceil((ends - now) / DAY_MS)
      };
    }
    return { status: 'expired', trialEndsAt: ends, daysLeft: 0 };
  }
  return { status: 'new', trialEndsAt: 0, daysLeft: 0 };
}

function publicDevice(dev, now) {
  const st = deviceStatus(dev, now);
  return {
    hash: dev.hash,
    displayId: dev.displayId || '',
    idKind: dev.idKind || '',
    platform: dev.platform || '',
    model: dev.model || '',
    appVersion: dev.appVersion || '',
    label: dev.label || '',
    firstSeen: dev.firstSeen,
    lastSeen: dev.lastSeen,
    trialStart: dev.trialStart,
    trialEndsAt: st.trialEndsAt,
    trialDaysLeft: st.daysLeft,
    activationUntil: dev.activationUntil,
    status: st.status,
    codeHash: dev.codeHash || '',
    testDevice: !!dev.testDevice,
    isNew: !dev.adminSeen
  };
}

// ---- codes ----

async function getCode(codeHash) {
  return store.get('code:' + codeHash);
}

async function saveCode(code) {
  await store.set('code:' + code.codeHash, code);
  await store.sadd('codes:index', code.codeHash);
}

async function issueCode(opts, now) {
  const plain = generateCode();
  const code = {
    codeHash: codeHashOf(plain),
    displaySuffix: codeDisplaySuffix(plain),
    // Up to maxDevices devices may bind (default 2: TV + phone).
    devices: opts.deviceHash
      ? [{ hash: opts.deviceHash, activatedAt: 0, activationUntil: 0 }]
      : [],
    maxDevices: Math.max(1, Math.min(10, parseInt(opts.maxDevices, 10) || 2)),
    clientName: String(opts.clientName || '').slice(0, 96),
    days: Math.max(1, Math.min(3650, parseInt(opts.days, 10) || 365)),
    source: opts.source || 'manual',
    sandbox: !!opts.sandbox,
    paymentId: opts.paymentId || '',
    createdAt: now,
    revoked: false,
    activatedAt: 0,
    activationUntil: 0
  };
  await saveCode(code);
  return { plain, code };
}

function publicCode(code, now) {
  const devices = (code.devices || []).map(d => ({
    hash: d.hash,
    activatedAt: d.activatedAt || 0,
    activationUntil: d.activationUntil || 0
  }));
  const maxUntil = devices.reduce((m, d) => Math.max(m, d.activationUntil), 0);
  return {
    codeHash: code.codeHash,
    display: 'NK-••••-••••-' + (code.displaySuffix || '••••'),
    devices,
    maxDevices: code.maxDevices || 2,
    clientName: code.clientName || '',
    days: code.days,
    source: code.source,
    sandbox: !!code.sandbox,
    paymentId: code.paymentId || '',
    createdAt: code.createdAt,
    revoked: !!code.revoked,
    activatedAt: code.activatedAt,
    activationUntil: maxUntil,
    active: !code.revoked && maxUntil > now
  };
}

module.exports = {
  TRIAL_DAYS, DAY_MS, PRICE_EUR,
  sha256Hex, timingSafeEq, send, readBody, clientIp, rateLimited,
  isValidDeviceHash, generateCode, normalizeCode, codeHashOf, codeDisplaySuffix,
  getDevice, saveDevice, ensureDevice, deviceStatus, publicDevice,
  getCode, saveCode, issueCode, publicCode
};
