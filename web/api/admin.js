// NK Player admin API (v2.2.28) — shared by the in-app
// admin (Android + Tizen) and the web admin page.
//
// Auth: admin PIN verified server-side. The PIN hash comes
// from KV (admin:pinhash, set by first-run setup or
// changePin) or env NK_ADMIN_PIN_SHA256. Login is
// rate-limited with a store-backed lockout (5 failures ->
// 15 min). A successful login returns a session token
// (stored hashed) that auto-locks after 5 minutes idle.
// Every data action requires "Authorization: Bearer <token>".
//
// POST {action: "status"|"setup"|"login"|"changePin"|
//   "stats"|"devices"|"deviceLabel"|"payments"|"codes"|
//   "generate"|"revoke"|"extend"|"unbind"|"resetBindings"|
//   "trials"|"logout", ...}
'use strict';

const crypto = require('crypto');
const store = require('./_store');
const lib = require('./_lib');
const stripe = require('./_stripe');

const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const SESSION_IDLE_MS = 5 * 60 * 1000;

async function pinHashConfigured() {
  const stored = await store.get('admin:pinhash');
  if (stored && stored.hash) return stored.hash;
  return process.env.NK_ADMIN_PIN_SHA256 || '';
}

async function checkLock(ip, now) {
  const rec = await store.get('admin:lock:' + lib.sha256Hex(ip));
  if (rec && rec.lockedUntil > now) return rec.lockedUntil;
  return 0;
}

async function recordFail(ip, now) {
  const key = 'admin:lock:' + lib.sha256Hex(ip);
  const rec = (await store.get(key)) || { fails: 0, lockedUntil: 0 };
  rec.fails += 1;
  if (rec.fails >= MAX_FAILS) {
    rec.lockedUntil = now + LOCK_MS;
    rec.fails = 0;
  }
  await store.set(key, rec);
  return rec.lockedUntil;
}

async function clearFails(ip) {
  await store.del('admin:lock:' + lib.sha256Hex(ip));
}

async function newSession(now) {
  const token = crypto.randomBytes(32).toString('hex');
  await store.set('admin:session:' + lib.sha256Hex(token), {
    createdAt: now, lastSeen: now
  });
  return token;
}

async function requireSession(req, now) {
  const auth = req.headers['authorization'] || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return null;
  const key = 'admin:session:' + lib.sha256Hex(token);
  const session = await store.get(key);
  if (!session) return null;
  if (now - session.lastSeen > SESSION_IDLE_MS) {
    await store.del(key);
    return null;
  }
  session.lastSeen = now;
  await store.set(key, session);
  return session;
}

async function allDevices(now) {
  const hashes = await store.smembers('devices:index');
  const out = [];
  for (const h of hashes) {
    const dev = await lib.getDevice(h);
    if (dev) out.push(dev);
  }
  out.sort((a, b) => b.lastSeen - a.lastSeen);
  return out;
}

async function allCodes() {
  const hashes = await store.smembers('codes:index');
  const out = [];
  for (const h of hashes) {
    const code = await lib.getCode(h);
    if (code) out.push(code);
  }
  out.sort((a, b) => b.createdAt - a.createdAt);
  return out;
}

async function allPayments() {
  const ids = await store.smembers('pays:index');
  const out = [];
  for (const id of ids) {
    const s = await store.get('pay:' + id);
    if (s) out.push(s);
  }
  out.sort((a, b) => b.createdAt - a.createdAt);
  return out;
}

async function codeWithDevices(code, now) {
  const pub = lib.publicCode(code, now);
  for (const d of pub.devices) {
    const dev = await lib.getDevice(d.hash);
    d.displayId = dev ? (dev.displayId || '') : '';
    d.label = dev ? (dev.label || '') : '';
    d.platform = dev ? (dev.platform || '') : '';
    d.model = dev ? (dev.model || '') : '';
  }
  return pub;
}

async function handler(req, res) {
  const now = Date.now();
  if (req.method !== 'POST') return lib.send(res, 405, { error: 'method' });
  const ip = lib.clientIp(req);
  const body = await lib.readBody(req);
  if (!body || !body.action) return lib.send(res, 400, { error: 'bad_request' });
  const action = body.action;

  if (action === 'status') {
    const hash = await pinHashConfigured();
    return lib.send(res, 200, {
      ok: true, pinConfigured: !!hash,
      persistent: store.PERSISTENT, storageReady: store.storageReady()
    });
  }

  if (action === 'setup') {
    const existing = await pinHashConfigured();
    if (existing) return lib.send(res, 403, { error: 'already_configured' });
    const setupToken = process.env.NK_ADMIN_SETUP_TOKEN || '';
    if (!setupToken || !lib.timingSafeEq(body.setupToken || '', setupToken)) {
      return lib.send(res, 403, { error: 'setup_not_allowed' });
    }
    const pin = String(body.pin || '');
    if (!/^\d{4,12}$/.test(pin)) return lib.send(res, 400, { error: 'bad_pin' });
    await store.set('admin:pinhash', { hash: lib.sha256Hex(pin), setAt: now });
    return lib.send(res, 200, { ok: true });
  }

  if (action === 'login') {
    const lockedUntil = await checkLock(ip, now);
    if (lockedUntil) {
      return lib.send(res, 423, { error: 'locked', lockedUntil });
    }
    const hash = await pinHashConfigured();
    if (!hash) return lib.send(res, 503, { error: 'pin_not_configured' });
    const pin = String(body.pin || '');
    if (!lib.timingSafeEq(lib.sha256Hex(pin), hash)) {
      const until = await recordFail(ip, now);
      return lib.send(res, 401, {
        error: 'bad_pin', lockedUntil: until || 0
      });
    }
    await clearFails(ip);
    const token = await newSession(now);
    return lib.send(res, 200, { ok: true, token, idleMs: SESSION_IDLE_MS });
  }

  // Everything below needs a live admin session.
  const session = await requireSession(req, now);
  if (!session) return lib.send(res, 401, { error: 'session_expired' });

  if (action === 'logout') {
    const auth = req.headers['authorization'] || '';
    await store.del('admin:session:' + lib.sha256Hex(auth.slice(7)));
    return lib.send(res, 200, { ok: true });
  }

  if (action === 'changePin') {
    const hash = await pinHashConfigured();
    if (!lib.timingSafeEq(lib.sha256Hex(String(body.currentPin || '')), hash)) {
      return lib.send(res, 401, { error: 'bad_pin' });
    }
    const pin = String(body.newPin || '');
    if (!/^\d{4,12}$/.test(pin)) return lib.send(res, 400, { error: 'bad_pin' });
    await store.set('admin:pinhash', { hash: lib.sha256Hex(pin), setAt: now });
    return lib.send(res, 200, { ok: true });
  }

  if (action === 'stats') {
    const devices = await allDevices(now);
    const codes = await allCodes();
    const pays = await allPayments();
    const monthStart = new Date(now);
    monthStart.setUTCDate(1);
    monthStart.setUTCHours(0, 0, 0, 0);
    const isPaid = p => p.status === 'PAID' || p.status === 'CAPTURED';
    const income = pays
      .filter(p => isPaid(p) && p.capturedAt >= monthStart.getTime())
      .reduce((sum, p) => sum + parseFloat(p.amount || '0'), 0);
    const stripeMode = await stripe.stripeMode();
    return lib.send(res, 200, {
      ok: true,
      stripeMode,
      stripeConfigured: await stripe.stripeConfigured(),
      activeClients: devices.filter(d => d.activationUntil > now).length,
      incomeThisMonth: Math.round(income * 100) / 100,
      currency: 'EUR',
      activeCodes: codes.filter(c => lib.publicCode(c, now).active).length,
      trialsRunning: devices.filter(d => lib.deviceStatus(d, now).status === 'trial').length,
      totalDevices: devices.length,
      newDevices: devices.filter(d => !d.adminSeen).length,
      totalPayments: pays.filter(isPaid).length
    });
  }

  if (action === 'devices') {
    const devices = await allDevices(now);
    const out = [];
    for (const dev of devices) {
      const pub = lib.publicDevice(dev, now);
      if (dev.codeHash) {
        const code = await lib.getCode(dev.codeHash);
        pub.codeDisplay = code ? lib.publicCode(code, now).display : '';
        pub.clientName = code ? (code.clientName || '') : '';
      } else {
        pub.codeDisplay = '';
        pub.clientName = '';
      }
      out.push(pub);
    }
    // Viewing the list marks devices as seen (highlight clears).
    for (const dev of devices) {
      if (!dev.adminSeen) {
        dev.adminSeen = true;
        await lib.saveDevice(dev);
      }
    }
    return lib.send(res, 200, { ok: true, devices: out });
  }

  if (action === 'deviceLabel') {
    if (!lib.isValidDeviceHash(body.deviceHash)) {
      return lib.send(res, 400, { error: 'bad_device' });
    }
    const dev = await lib.getDevice(body.deviceHash);
    if (!dev) return lib.send(res, 404, { error: 'device_not_found' });
    dev.label = String(body.label || '').slice(0, 96);
    dev.adminSeen = true;
    await lib.saveDevice(dev);
    return lib.send(res, 200, { ok: true, device: lib.publicDevice(dev, now) });
  }

  if (action === 'payments') {
    const pays = await allPayments();
    const out = [];
    for (const p of pays) {
      const dev = await lib.getDevice(p.deviceHash);
      const code = p.codeHash ? await lib.getCode(p.codeHash) : null;
      out.push({
        sessionId: p.sessionId,
        orderId: p.orderId,
        provider: p.provider || 'paypal',
        stripeSessionId: p.stripeSessionId || '',
        paymentIntentId: p.paymentIntentId || '',
        status: p.status,
        amount: p.amount,
        currency: p.currency,
        payerName: p.payerName || '',
        payerEmail: p.payerEmail || '',
        funding: p.funding || '',
        cardBrand: p.cardBrand || '',
        cardLastDigits: p.cardLastDigits || '',
        createdAt: p.createdAt,
        capturedAt: p.capturedAt,
        deviceHash: p.deviceHash,
        displayId: dev ? (dev.displayId || '') : '',
        sandbox: !!p.sandbox,
        codeDisplay: code ? lib.publicCode(code, now).display : '',
        codeHash: p.codeHash || ''
      });
    }
    return lib.send(res, 200, { ok: true, payments: out });
  }

  if (action === 'codes') {
    const codes = await allCodes();
    const out = [];
    for (const code of codes) out.push(await codeWithDevices(code, now));
    return lib.send(res, 200, { ok: true, codes: out });
  }

  if (action === 'generate') {
    if (!store.storageReady()) {
      return lib.send(res, 503, { error: 'storage_not_configured' });
    }
    const issued = await lib.issueCode({
      clientName: body.clientName || '',
      days: body.days || 365,
      maxDevices: body.maxDevices || 2,
      deviceHash: lib.isValidDeviceHash(body.deviceHash || '') ? body.deviceHash : '',
      source: 'manual'
    }, now);
    return lib.send(res, 200, {
      ok: true,
      code: issued.plain,
      codeRecord: await codeWithDevices(issued.code, now)
    });
  }

  if (action === 'revoke') {
    const code = await lib.getCode(String(body.codeHash || ''));
    if (!code) return lib.send(res, 404, { error: 'code_not_found' });
    code.revoked = true;
    await lib.saveCode(code);
    for (const d of code.devices || []) {
      const dev = await lib.getDevice(d.hash);
      if (dev && dev.codeHash === code.codeHash) {
        dev.activationUntil = 0;
        dev.codeHash = '';
        await lib.saveDevice(dev);
      }
    }
    return lib.send(res, 200, { ok: true, codeRecord: await codeWithDevices(code, now) });
  }

  if (action === 'extend') {
    const code = await lib.getCode(String(body.codeHash || ''));
    if (!code) return lib.send(res, 404, { error: 'code_not_found' });
    const days = Math.max(1, Math.min(3650, parseInt(body.days, 10) || 365));
    code.days += days;
    for (const d of code.devices || []) {
      if (d.activatedAt) {
        d.activationUntil = Math.max(now, d.activationUntil || 0) + days * lib.DAY_MS;
        const dev = await lib.getDevice(d.hash);
        if (dev && dev.codeHash === code.codeHash) {
          dev.activationUntil = d.activationUntil;
          await lib.saveDevice(dev);
        }
      }
    }
    code.activationUntil = (code.devices || []).reduce(
      (m, d) => Math.max(m, d.activationUntil || 0), 0
    );
    await lib.saveCode(code);
    return lib.send(res, 200, { ok: true, codeRecord: await codeWithDevices(code, now) });
  }

  if (action === 'unbind') {
    const code = await lib.getCode(String(body.codeHash || ''));
    if (!code) return lib.send(res, 404, { error: 'code_not_found' });
    const target = String(body.deviceHash || '');
    code.devices = (code.devices || []).filter(d => d.hash !== target);
    await lib.saveCode(code);
    const dev = await lib.getDevice(target);
    if (dev && dev.codeHash === code.codeHash) {
      dev.activationUntil = 0;
      dev.codeHash = '';
      await lib.saveDevice(dev);
    }
    return lib.send(res, 200, { ok: true, codeRecord: await codeWithDevices(code, now) });
  }

  if (action === 'resetBindings') {
    const code = await lib.getCode(String(body.codeHash || ''));
    if (!code) return lib.send(res, 404, { error: 'code_not_found' });
    for (const d of code.devices || []) {
      const dev = await lib.getDevice(d.hash);
      if (dev && dev.codeHash === code.codeHash) {
        dev.activationUntil = 0;
        dev.codeHash = '';
        await lib.saveDevice(dev);
      }
    }
    code.devices = [];
    code.activatedAt = 0;
    code.activationUntil = 0;
    await lib.saveCode(code);
    return lib.send(res, 200, { ok: true, codeRecord: await codeWithDevices(code, now) });
  }

  if (action === 'stripeEnv') {
    const env = body.env === 'live' ? 'live' : 'test';
    await store.set('admin:stripeEnv', { env, setAt: now });
    return lib.send(res, 200, {
      ok: true, stripeMode: env,
      stripeConfigured: await stripe.stripeConfigured()
    });
  }

  // ---- Saldo (Stripe balance + manual payouts) ----

  if (action === 'balance') {
    if (!(await stripe.stripeConfigured())) {
      return lib.send(res, 200, { ok: true, configured: false });
    }
    try {
      const { status, json, mode } = await stripe.stripeCall('GET', '/v1/balance');
      if (status !== 200 || !json) {
        return lib.send(res, 502, { error: 'stripe_balance_failed', status });
      }
      const eur = list => {
        const e = (list || []).find(x => (x.currency || '').toLowerCase() === 'eur');
        return e ? e.amount : 0;
      };
      const availableCents = eur(json.available);
      const pendingCents = eur(json.pending);
      return lib.send(res, 200, {
        ok: true,
        configured: true,
        mode,
        availableCents,
        pendingCents,
        available: Math.round(availableCents) / 100,
        pending: Math.round(pendingCents) / 100,
        currency: 'EUR'
      });
    } catch (e) {
      return lib.send(res, 502, { error: 'stripe_error', detail: String(e.message || e) });
    }
  }

  if (action === 'payout') {
    if (!(await stripe.stripeConfigured())) {
      return lib.send(res, 200, { ok: true, configured: false });
    }
    try {
      // Amount: explicit cents or the full available EUR balance.
      let amountCents = parseInt(body.amountCents, 10) || 0;
      if (!amountCents) {
        const bal = await stripe.stripeCall('GET', '/v1/balance');
        const e = bal.json && (bal.json.available || [])
          .find(x => (x.currency || '').toLowerCase() === 'eur');
        amountCents = e ? e.amount : 0;
      }
      if (!amountCents || amountCents <= 0) {
        return lib.send(res, 400, {
          error: 'insufficient_funds',
          message: 'No hay saldo disponible para retirar todavía.'
        });
      }
      const { status, json, mode } = await stripe.stripeCall('POST', '/v1/payouts', {
        amount: amountCents,
        currency: 'eur'
      });
      if ((status !== 200 && status !== 201) || !json || !json.id) {
        const errCode = json && json.error && json.error.code;
        if (errCode === 'balance_insufficient' || status === 402) {
          return lib.send(res, 400, {
            error: 'insufficient_funds',
            message: 'Saldo insuficiente: el dinero aún está pendiente en Stripe.'
          });
        }
        return lib.send(res, 502, {
          error: 'stripe_payout_failed', status,
          message: 'Stripe rechazó la retirada. Revisa tu cuenta bancaria en Stripe.'
        });
      }
      const record = {
        id: json.id,
        amountCents: json.amount,
        amount: Math.round(json.amount) / 100,
        currency: (json.currency || 'eur').toUpperCase(),
        status: json.status || 'pending',
        arrivalDate: json.arrival_date ? json.arrival_date * 1000 : 0,
        createdAt: now,
        test: mode === 'test'
      };
      await store.set('payout:' + record.id, record);
      await store.sadd('payouts:index', record.id);
      return lib.send(res, 200, { ok: true, payout: record });
    } catch (e) {
      return lib.send(res, 502, { error: 'stripe_error', detail: String(e.message || e) });
    }
  }

  if (action === 'payouts') {
    if (!(await stripe.stripeConfigured())) {
      return lib.send(res, 200, { ok: true, configured: false, payouts: [] });
    }
    try {
      const { status, json } = await stripe.stripeCall(
        'GET', '/v1/payouts', { limit: 20 }
      );
      if (status === 200 && json && Array.isArray(json.data)) {
        const out = json.data.map(p => ({
          id: p.id,
          amountCents: p.amount,
          amount: Math.round(p.amount) / 100,
          currency: (p.currency || 'eur').toUpperCase(),
          status: p.status || '',
          arrivalDate: p.arrival_date ? p.arrival_date * 1000 : 0,
          createdAt: p.created ? p.created * 1000 : 0,
          test: !p.livemode
        }));
        return lib.send(res, 200, { ok: true, configured: true, payouts: out });
      }
      // Fall back to locally recorded payouts.
      const ids = await store.smembers('payouts:index');
      const out = [];
      for (const id of ids) {
        const rec = await store.get('payout:' + id);
        if (rec) out.push(rec);
      }
      out.sort((a, b) => b.createdAt - a.createdAt);
      return lib.send(res, 200, { ok: true, configured: true, payouts: out });
    } catch (e) {
      return lib.send(res, 502, { error: 'stripe_error', detail: String(e.message || e) });
    }
  }

  if (action === 'deviceTestFlag') {
    if (!lib.isValidDeviceHash(body.deviceHash)) {
      return lib.send(res, 400, { error: 'bad_device' });
    }
    const dev = await lib.getDevice(body.deviceHash);
    if (!dev) return lib.send(res, 404, { error: 'device_not_found' });
    dev.testDevice = !!body.test;
    await lib.saveDevice(dev);
    return lib.send(res, 200, { ok: true, device: lib.publicDevice(dev, now) });
  }

  // Test actions work only on devices flagged as test
  // devices, so real clients are never affected.
  if (action === 'testExpire' || action === 'testResetTrial') {
    if (!lib.isValidDeviceHash(body.deviceHash)) {
      return lib.send(res, 400, { error: 'bad_device' });
    }
    const dev = await lib.getDevice(body.deviceHash);
    if (!dev) return lib.send(res, 404, { error: 'device_not_found' });
    if (!dev.testDevice) return lib.send(res, 403, { error: 'not_test_device' });
    if (action === 'testExpire') {
      dev.trialStart = now - (lib.TRIAL_DAYS + 1) * lib.DAY_MS;
      dev.activationUntil = 0;
      dev.codeHash = '';
    } else {
      dev.trialStart = now;
      dev.activationUntil = 0;
      dev.codeHash = '';
    }
    await lib.saveDevice(dev);
    return lib.send(res, 200, { ok: true, device: lib.publicDevice(dev, now) });
  }

  if (action === 'trials') {
    const devices = await allDevices(now);
    const out = devices
      .filter(d => lib.deviceStatus(d, now).status === 'trial')
      .map(d => lib.publicDevice(d, now));
    return lib.send(res, 200, { ok: true, trials: out });
  }

  return lib.send(res, 400, { error: 'unknown_action' });
}

module.exports = handler;
module.exports._test = { handler, SESSION_IDLE_MS, MAX_FAILS, LOCK_MS };
