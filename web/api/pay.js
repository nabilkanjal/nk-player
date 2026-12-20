// NK Player PayPal checkout (v2.2.28): 5.00 EUR / 1 year.
//
// POST {action:"create", deviceHash}
//   -> creates a PayPal order, stores a payment session,
//      returns {sessionId, approvalUrl}.
// GET ?session=<id>
//   -> polls the order; when APPROVED captures it
//      server-side, verifies COMPLETED + 5.00 EUR, issues
//      an activation code bound to the device (2 devices),
//      returns {status:"captured", code, activationDays}.
// GET ?device=<deviceHash>
//   -> latest session for the device (TV polling).
//
// Credentials come from env PAYPAL_CLIENT_ID /
// PAYPAL_SECRET (set via the Secure Vault flow, never in
// code). PAYPAL_ENV=sandbox|live. PAYPAL_API_BASE overrides
// the API host for the local test harness.
'use strict';

const crypto = require('crypto');
const store = require('./_store');
const lib = require('./_lib');

async function paypalEnv() {
  const setting = await store.get('admin:paypalEnv');
  if (setting && (setting.env === 'sandbox' || setting.env === 'live')) {
    return setting.env;
  }
  return process.env.PAYPAL_ENV === 'live' ? 'live' : 'sandbox';
}

function paypalCreds(env) {
  if (env === 'live') {
    return {
      id: process.env.PAYPAL_LIVE_CLIENT_ID || process.env.PAYPAL_CLIENT_ID || '',
      secret: process.env.PAYPAL_LIVE_SECRET || process.env.PAYPAL_SECRET || ''
    };
  }
  return {
    id: process.env.PAYPAL_SANDBOX_CLIENT_ID || process.env.PAYPAL_CLIENT_ID || '',
    secret: process.env.PAYPAL_SANDBOX_SECRET || process.env.PAYPAL_SECRET || ''
  };
}

function paypalBase(env) {
  if (process.env.PAYPAL_API_BASE) return process.env.PAYPAL_API_BASE;
  return env === 'live'
    ? 'https://api-m.paypal.com'
    : 'https://api-m.sandbox.paypal.com';
}

async function paypalConfigured() {
  const env = await paypalEnv();
  const creds = paypalCreds(env);
  return !!(creds.id && creds.secret);
}

let tokenCache = { token: '', exp: 0 };

async function paypalToken() {
  const now = Date.now();
  const env = await paypalEnv();
  if (tokenCache.token && tokenCache.env === env && tokenCache.exp > now + 30000) {
    return tokenCache.token;
  }
  const creds = paypalCreds(env);
  const auth = Buffer.from(creds.id + ':' + creds.secret).toString('base64');
  const r = await fetch(paypalBase(env) + '/v1/oauth2/token', {
    method: 'POST',
    headers: {
      Authorization: 'Basic ' + auth,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: 'grant_type=client_credentials'
  });
  if (!r.ok) throw new Error('paypal_auth_' + r.status);
  const j = await r.json();
  tokenCache = { token: j.access_token, env, exp: now + (j.expires_in || 300) * 1000 };
  return tokenCache.token;
}

async function paypalCall(method, path, bodyObj) {
  const token = await paypalToken();
  const env = await paypalEnv();
  const r = await fetch(paypalBase(env) + path, {
    method,
    headers: {
      Authorization: 'Bearer ' + token,
      'Content-Type': 'application/json'
    },
    body: bodyObj ? JSON.stringify(bodyObj) : undefined
  });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (e) { /* keep null */ }
  return { status: r.status, json };
}

async function getSession(sessionId) {
  return store.get('pay:' + sessionId);
}

async function saveSession(session) {
  await store.set('pay:' + session.sessionId, session);
  await store.sadd('pays:index', session.sessionId);
}

async function createOrder(deviceHash, req, now) {
  const sessionId = crypto.randomBytes(16).toString('hex');
  const origin = 'https://nkplayer.vercel.app';
  const { status, json } = await paypalCall('POST', '/v2/checkout/orders', {
    intent: 'CAPTURE',
    purchase_units: [{
      amount: { currency_code: 'EUR', value: lib.PRICE_EUR },
      description: 'NK Player — 1 año'
    }],
    // Guest card checkout (Visa/Mastercard without a PayPal
    // account): UNRESTRICTED funding keeps the card option
    // on the hosted page; NO_SHIPPING for a digital code.
    // (The merchant account must also have "PayPal account
    // optional" enabled in PayPal settings.)
    payment_source: {
      paypal: {
        experience_context: {
          payment_method_preference: 'UNRESTRICTED',
          brand_name: 'NK Player',
          locale: 'es-ES',
          landing_page: 'LOGIN',
          shipping_preference: 'NO_SHIPPING',
          user_action: 'PAY_NOW',
          return_url: origin + '/pay-return.html?session=' + sessionId,
          cancel_url: origin + '/pay-return.html?session=' + sessionId + '&cancelled=1'
        }
      }
    }
  });
  if (status !== 201 || !json || !json.id) {
    return { error: 'paypal_create_failed', status };
  }
  const approve = (json.links || []).find(l => l.rel === 'approve');
  const env = await paypalEnv();
  const session = {
    sessionId,
    deviceHash,
    orderId: json.id,
    sandbox: env === 'sandbox',
    status: 'CREATED',
    code: '',
    codeHash: '',
    amount: lib.PRICE_EUR,
    currency: 'EUR',
    payerName: '',
    payerEmail: '',
    createdAt: now,
    capturedAt: 0
  };
  await saveSession(session);
  return { sessionId, approvalUrl: approve ? approve.href : '', sandbox: env === 'sandbox' };
}

async function captureIfApproved(session, now) {
  const got = await paypalCall('GET', '/v2/checkout/orders/' + session.orderId);
  if (got.status !== 200 || !got.json) return { error: 'paypal_status_failed' };
  const order = got.json;
  let finalOrder = order;
  if (order.status === 'COMPLETED') {
    // Already captured (e.g. double poll): fall through to issue.
  } else if (order.status === 'APPROVED') {
    const cap = await paypalCall(
      'POST', '/v2/checkout/orders/' + session.orderId + '/capture', {}
    );
    if (cap.status !== 201 && cap.status !== 200) {
      return { error: 'paypal_capture_failed', status: cap.status };
    }
    if (!cap.json || cap.json.status !== 'COMPLETED') {
      return { error: 'paypal_not_completed' };
    }
    finalOrder = cap.json;
  } else {
    session.status = order.status || 'CREATED';
    await saveSession(session);
    return { status: session.status };
  }
  // Verify amount/currency from the order itself.
  const unit = (finalOrder.purchase_units || [])[0] || {};
  const amount = (unit.amount || {}).value;
  const currency = (unit.amount || {}).currency_code;
  if (amount !== lib.PRICE_EUR || currency !== 'EUR') {
    session.status = 'AMOUNT_MISMATCH';
    await saveSession(session);
    return { error: 'amount_mismatch' };
  }
  const payer = finalOrder.payer || {};
  session.payerEmail = payer.email_address || '';
  session.payerName = payer.name
    ? [payer.name.given_name, payer.name.surname].filter(Boolean).join(' ')
    : '';
  // Funding source for the admin payments list: guest card
  // payments carry payment_source.card (name on card when
  // PayPal has no payer name).
  const ps = finalOrder.payment_source || {};
  if (ps.card) {
    session.funding = 'card';
    if (!session.payerName && ps.card.name) session.payerName = ps.card.name;
    session.cardLastDigits = ps.card.last_digits || '';
    session.cardBrand = ps.card.brand || '';
  } else if (ps.paypal) {
    session.funding = 'paypal';
  } else {
    session.funding = session.funding || 'unknown';
  }
  session.capturedAt = now;
  session.status = 'CAPTURED';
  const issued = await lib.issueCode({
    deviceHash: session.deviceHash,
    clientName: session.payerName || session.payerEmail,
    days: 365,
    maxDevices: 2,
    source: session.sandbox ? 'paypal_sandbox' : 'paypal',
    sandbox: !!session.sandbox,
    paymentId: session.orderId
  }, now);
  session.code = issued.plain;
  session.codeHash = issued.code.codeHash;
  await saveSession(session);
  return { status: 'CAPTURED', code: issued.plain };
}

async function handler(req, res) {
  const now = Date.now();
  const url = new URL(req.url, 'https://nkplayer.vercel.app');
  if (req.method === 'POST') {
    if (lib.rateLimited(lib.clientIp(req), 'pay', 20, now)) {
      return lib.send(res, 429, { error: 'rate_limited' });
    }
    const body = await lib.readBody(req);
    if (!body || body.action !== 'create' || !lib.isValidDeviceHash(body.deviceHash)) {
      return lib.send(res, 400, { error: 'bad_request' });
    }
    if (!store.storageReady()) {
      return lib.send(res, 503, { error: 'storage_not_configured' });
    }
    if (!(await paypalConfigured())) {
      return lib.send(res, 503, { error: 'paypal_not_configured' });
    }
    await lib.ensureDevice(body.deviceHash, null, now);
    try {
      const out = await createOrder(body.deviceHash, req, now);
      if (out.error) return lib.send(res, 502, out);
      return lib.send(res, 200, { ok: true, ...out });
    } catch (e) {
      return lib.send(res, 502, { error: 'paypal_error', detail: String(e.message || e) });
    }
  }
  if (req.method === 'GET') {
    if (lib.rateLimited(lib.clientIp(req), 'paypoll', 180, now)) {
      return lib.send(res, 429, { error: 'rate_limited' });
    }
    let session = null;
    const sessionId = url.searchParams.get('session') || '';
    const deviceHash = url.searchParams.get('device') || '';
    if (sessionId) {
      session = await getSession(sessionId);
    } else if (lib.isValidDeviceHash(deviceHash)) {
      const ids = await store.smembers('pays:index');
      for (const id of ids) {
        const s = await getSession(id);
        if (s && s.deviceHash === deviceHash && (!session || s.createdAt > session.createdAt)) {
          session = s;
        }
      }
    }
    if (!session) return lib.send(res, 404, { error: 'session_not_found' });
    if (session.status === 'CAPTURED') {
      return lib.send(res, 200, {
        ok: true, status: 'CAPTURED', code: session.code,
        sandbox: !!session.sandbox,
        activationDays: 365, sessionId: session.sessionId
      });
    }
    if (!(await paypalConfigured())) {
      return lib.send(res, 503, { error: 'paypal_not_configured' });
    }
    try {
      const out = await captureIfApproved(session, now);
      if (out.error) return lib.send(res, 502, out);
      if (out.status === 'CAPTURED') {
        return lib.send(res, 200, {
          ok: true, status: 'CAPTURED', code: out.code,
          sandbox: !!session.sandbox,
          activationDays: 365, sessionId: session.sessionId
        });
      }
      return lib.send(res, 200, {
        ok: true, status: out.status || session.status, sessionId: session.sessionId
      });
    } catch (e) {
      return lib.send(res, 502, { error: 'paypal_error', detail: String(e.message || e) });
    }
  }
  return lib.send(res, 405, { error: 'method' });
}

module.exports = handler;
module.exports._test = { handler, captureIfApproved, createOrder, paypalConfigured };
