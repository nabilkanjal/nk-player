// NK Player Stripe helpers (v2.2.30): card-only payments.
//
// Env (set via the Secure Vault flow, never in code):
//   STRIPE_SECRET_KEY          sk_test_… or sk_live_…
//   STRIPE_SECRET_KEY_TEST     optional explicit test key
//   STRIPE_SECRET_KEY_LIVE     optional explicit live key
//   STRIPE_WEBHOOK_SECRET      whsec_… (endpoint secret)
//   STRIPE_WEBHOOK_SECRET_TEST optional explicit test secret
//   STRIPE_WEBHOOK_SECRET_LIVE optional explicit live secret
//   STRIPE_PUBLISHABLE_KEY     pk_test_… / pk_live_…
//   STRIPE_API_BASE            test-harness override only
//
// The admin TEST/LIVE toggle (store admin:stripeEnv) picks
// which key set is used; without a toggle the mode follows
// the STRIPE_SECRET_KEY prefix.
'use strict';

const crypto = require('crypto');
const store = require('./_store');
const lib = require('./_lib');

const PRICE_CENTS = 500; // 5.00 EUR

function keyMode(key) {
  if (!key) return '';
  if (key.startsWith('sk_test_') || key.startsWith('rk_test_')) return 'test';
  if (key.startsWith('sk_live_') || key.startsWith('rk_live_')) return 'live';
  return '';
}

async function stripeMode() {
  const setting = await store.get('admin:stripeEnv');
  if (setting && (setting.env === 'test' || setting.env === 'live')) {
    return setting.env;
  }
  return keyMode(process.env.STRIPE_SECRET_KEY || '') || 'test';
}

function secretKeyFor(mode) {
  if (mode === 'live') {
    return process.env.STRIPE_SECRET_KEY_LIVE ||
      (keyMode(process.env.STRIPE_SECRET_KEY) === 'live'
        ? process.env.STRIPE_SECRET_KEY : '') || '';
  }
  return process.env.STRIPE_SECRET_KEY_TEST ||
    (keyMode(process.env.STRIPE_SECRET_KEY) === 'test'
      ? process.env.STRIPE_SECRET_KEY : '') || '';
}

function webhookSecretFor(mode) {
  if (mode === 'live') {
    return process.env.STRIPE_WEBHOOK_SECRET_LIVE ||
      process.env.STRIPE_WEBHOOK_SECRET || '';
  }
  return process.env.STRIPE_WEBHOOK_SECRET_TEST ||
    process.env.STRIPE_WEBHOOK_SECRET || '';
}

async function stripeConfigured() {
  const mode = await stripeMode();
  return !!secretKeyFor(mode);
}

function stripeBase() {
  return process.env.STRIPE_API_BASE || 'https://api.stripe.com';
}

function formEncode(obj, prefix, out) {
  out = out || [];
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? prefix + '[' + k + ']' : k;
    if (v === null || v === undefined) continue;
    if (Array.isArray(v)) {
      v.forEach((item, i) => {
        if (item !== null && typeof item === 'object') {
          formEncode(item, key + '[' + i + ']', out);
        } else {
          out.push(encodeURIComponent(key + '[' + i + ']') + '=' + encodeURIComponent(String(item)));
        }
      });
    } else if (typeof v === 'object') {
      formEncode(v, key, out);
    } else {
      out.push(encodeURIComponent(key) + '=' + encodeURIComponent(String(v)));
    }
  }
  return out;
}

async function stripeCall(method, path, params) {
  const mode = await stripeMode();
  const key = secretKeyFor(mode);
  if (!key) throw new Error('stripe_not_configured');
  let url = stripeBase() + path;
  const init = {
    method,
    headers: { Authorization: 'Bearer ' + key }
  };
  if (method === 'GET' && params) {
    const qs = formEncode(params).join('&');
    if (qs) url += '?' + qs;
  } else if (params) {
    init.headers['Content-Type'] = 'application/x-www-form-urlencoded';
    init.body = formEncode(params).join('&');
  }
  const r = await fetch(url, init);
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (e) { /* keep null */ }
  return { status: r.status, json, mode };
}

// ---- payment sessions (shared store shape with legacy) ----

async function getSession(sessionId) {
  return store.get('pay:' + sessionId);
}

async function saveSession(session) {
  await store.set('pay:' + session.sessionId, session);
  await store.sadd('pays:index', session.sessionId);
  if (session.stripeSessionId) {
    await store.set('paystripe:' + session.stripeSessionId, {
      sessionId: session.sessionId
    });
  }
}

async function getSessionByStripeId(stripeSessionId) {
  const ref = await store.get('paystripe:' + stripeSessionId);
  if (ref && ref.sessionId) return getSession(ref.sessionId);
  return null;
}

/**
 * Issue the activation code for a paid Stripe session,
 * exactly once per session (webhook + poll race safe at
 * the session level: a session that already carries a
 * code returns it without issuing another).
 */
async function issueForPaidSession(session, stripeSession, now) {
  if (session.status === 'PAID' && session.code) {
    return { status: 'PAID', code: session.code };
  }
  const amountTotal = stripeSession.amount_total;
  const currency = (stripeSession.currency || '').toLowerCase();
  if (amountTotal !== PRICE_CENTS || currency !== 'eur') {
    session.status = 'AMOUNT_MISMATCH';
    await saveSession(session);
    return { error: 'amount_mismatch' };
  }
  const details = stripeSession.customer_details || {};
  session.payerEmail = details.email || stripeSession.customer_email || '';
  session.payerName = details.name || '';
  session.funding = 'card';
  session.paymentIntentId =
    typeof stripeSession.payment_intent === 'string'
      ? stripeSession.payment_intent
      : ((stripeSession.payment_intent || {}).id || '');
  // Card brand/last4 from the PaymentIntent's latest charge
  // (best effort: the code is issued either way).
  if (session.paymentIntentId) {
    try {
      const pi = await stripeCall(
        'GET', '/v1/payment_intents/' + session.paymentIntentId,
        { expand: ['latest_charge'] }
      );
      const charge = pi.json && pi.json.latest_charge;
      const card = charge && charge.payment_method_details &&
        charge.payment_method_details.card;
      if (card) {
        session.cardBrand = card.brand || '';
        session.cardLastDigits = card.last4 || '';
      }
      if (!session.payerName && charge && charge.billing_details) {
        session.payerName = charge.billing_details.name || '';
      }
    } catch (e) { /* card details are informational only */ }
  }
  session.capturedAt = now;
  session.status = 'PAID';
  const issued = await lib.issueCode({
    deviceHash: session.deviceHash,
    clientName: session.payerName || session.payerEmail,
    days: 365,
    maxDevices: 2,
    source: session.test ? 'stripe_test' : 'stripe',
    sandbox: !!session.test,
    paymentId: session.paymentIntentId || session.stripeSessionId
  }, now);
  session.code = issued.plain;
  session.codeHash = issued.code.codeHash;
  await saveSession(session);
  return { status: 'PAID', code: issued.plain };
}

/** Verify a Stripe webhook signature (t=…,v1=… header). */
function verifyWebhookSignature(rawBody, sigHeader, secret, nowMs) {
  if (!secret || !sigHeader) return false;
  let t = '';
  const v1 = [];
  for (const part of String(sigHeader).split(',')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (k === 't') t = val;
    if (k === 'v1') v1.push(val);
  }
  if (!t || v1.length === 0) return false;
  const ts = parseInt(t, 10);
  if (!ts || Math.abs(nowMs / 1000 - ts) > 300) return false;
  const expected = crypto
    .createHmac('sha256', secret)
    .update(t + '.' + rawBody, 'utf8')
    .digest('hex');
  return v1.some(sig => lib.timingSafeEq(sig, expected));
}

function readRawBody(req, maxBytes) {
  const limit = maxBytes || 262144;
  return new Promise(resolve => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) { resolve(null); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(null));
  });
}

module.exports = {
  PRICE_CENTS,
  stripeMode, secretKeyFor, webhookSecretFor, stripeConfigured,
  stripeCall, getSession, saveSession, getSessionByStripeId,
  issueForPaidSession, verifyWebhookSignature, readRawBody
};
