// NK Player Stripe checkout (v2.2.30): 5.00 EUR / 1 year,
// card only (Visa/Mastercard). PayPal removed at the
// owner's request ("hayad payla khali ghi lakart").
//
// POST {action:"create", deviceHash}
//   -> creates a Stripe Checkout Session, stores a payment
//      session, returns {sessionId, checkoutUrl, test}.
// GET ?session=<id>
//   -> polls the Stripe session; when paid, issues the
//      activation code (the webhook normally beats the
//      poll; both paths share one idempotent issuer),
//      returns {status:"PAID", code, activationDays}.
// GET ?device=<deviceHash>
//   -> latest session for the device (TV polling).
//
// Credentials: STRIPE_SECRET_KEY (+ optional _TEST/_LIVE),
// STRIPE_WEBHOOK_SECRET, STRIPE_PUBLISHABLE_KEY — see
// _stripe.js. STRIPE_API_BASE overrides the API host for
// the local test harness.
'use strict';

const crypto = require('crypto');
const store = require('./_store');
const lib = require('./_lib');
const stripe = require('./_stripe');

async function createCheckout(deviceHash, now) {
  const sessionId = crypto.randomBytes(16).toString('hex');
  const origin = 'https://nkplayer.vercel.app';
  const { status, json, mode } = await stripe.stripeCall(
    'POST', '/v1/checkout/sessions', {
      mode: 'payment',
      payment_method_types: ['card'],
      locale: 'es',
      line_items: [{
        quantity: 1,
        price_data: {
          currency: 'eur',
          unit_amount: stripe.PRICE_CENTS,
          product_data: { name: 'NK Player — 1 año' }
        }
      }],
      success_url: origin + '/pay-return.html?session=' + sessionId,
      cancel_url: origin + '/pay-return.html?session=' + sessionId + '&cancelled=1',
      metadata: { deviceHash, sessionId }
    }
  );
  if ((status !== 200 && status !== 201) || !json || !json.id || !json.url) {
    return { error: 'stripe_create_failed', status };
  }
  const session = {
    sessionId,
    deviceHash,
    provider: 'stripe',
    stripeSessionId: json.id,
    paymentIntentId: '',
    orderId: json.id, // legacy admin field name
    test: mode === 'test',
    sandbox: mode === 'test',
    status: 'CREATED',
    code: '',
    codeHash: '',
    amount: lib.PRICE_EUR,
    currency: 'EUR',
    payerName: '',
    payerEmail: '',
    funding: 'card',
    cardBrand: '',
    cardLastDigits: '',
    createdAt: now,
    capturedAt: 0
  };
  await stripe.saveSession(session);
  return {
    sessionId,
    checkoutUrl: json.url,
    approvalUrl: json.url, // compat for older app builds
    test: session.test
  };
}

async function pollSession(session, now) {
  if (session.status === 'PAID' && session.code) {
    return { status: 'PAID', code: session.code };
  }
  if (!session.stripeSessionId) return { status: session.status || 'CREATED' };
  const { status, json } = await stripe.stripeCall(
    'GET', '/v1/checkout/sessions/' + session.stripeSessionId
  );
  if (status !== 200 || !json) return { error: 'stripe_status_failed' };
  if (json.payment_status === 'paid') {
    return stripe.issueForPaidSession(session, json, now);
  }
  session.status = json.status === 'expired' ? 'EXPIRED' : 'CREATED';
  await stripe.saveSession(session);
  return { status: session.status };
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
    if (!(await stripe.stripeConfigured())) {
      return lib.send(res, 503, { error: 'stripe_not_configured' });
    }
    await lib.ensureDevice(body.deviceHash, null, now);
    try {
      const out = await createCheckout(body.deviceHash, now);
      if (out.error) return lib.send(res, 502, out);
      return lib.send(res, 200, { ok: true, ...out });
    } catch (e) {
      return lib.send(res, 502, { error: 'stripe_error', detail: String(e.message || e) });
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
      session = await stripe.getSession(sessionId);
    } else if (lib.isValidDeviceHash(deviceHash)) {
      const ids = await store.smembers('pays:index');
      for (const id of ids) {
        const s = await stripe.getSession(id);
        if (s && s.deviceHash === deviceHash && (!session || s.createdAt > session.createdAt)) {
          session = s;
        }
      }
    }
    if (!session) return lib.send(res, 404, { error: 'session_not_found' });
    // Legacy PayPal sessions (pre-v2.2.30) can no longer be
    // captured; report their stored state as-is.
    if (session.provider !== 'stripe') {
      return lib.send(res, 200, {
        ok: true, status: session.status || 'CREATED',
        code: session.code || '', sessionId: session.sessionId
      });
    }
    if (session.status === 'PAID' && session.code) {
      return lib.send(res, 200, {
        ok: true, status: 'PAID', code: session.code,
        test: !!session.test, sandbox: !!session.test,
        activationDays: 365, sessionId: session.sessionId
      });
    }
    if (!(await stripe.stripeConfigured())) {
      return lib.send(res, 503, { error: 'stripe_not_configured' });
    }
    try {
      const out = await pollSession(session, now);
      if (out.error) return lib.send(res, 502, out);
      return lib.send(res, 200, {
        ok: true, status: out.status || session.status,
        code: out.code || '',
        test: !!session.test, sandbox: !!session.test,
        activationDays: 365, sessionId: session.sessionId
      });
    } catch (e) {
      return lib.send(res, 502, { error: 'stripe_error', detail: String(e.message || e) });
    }
  }
  return lib.send(res, 405, { error: 'method' });
}

module.exports = handler;
module.exports._test = { handler, createCheckout, pollSession };
