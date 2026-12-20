// NK Player Stripe webhook (v2.2.30).
//
// POST /api/stripe-webhook with the raw Stripe event body
// and Stripe-Signature header. On checkout.session.completed
// with payment_status=paid, issues the activation code
// bound to metadata.deviceHash (365 days, 2 devices) and
// records the payment. Idempotent: a session that already
// carries a code returns 200 without issuing another, so
// duplicate webhook deliveries are safe.
//
// Register in the Stripe dashboard (Developers → Webhooks):
//   https://nkplayer.vercel.app/api/stripe-webhook
//   event: checkout.session.completed
// The endpoint signing secret goes in STRIPE_WEBHOOK_SECRET.
'use strict';

const store = require('./_store');
const lib = require('./_lib');
const stripe = require('./_stripe');

async function handler(req, res) {
  const now = Date.now();
  if (req.method !== 'POST') return lib.send(res, 405, { error: 'method' });
  const raw = await stripe.readRawBody(req);
  if (raw === null) return lib.send(res, 400, { error: 'bad_body' });
  const mode = await stripe.stripeMode();
  const secret = stripe.webhookSecretFor(mode);
  if (!secret) return lib.send(res, 503, { error: 'webhook_not_configured' });
  const sig = req.headers['stripe-signature'] || '';
  if (!stripe.verifyWebhookSignature(raw, sig, secret, now)) {
    return lib.send(res, 400, { error: 'bad_signature' });
  }
  let event = null;
  try { event = JSON.parse(raw); } catch (e) { /* handled below */ }
  if (!event || !event.type) return lib.send(res, 400, { error: 'bad_event' });

  if (event.type !== 'checkout.session.completed') {
    return lib.send(res, 200, { received: true, ignored: event.type });
  }
  const obj = (event.data && event.data.object) || {};
  if (obj.payment_status !== 'paid') {
    return lib.send(res, 200, { received: true, unpaid: true });
  }
  if (!store.storageReady()) {
    // Ask Stripe to retry later rather than losing a payment.
    return lib.send(res, 503, { error: 'storage_not_configured' });
  }
  const meta = obj.metadata || {};
  let session = obj.id ? await stripe.getSessionByStripeId(obj.id) : null;
  if (!session && meta.sessionId) {
    session = await stripe.getSession(meta.sessionId);
  }
  if (!session) {
    // Session created outside our store (should not happen):
    // rebuild from metadata so the payer still gets a code.
    if (!lib.isValidDeviceHash(meta.deviceHash || '')) {
      return lib.send(res, 200, { received: true, unknown_session: true });
    }
    session = {
      sessionId: meta.sessionId || obj.id,
      deviceHash: meta.deviceHash,
      provider: 'stripe',
      stripeSessionId: obj.id,
      paymentIntentId: '',
      orderId: obj.id,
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
    await lib.ensureDevice(session.deviceHash, null, now);
  }
  if (session.status === 'PAID' && session.code) {
    return lib.send(res, 200, { received: true, duplicate: true });
  }
  const out = await stripe.issueForPaidSession(session, obj, now);
  if (out.error) return lib.send(res, 200, { received: true, issue_error: out.error });
  return lib.send(res, 200, { received: true, issued: true });
}

module.exports = handler;
module.exports._test = { handler };
