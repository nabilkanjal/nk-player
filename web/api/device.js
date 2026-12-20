// NK Player device registration + trial (v2.2.28).
//
// POST {deviceHash, displayId, idKind, platform, model,
//       appVersion, event: "launch"|"login"}
// The device record is created on first launch so it shows
// in the admin "Dispositivos" list; the 7-day trial starts
// at the first successful login (event "login") and is
// recorded server-side, so reinstalling does not reset it.
// No personal data beyond the device hash + model is kept.
'use strict';

const store = require('./_store');
const lib = require('./_lib');

async function handler(req, res) {
  const now = Date.now();
  if (req.method !== 'POST') return lib.send(res, 405, { error: 'method' });
  if (lib.rateLimited(lib.clientIp(req), 'device', 60, now)) {
    return lib.send(res, 429, { error: 'rate_limited' });
  }
  const body = await lib.readBody(req);
  if (!body || !lib.isValidDeviceHash(body.deviceHash)) {
    return lib.send(res, 400, { error: 'bad_device' });
  }
  const dev = await lib.ensureDevice(body.deviceHash, body, now);
  if (body.event === 'login' && !dev.trialStart) {
    dev.trialStart = now;
    await lib.saveDevice(dev);
  }
  const st = lib.deviceStatus(dev, now);
  return lib.send(res, 200, {
    ok: true,
    trialStart: dev.trialStart,
    trialDays: lib.TRIAL_DAYS,
    trialEndsAt: st.trialEndsAt,
    trialDaysLeft: st.daysLeft,
    activationUntil: dev.activationUntil,
    status: st.status,
    serverTime: now,
    persistent: store.PERSISTENT
  });
}

module.exports = handler;
module.exports._test = { handler };
