// NK Player activation status check (v2.2.28).
// POST {deviceHash} -> {status, trialStart, trialEndsAt,
// trialDaysLeft, activationUntil, serverTime, persistent}
'use strict';

const store = require('./_store');
const lib = require('./_lib');

async function handler(req, res) {
  const now = Date.now();
  if (req.method !== 'POST') return lib.send(res, 405, { error: 'method' });
  if (lib.rateLimited(lib.clientIp(req), 'check', 120, now)) {
    return lib.send(res, 429, { error: 'rate_limited' });
  }
  const body = await lib.readBody(req);
  if (!body || !lib.isValidDeviceHash(body.deviceHash)) {
    return lib.send(res, 400, { error: 'bad_device' });
  }
  const dev = await lib.getDevice(body.deviceHash);
  if (!dev) {
    return lib.send(res, 200, {
      ok: true, status: 'new', trialStart: 0, trialEndsAt: 0,
      trialDaysLeft: 0, activationUntil: 0, serverTime: now,
      persistent: store.PERSISTENT
    });
  }
  dev.lastSeen = now;
  await lib.saveDevice(dev);
  const st = lib.deviceStatus(dev, now);
  return lib.send(res, 200, {
    ok: true,
    status: st.status,
    trialStart: dev.trialStart,
    trialEndsAt: st.trialEndsAt,
    trialDaysLeft: st.daysLeft,
    activationUntil: dev.activationUntil,
    serverTime: now,
    persistent: store.PERSISTENT
  });
}

module.exports = handler;
module.exports._test = { handler };
