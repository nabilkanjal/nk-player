// NK Player activation-code validation (v2.2.28).
//
// POST {code, deviceHash}
// Each code allows up to maxDevices bound devices (default
// 2: e.g. TV + phone). The first devices to activate bind;
// beyond the limit the code is rejected with
// code_devices_full. Activation extends from the device's
// current expiry (renewal stacks). Re-activating the same
// code on an already-bound device is idempotent.
'use strict';

const store = require('./_store');
const lib = require('./_lib');

async function handler(req, res) {
  const now = Date.now();
  if (req.method !== 'POST') return lib.send(res, 405, { error: 'method' });
  if (lib.rateLimited(lib.clientIp(req), 'activate', 20, now)) {
    return lib.send(res, 429, { error: 'rate_limited' });
  }
  const body = await lib.readBody(req);
  if (!body || !lib.isValidDeviceHash(body.deviceHash) || !body.code) {
    return lib.send(res, 400, { error: 'bad_request' });
  }
  if (!store.storageReady()) {
    return lib.send(res, 503, { error: 'storage_not_configured' });
  }
  const codeHash = lib.codeHashOf(body.code);
  const code = await lib.getCode(codeHash);
  if (!code) return lib.send(res, 404, { error: 'code_not_found' });
  if (code.revoked) return lib.send(res, 403, { error: 'code_revoked' });
  code.devices = code.devices || [];
  const maxDevices = code.maxDevices || 2;
  const bound = code.devices.find(d => d.hash === body.deviceHash);
  const dev = await lib.ensureDevice(body.deviceHash, null, now);
  if (bound && bound.activatedAt) {
    return lib.send(res, 200, {
      ok: true, alreadyActive: true,
      activationUntil: dev.activationUntil, serverTime: now
    });
  }
  if (!bound && code.devices.length >= maxDevices) {
    return lib.send(res, 403, { error: 'code_devices_full', maxDevices });
  }
  const base = Math.max(now, dev.activationUntil || 0);
  const until = base + code.days * lib.DAY_MS;
  if (bound) {
    bound.activatedAt = now;
    bound.activationUntil = until;
  } else {
    code.devices.push({ hash: body.deviceHash, activatedAt: now, activationUntil: until });
  }
  code.activatedAt = code.activatedAt || now;
  code.activationUntil = Math.max(code.activationUntil || 0, until);
  await lib.saveCode(code);
  dev.activationUntil = until;
  dev.codeHash = codeHash;
  if (code.clientName && !dev.label) dev.label = code.clientName;
  await lib.saveDevice(dev);
  return lib.send(res, 200, {
    ok: true, alreadyActive: false,
    activationUntil: until, days: code.days,
    devicesUsed: code.devices.length, maxDevices, serverTime: now
  });
}

module.exports = handler;
module.exports._test = { handler };
