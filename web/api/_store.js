// NK Player persistent store (trial / activation / admin).
//
// Production backend: Upstash Redis REST (Vercel KV), enabled
// by env UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN
// (or KV_REST_API_URL + KV_REST_API_TOKEN). Codes and
// payments MUST persist, so when no Redis env is configured
// the store falls back to in-memory and reports
// persistent=false; payment/code-issuing endpoints then
// refuse with storage_not_configured unless the test-only
// env NK_ALLOW_EPHEMERAL=1 is set (local harness only).
'use strict';

const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || '';
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || '';
const PERSISTENT = !!(REDIS_URL && REDIS_TOKEN);

function mem() {
  if (!globalThis.__nkStore) globalThis.__nkStore = { kv: new Map(), sets: new Map() };
  return globalThis.__nkStore;
}

async function redis(command) {
  const r = await fetch(REDIS_URL, {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + REDIS_TOKEN,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(command)
  });
  if (!r.ok) throw new Error('redis_' + r.status);
  const j = await r.json();
  return j.result;
}

async function get(key) {
  if (PERSISTENT) {
    const v = await redis(['GET', key]);
    return v ? JSON.parse(v) : null;
  }
  const v = mem().kv.get(key);
  return v ? JSON.parse(JSON.stringify(v)) : null;
}

async function set(key, obj) {
  if (PERSISTENT) {
    await redis(['SET', key, JSON.stringify(obj)]);
    return;
  }
  mem().kv.set(key, JSON.parse(JSON.stringify(obj)));
}

async function del(key) {
  if (PERSISTENT) {
    await redis(['DEL', key]);
    return;
  }
  mem().kv.delete(key);
}

async function sadd(setKey, member) {
  if (PERSISTENT) {
    await redis(['SADD', setKey, member]);
    return;
  }
  const m = mem();
  if (!m.sets.has(setKey)) m.sets.set(setKey, new Set());
  m.sets.get(setKey).add(member);
}

async function smembers(setKey) {
  if (PERSISTENT) {
    return (await redis(['SMEMBERS', setKey])) || [];
  }
  const s = mem().sets.get(setKey);
  return s ? Array.from(s) : [];
}

function allowEphemeral() {
  return process.env.NK_ALLOW_EPHEMERAL === '1';
}

// Payments and code issuance require durable storage.
function storageReady() {
  return PERSISTENT || allowEphemeral();
}

module.exports = { get, set, del, sadd, smembers, PERSISTENT, storageReady, allowEphemeral };
