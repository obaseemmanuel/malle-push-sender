#!/usr/bin/env node
/* Malle Agent closed-app push sender — free, no dependencies (Node 18+).
   Created by Obase Emmanuel Malle · Support 652537331

   What it does, every run (GitHub Actions, every 5 minutes):
   1. Reads the service account ONLY from the FIREBASE_SERVICE_ACCOUNT
      environment secret (GitHub Actions secret). It is never in this
      file, never in the website/app, never printed in logs.
   2. Signs a short OAuth JWT and exchanges it for an access token
      (scopes: Firestore + Firebase Messaging only).
   3. Reads pending items from Firestore collection `pushQueue`
      (written by notify() in the app, deduped by notification id).
   4. For each item, reads that customer's device tokens from
      users/{uid}/private/push (tokens / webTokens / androidTokens)
      and sends FCM HTTP v1 (web/PWA + Android configs in one message;
      each platform ignores the other's section).
   5. Marks the queue item sent / failed (retry with backoff, max 3),
      and prunes dead tokens (UNREGISTERED etc.) from the token doc.

   Logs contain counts and queue ids only — never tokens, never the
   service-account key, never notification bodies.

   v60 chat records + cleanup (same free sender, no extra server):
   6. Daily: scan users/{uid}/messages, delete Malle chat messages
      older than 7 days, and write chatStats/{uid} METADATA ONLY
      (count, estimated bytes, oldest/newest dates) so the super-admin
      dashboard can show chat sizes without ever reading chat words.
   7. Owner cleanup requests (chatCleanupRequests, created from the
      super-admin dashboard) are processed each run: refresh sizes,
      delete chats older than 3/7 days, or delete all chats for one
      user. Reminders, schedules, support/recommendations and
      announcements live in other collections and are never touched.
   Chat text is never logged or written anywhere by this script. */
'use strict';
const crypto = require('crypto');

const SITE = 'https://malle-agent.web.app';
const BATCH = 100;
const MAX_ATTEMPTS = 3;
const NO_TOKEN_EXPIRE_MS = 7 * 24 * 3600 * 1000; // queue waits a week for a device to register
const STALE_SENDING_MS = 15 * 60 * 1000;         // crashed run: reclaim after 15 min
const CHAT_RETENTION_DAYS = 7;              // Malle chats auto-delete after 7 days
const CHAT_AUTO_INTERVAL_MS = 24 * 3600 * 1000; // full scan at most daily (quota-light)
const SCOPES = 'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging';

/* ---------- pure helpers (unit-tested) ---------- */
function parseServiceAccount(raw) {
  if (!raw || !String(raw).trim()) throw new Error('FIREBASE_SERVICE_ACCOUNT secret is empty');
  let text = String(raw).trim();
  let obj = null;
  try { obj = JSON.parse(text); } catch (e) {
    // Accept base64 too, in case the owner pasted it encoded.
    try { obj = JSON.parse(Buffer.from(text, 'base64').toString('utf8')); } catch (e2) { /* fall through */ }
  }
  if (!obj || typeof obj !== 'object') throw new Error('FIREBASE_SERVICE_ACCOUNT is not valid JSON (paste the whole downloaded .json file content)');
  for (const k of ['project_id', 'client_email', 'private_key']) {
    if (!obj[k] || typeof obj[k] !== 'string') throw new Error('Service account JSON is missing "' + k + '" — download a fresh key from Firebase Console > Project settings > Service accounts');
  }
  if (!obj.private_key.includes('PRIVATE KEY')) throw new Error('Service account private_key does not look like a key — paste the whole downloaded .json file content');
  return { projectId: obj.project_id, clientEmail: obj.client_email, privateKey: obj.private_key.replace(/\\n/g, '\n') };
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function buildJwt(sa, nowSec) {
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: sa.clientEmail, sub: sa.clientEmail, aud: 'https://oauth2.googleapis.com/token',
    scope: SCOPES, iat: nowSec, exp: nowSec + 3600
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(header + '.' + claims);
  return header + '.' + claims + '.' + b64url(signer.sign(sa.privateKey));
}

/* Firestore REST value <-> JS */
function decodeValue(v) {
  if (!v || typeof v !== 'object') return null;
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('booleanValue' in v) return !!v.booleanValue;
  if ('timestampValue' in v) return v.timestampValue;
  if ('nullValue' in v) return null;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(decodeValue);
  if ('mapValue' in v) return decodeFields(v.mapValue.fields || {});
  return null;
}
function decodeFields(fields) {
  const out = {};
  for (const k of Object.keys(fields || {})) out[k] = decodeValue(fields[k]);
  return out;
}
function encodeValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'string') return { stringValue: v };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(encodeValue) } };
  const fields = {};
  for (const k of Object.keys(v)) fields[k] = encodeValue(v[k]);
  return { mapValue: { fields } };
}
function encodeFields(obj) {
  const fields = {};
  for (const k of Object.keys(obj)) fields[k] = encodeValue(obj[k]);
  return fields;
}

/* Tokens from users/{uid}/private/push — web + Android, deduped.
   Returns [{token, platform}] ; a token listed as android stays android. */
function extractTokens(doc) {
  const seen = new Map();
  const add = (list, platform) => {
    (Array.isArray(list) ? list : []).forEach(t => {
      if (typeof t === 'string' && t.length > 20 && !seen.has(t)) seen.set(t, platform);
    });
  };
  if (!doc) return [];
  add(doc.androidTokens, 'android');
  add(doc.webTokens, 'web');
  add(doc.tokens, 'web');
  if (typeof doc.token === 'string') add([doc.token], doc.platform === 'android' ? 'android' : 'web');
  return [...seen.entries()].map(([token, platform]) => ({ token, platform }));
}

function buildFcmMessage(item, token) {
  const title = String(item.title || 'Malle Agent').slice(0, 140);
  const body = String(item.body || '').slice(0, 500);
  const open = (typeof item.url === 'string' && item.url.startsWith('#')) ? item.url : '#inbox';
  return {
    message: {
      token,
      notification: { title, body },
      // Android: data keys arrive as intent extras; MainActivity reads
      // "open" and loads SITE + open. Web SW reads data.url.
      data: { url: open, open, queueId: String(item.id || '') },
      webpush: {
        notification: { title, body, icon: SITE + '/icons/icon-192.png', badge: SITE + '/icons/icon-192.png' },
        fcm_options: { link: SITE + '/' + open }
      },
      android: {
        priority: 'HIGH',
        notification: { channel_id: 'malle_alerts', title, body }
      }
    }
  };
}

/* Classify an FCM v1 error body: 'prune' dead token, 'retry' transient,
   'fail' permanent for this item. */
function classifyFcmError(status, bodyText) {
  const t = String(bodyText || '');
  if (/UNREGISTERED|registration-token-not-registered|SENDER_ID_MISMATCH/.test(t)) return 'prune';
  if (status === 404) return 'prune';
  if (status === 400 && /INVALID_ARGUMENT/.test(t) && /token/i.test(t)) return 'prune';
  if (status === 429 || status >= 500 || /UNAVAILABLE|QUOTA_EXCEEDED|INTERNAL/.test(t)) return 'retry';
  return 'fail';
}

function isEligible(item, nowMs) {
  if (!item) return false;
  if (item.status === 'pending') return true;
  if (item.status === 'sending') {
    const claimed = Date.parse(item.claimedAt || item.at || '');
    return isNaN(claimed) || (nowMs - claimed) > STALE_SENDING_MS;
  }
  if (item.status === 'failed') {
    if ((item.attempts || 0) >= MAX_ATTEMPTS) return false;
    const next = Date.parse(item.nextRetryAt || '');
    return isNaN(next) || next <= nowMs;
  }
  return false;
}

/* ---------- v60 chat cleanup pure helpers (unit-tested) ---------- */
function chatCutoffIso(nowMs, days) {
  const d = [3, 7].includes(Number(days)) ? Number(days) : CHAT_RETENTION_DAYS;
  return new Date(nowMs - d * 86400000).toISOString();
}
function isChatOld(at, cutoffIso) {
  return typeof at === 'string' && at.length >= 10 && at < cutoffIso;
}
/* Estimated stored size: client-written bytes field when present,
   otherwise JSON length + Firestore overhead. Never returns text. */
function estimateChatBytes(doc) {
  if (doc && typeof doc.bytes === 'number' && doc.bytes > 0) return Math.round(doc.bytes);
  try { return Buffer.byteLength(JSON.stringify(doc || {}), 'utf8') + 120; } catch (e) { return 500; }
}
function summarizeChats(docs) {
  let bytes = 0, oldestAt = '', newestAt = '';
  for (const d of docs || []) {
    bytes += estimateChatBytes(d);
    const at = typeof d.at === 'string' ? d.at : '';
    if (at && (!oldestAt || at < oldestAt)) oldestAt = at;
    if (at && at > newestAt) newestAt = at;
  }
  return { count: (docs || []).length, bytes, oldestAt, newestAt };
}
function isValidCleanupRequest(r) {
  return !!r && ['refresh-stats', 'delete-old', 'delete-all-user'].includes(r.type)
    && typeof r.uid === 'string' && r.uid.length <= 128
    && [0, 3, 7].includes(Number(r.days))
    && (r.type !== 'delete-all-user' || r.uid.length > 0);
}

/* ---------- network ---------- */
async function httpJson(url, opts) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch (e) { /* keep text */ }
  return { status: res.status, ok: res.ok, json, text };
}

async function getAccessToken(sa) {
  const jwt = buildJwt(sa, Math.floor(Date.now() / 1000));
  const r = await httpJson('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') +
          '&assertion=' + encodeURIComponent(jwt)
  });
  if (!r.ok || !r.json || !r.json.access_token) {
    throw new Error('Google OAuth failed (HTTP ' + r.status + '). Check the FIREBASE_SERVICE_ACCOUNT secret is the current key for project ' + sa.projectId + '.');
  }
  return r.json.access_token;
}

function makeFirestore(sa, token) {
  const base = 'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(sa.projectId) +
               '/databases/(default)/documents';
  const headers = { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' };
  return {
    async queryByStatus(status) {
      const r = await httpJson(base + ':runQuery', {
        method: 'POST', headers,
        body: JSON.stringify({ structuredQuery: {
          from: [{ collectionId: 'pushQueue' }],
          where: { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: status } } },
          limit: BATCH
        } })
      });
      if (!r.ok) throw new Error('Firestore queue query failed (HTTP ' + r.status + ')');
      return (Array.isArray(r.json) ? r.json : [])
        .filter(x => x && x.document)
        .map(x => ({
          id: x.document.name.split('/').pop(),
          updateTime: x.document.updateTime,
          ...decodeFields(x.document.fields)
        }));
    },
    async getDoc(path) {
      const r = await httpJson(base + '/' + path, { headers });
      if (r.status === 404) return null;
      if (!r.ok) throw new Error('Firestore read failed (HTTP ' + r.status + ') for ' + path.split('/')[0]);
      return decodeFields(r.json.fields);
    },
    /* PATCH only the given fields. preconditionUpdateTime makes the
       claim atomic: if another run touched the doc first, this fails
       and we skip the item (no double push). */
    async patchDoc(path, fields, preconditionUpdateTime) {
      const mask = Object.keys(fields).map(k => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&');
      let url = base + '/' + path + '?' + mask;
      if (preconditionUpdateTime) url += '&currentDocument.updateTime=' + encodeURIComponent(preconditionUpdateTime);
      const r = await httpJson(url, { method: 'PATCH', headers, body: JSON.stringify({ fields: encodeFields(fields) }) });
      return r;
    },
    docName(path) {
      return 'projects/' + sa.projectId + '/databases/(default)/documents/' + path;
    },
    async listDocs(path) {
      const out = []; let pageToken = '';
      for (let page = 0; page < 20; page++) {
        const url = base + '/' + path + '?pageSize=300' + (pageToken ? '&pageToken=' + encodeURIComponent(pageToken) : '');
        const r = await httpJson(url, { headers });
        if (r.status === 404) return out;
        if (!r.ok) throw new Error('Firestore list failed (HTTP ' + r.status + ') for ' + path.split('/')[0]);
        for (const d of (r.json.documents || [])) {
          out.push({ id: d.name.split('/').pop(), ...decodeFields(d.fields) });
        }
        pageToken = r.json.nextPageToken || '';
        if (!pageToken) break;
      }
      return out;
    },
    async queryPending(collectionId) {
      const r = await httpJson(base + ':runQuery', {
        method: 'POST', headers,
        body: JSON.stringify({ structuredQuery: {
          from: [{ collectionId }],
          where: { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: 'pending' } } },
          limit: 20
        } })
      });
      if (!r.ok) throw new Error('Firestore request query failed (HTTP ' + r.status + ')');
      return (Array.isArray(r.json) ? r.json : [])
        .filter(x => x && x.document)
        .map(x => ({ id: x.document.name.split('/').pop(), updateTime: x.document.updateTime, ...decodeFields(x.document.fields) }));
    },
    /* Batch delete by full document path, chunked under the 500 limit. */
    async deleteDocs(paths) {
      let deleted = 0;
      for (let i = 0; i < paths.length; i += 400) {
        const chunk = paths.slice(i, i + 400);
        const r = await httpJson(base + ':commit', {
          method: 'POST', headers,
          body: JSON.stringify({ writes: chunk.map(path => ({ delete: this.docName(path) })) })
        });
        if (!r.ok) throw new Error('Firestore batch delete failed (HTTP ' + r.status + ')');
        deleted += chunk.length;
      }
      return deleted;
    }
  };
}

async function sendFcm(sa, token, item, deviceToken) {
  const r = await httpJson('https://fcm.googleapis.com/v1/projects/' + encodeURIComponent(sa.projectId) + '/messages:send', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(buildFcmMessage(item, deviceToken))
  });
  if (r.ok) return 'sent';
  return classifyFcmError(r.status, r.text);
}

/* Remove dead tokens from users/{uid}/private/push (all three arrays). */
async function pruneTokens(fs, uid, dead) {
  if (!dead.length) return;
  const doc = await fs.getDoc('users/' + encodeURIComponent(uid) + '/private/push');
  if (!doc) return;
  const keep = list => (Array.isArray(list) ? list.filter(t => !dead.includes(t)) : []);
  await fs.patchDoc('users/' + encodeURIComponent(uid) + '/private/push', {
    tokens: keep(doc.tokens), webTokens: keep(doc.webTokens), androidTokens: keep(doc.androidTokens),
    updatedAt: new Date().toISOString()
  });
}

/* ---------- v60 chat records + cleanup (server-side, metadata only) ---------- */
/* Scan one customer's Malle chats, optionally deleting old/all of them,
   then write chatStats/{uid} metadata. Chat text never leaves this
   function: only count/bytes/dates are returned and stored. */
async function scanUserChats(fs, user, opts) {
  opts = opts || {};
  const uid = user.id || user.uid;
  const docs = await fs.listDocs('users/' + encodeURIComponent(uid) + '/messages');
  let deleted = 0;
  let kept = docs;
  if (opts.deleteAll || opts.cutoffIso) {
    const doomed = docs.filter(d => opts.deleteAll || isChatOld(d.at, opts.cutoffIso));
    if (doomed.length) {
      deleted = await fs.deleteDocs(doomed.map(d => 'users/' + uid + '/messages/' + d.id));
      const gone = new Set(doomed.map(d => d.id));
      kept = docs.filter(d => !gone.has(d.id));
    }
  }
  const s = summarizeChats(kept);
  await fs.patchDoc('chatStats/' + encodeURIComponent(uid), {
    name: user.name || '', email: user.email || '',
    count: s.count, bytes: s.bytes, oldestAt: s.oldestAt, newestAt: s.newestAt,
    retentionDays: CHAT_RETENTION_DAYS, updatedAt: new Date().toISOString()
  });
  return { uid, ...s, deleted };
}
async function scanAllChats(fs, opts) {
  const users = await fs.listDocs('users');
  let scanned = 0, deleted = 0, count = 0, bytes = 0;
  for (const u of users) {
    const r = await scanUserChats(fs, u, opts);
    scanned++; deleted += r.deleted; count += r.count; bytes += r.bytes;
  }
  return { scanned, deleted, count, bytes };
}
async function processChatCleanup(fs, now) {
  const out = { requests: 0, auto: false, deleted: 0, scanned: 0 };
  let scannedAll = false;
  // Owner requests first (refresh / delete-old / delete-all-user).
  let requests = [];
  try { requests = await fs.queryPending('chatCleanupRequests'); } catch (e) { console.error('chat cleanup request query: ' + e.message); }
  for (const req of requests) {
    const path = 'chatCleanupRequests/' + encodeURIComponent(req.id);
    if (!isValidCleanupRequest(req)) {
      await fs.patchDoc(path, { status: 'failed', lastError: 'invalid-request', processedAt: new Date().toISOString() });
      continue;
    }
    const claim = await fs.patchDoc(path, { status: 'processing', claimedAt: new Date().toISOString() }, req.updateTime);
    if (!claim.ok) continue; // another run claimed it
    try {
      let result;
      if (req.type === 'delete-all-user') {
        const profile = await fs.getDoc('users/' + encodeURIComponent(req.uid)).catch(() => null);
        result = await scanUserChats(fs, { id: req.uid, ...(profile || {}) }, { deleteAll: true });
        result = { scanned: 1, deleted: result.deleted, count: result.count, bytes: result.bytes };
      } else if (req.uid) {
        const profile = await fs.getDoc('users/' + encodeURIComponent(req.uid)).catch(() => null);
        const r = await scanUserChats(fs, { id: req.uid, ...(profile || {}) },
          req.type === 'delete-old' ? { cutoffIso: chatCutoffIso(now, req.days) } : {});
        result = { scanned: 1, deleted: r.deleted, count: r.count, bytes: r.bytes };
      } else {
        result = await scanAllChats(fs,
          req.type === 'delete-old' ? { cutoffIso: chatCutoffIso(now, req.days) } : {});
        scannedAll = true;
      }
      await fs.patchDoc(path, { status: 'done', deleted: result.deleted, scanned: result.scanned,
        remaining: result.count, bytes: result.bytes, processedAt: new Date().toISOString(), lastError: '' });
      out.requests++; out.deleted += result.deleted; out.scanned += result.scanned;
    } catch (e) {
      console.error('chat cleanup request ' + req.id + ' error: ' + e.message);
      try { await fs.patchDoc(path, { status: 'failed', lastError: 'sender-error', processedAt: new Date().toISOString() }); } catch (e2) {}
    }
  }
  // Daily automatic cleanup + size refresh (quota-light: at most 1/day).
  const cfg = await fs.getDoc('config/chatCleanup').catch(() => null);
  const lastAuto = cfg && Date.parse(cfg.lastAutoAt || '');
  const due = !lastAuto || isNaN(lastAuto) || (now - lastAuto) >= CHAT_AUTO_INTERVAL_MS;
  if (due && !scannedAll) {
    const r = await scanAllChats(fs, { cutoffIso: chatCutoffIso(now, CHAT_RETENTION_DAYS) });
    out.auto = true; out.deleted += r.deleted; out.scanned += r.scanned;
    await fs.patchDoc('config/chatCleanup', {
      lastAutoAt: new Date(now).toISOString(), retentionDays: CHAT_RETENTION_DAYS,
      lastDeleted: r.deleted, lastScanned: r.scanned, lastRemaining: r.count, lastBytes: r.bytes
    });
  } else if (scannedAll) {
    await fs.patchDoc('config/chatCleanup', {
      lastAutoAt: new Date(now).toISOString(), retentionDays: CHAT_RETENTION_DAYS,
      lastDeleted: out.deleted, lastScanned: out.scanned
    });
  }
  if (out.requests || out.auto) console.log('Malle chat cleanup done: ' + JSON.stringify(out));
  return out;
}

async function main() {
  const sa = parseServiceAccount(process.env.FIREBASE_SERVICE_ACCOUNT);
  const token = await getAccessToken(sa);
  const fs = makeFirestore(sa, token);
  const now = Date.now();

  let items = [];
  for (const status of ['pending', 'failed', 'sending']) {
    items = items.concat(await fs.queryByStatus(status));
  }
  items = items.filter(i => isEligible(i, now))
               .sort((a, b) => String(a.at || '').localeCompare(String(b.at || '')))
               .slice(0, BATCH);
  const summary = { queued: items.length, sent: 0, failed: 0, waitingNoToken: 0, pruned: 0, skippedClaim: 0 };
  if (!items.length) console.log('Malle push sender: queue empty, nothing to send.');

  for (const item of items) {
    const path = 'pushQueue/' + encodeURIComponent(item.id);
    // Claim atomically so overlapping runs can never double-send.
    const claim = await fs.patchDoc(path,
      { status: 'sending', claimedAt: new Date().toISOString() }, item.updateTime);
    if (!claim.ok) { summary.skippedClaim++; continue; }

    const attempts = (item.attempts || 0) + 1;
    try {
      if (!item.uid || typeof item.uid !== 'string') throw new Error('queue item has no uid');
      const pushDoc = await fs.getDoc('users/' + encodeURIComponent(item.uid) + '/private/push');
      const devices = extractTokens(pushDoc);

      if (!devices.length) {
        const age = now - (Date.parse(item.at || '') || now);
        if (age > NO_TOKEN_EXPIRE_MS) {
          await fs.patchDoc(path, { status: 'failed', attempts: MAX_ATTEMPTS, lastError: 'no-device-registered', failedAt: new Date().toISOString() });
          summary.failed++;
        } else {
          // Customer has not tapped Enable yet: stay pending (inbox
          // already has it), retry next runs for up to 7 days.
          await fs.patchDoc(path, { status: 'pending', lastError: 'no-device-yet', lastCheckedAt: new Date().toISOString() });
          summary.waitingNoToken++;
        }
        continue;
      }

      let delivered = 0, retryable = 0;
      const dead = [];
      for (const d of devices) {
        const result = await sendFcm(sa, token, item, d.token);
        if (result === 'sent') delivered++;
        else if (result === 'prune') dead.push(d.token);
        else if (result === 'retry') retryable++;
      }
      if (dead.length) { await pruneTokens(fs, item.uid, dead); summary.pruned += dead.length; }

      if (delivered > 0) {
        await fs.patchDoc(path, { status: 'sent', attempts, delivered, pruned: dead.length, sentAt: new Date().toISOString(), lastError: '' });
        summary.sent++;
      } else if (retryable > 0 && attempts < MAX_ATTEMPTS) {
        const backoffMin = attempts === 1 ? 10 : 30;
        await fs.patchDoc(path, { status: 'failed', attempts, lastError: 'fcm-temporary',
          nextRetryAt: new Date(now + backoffMin * 60000).toISOString() });
        summary.failed++;
      } else {
        await fs.patchDoc(path, { status: 'failed', attempts: Math.max(attempts, retryable ? attempts : MAX_ATTEMPTS),
          lastError: dead.length ? 'all-tokens-invalid' : 'fcm-rejected', failedAt: new Date().toISOString() });
        summary.failed++;
      }
    } catch (e) {
      // Never log the item body/token; message only.
      console.error('queue item ' + item.id + ' error: ' + e.message);
      try {
        await fs.patchDoc(path, { status: 'failed', attempts,
          lastError: 'sender-error',
          nextRetryAt: new Date(now + 10 * 60000).toISOString() });
      } catch (e2) { /* next run reclaims stale sending */ }
      summary.failed++;
    }
  }
  console.log('Malle push sender done: ' + JSON.stringify(summary));
  try { summary.chatCleanup = await processChatCleanup(fs, now); }
  catch (e) { console.error('Malle chat cleanup FAILED: ' + e.message); summary.chatCleanupError = e.message; }
  return summary;
}

if (require.main === module) {
  main().catch(e => { console.error('Malle push sender FAILED: ' + e.message); process.exit(1); });
}
module.exports = { parseServiceAccount, buildJwt, decodeFields, encodeFields, extractTokens, CHAT_RETENTION_DAYS, chatCutoffIso, isChatOld, estimateChatBytes, summarizeChats, isValidCleanupRequest,
                   buildFcmMessage, classifyFcmError, isEligible, MAX_ATTEMPTS };
