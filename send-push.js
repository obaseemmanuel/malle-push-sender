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
   Chat text is never logged or written anywhere by this script.

   Batch-1 reliability fixes (WHY comments at each site):
   - Every Firestore state write is CHECKED and retried; a failed
     'sent' write previously left the item 'sending', so the stale
     reclaim re-sent the push (duplicate) 15 minutes later.
   - Chat scans paginate to completion (was silently capped at
     20 pages x 300 = 6,000 docs) and one bad user no longer aborts
     the whole scan / forces a full re-scan every 5 minutes.
   - Queue payloads are validated in the sender, mirroring the
     Firestore rules allowlist, so a malformed doc is failed once
     instead of crashing/retrying the run.
   - Same queue doc twice in one run (or reclaimed) is handled
     deterministically: dedupe by id + claim token + attempt cap. */
'use strict';
const crypto = require('crypto');

const SITE = 'https://malle-agent.web.app';
const BATCH = 100;
const MAX_ATTEMPTS = 3;
const NO_TOKEN_EXPIRE_MS = 7 * 24 * 3600 * 1000; // queue waits a week for a device to register
const STALE_SENDING_MS = 15 * 60 * 1000;         // crashed run: reclaim after 15 min
const CHAT_RETENTION_DAYS = 7;              // Malle chats auto-delete after 7 days
const CHAT_AUTO_INTERVAL_MS = 24 * 3600 * 1000; // full scan at most daily (quota-light)
const CHAT_AUTO_RETRY_MS = 3600 * 1000;     // WHY: a failed daily scan retries after 1h, not every 5-min run (quota + repeated partial deletes)
const ALLOWED_URLS = ['#inbox', '#reminders']; // WHY: mirror firestore.rules pushQueue url allowlist exactly
const LIST_PAGE_SIZE = 300;
const LIST_MAX_PAGES = 1000; // WHY: 300k docs safety bound; exceeding it THROWS instead of silently truncating at 6,000 as before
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
  // WHY: only the two rule-allowlisted in-app routes may ever be opened;
  // any other '#...' string from a malformed doc falls back to #inbox.
  const open = ALLOWED_URLS.includes(item.url) ? item.url : '#inbox';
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

/* Validate a pushQueue doc in the sender, mirroring firestore.rules
   (uid/title<=140/body<=500/url allowlist/at string, status pending at
   create). WHY: rules only guard client creates; a doc written by a
   buggy/old client or manual edit must be failed ONCE here, not throw
   inside the send loop and burn all retries (or worse, reach FCM with
   a coerced payload). Sender-added fields (attempts, claimedAt, ...)
   are type-checked when present; unknown extra fields are ignored
   because the sender itself adds fields over an item's life.
   Returns null when valid, else a short machine-readable reason
   (safe to store/log: never contains payload content). */
function validateQueueItem(item) {
  if (!item || typeof item !== 'object') return 'not-an-object';
  if (typeof item.id !== 'string' || !item.id || item.id.includes('/')) return 'bad-id';
  if (typeof item.uid !== 'string' || !item.uid || item.uid.length > 128 || /[\u0000-\u001f/]/.test(item.uid)) return 'bad-uid';
  if (typeof item.title !== 'string' || item.title.length > 140) return 'bad-title';
  if (typeof item.body !== 'string' || item.body.length > 500) return 'bad-body';
  if (!ALLOWED_URLS.includes(item.url)) return 'bad-url';
  if (typeof item.at !== 'string' || isNaN(Date.parse(item.at))) return 'bad-at';
  if (!['pending', 'sending', 'failed', 'sent'].includes(item.status)) return 'bad-status';
  if (item.attempts !== undefined && (!Number.isInteger(item.attempts) || item.attempts < 0)) return 'bad-attempts';
  return null;
}

/* WHY: the three status queries (or a reclaim racing a fresh read)
   can surface the same doc twice in one run; processing it twice is
   how duplicate pushes happen. First occurrence wins, deterministically. */
function dedupeItems(items) {
  const seen = new Set(); const out = [];
  for (const i of items || []) {
    if (!i || seen.has(i.id)) continue;
    seen.add(i.id); out.push(i);
  }
  return out;
}

/* Deterministic claim token for one claim of one doc version.
   WHY: stored on the doc at claim time so a later reclaim can tell
   'my crashed claim' from a newer claim, and logs/debugging can
   correlate without exposing uid/title/body. */
function claimIdFor(item) {
  return crypto.createHash('sha256')
    .update(String(item.id) + '|' + String(item.updateTime || '') + '|' + String(item.attempts || 0))
    .digest('hex').slice(0, 16);
}

/* Follow nextPageToken to completion. fetchPage(token) must resolve
   {docs, nextPageToken}. WHY extracted: the old inline loop stopped
   at 20 pages and RETURNED the partial list as if complete, so chat
   stats under-counted and delete-all silently left messages behind.
   Exceeding maxPages now throws (caller isolates/logs) rather than
   pretending the scan finished. */
async function collectPages(fetchPage, maxPages) {
  const out = []; let pageToken = '';
  for (let page = 0; page < (maxPages || LIST_MAX_PAGES); page++) {
    const r = await fetchPage(pageToken);
    for (const d of (r.docs || [])) out.push(d);
    pageToken = r.nextPageToken || '';
    if (!pageToken) return out;
  }
  throw new Error('pagination limit exceeded (' + (maxPages || LIST_MAX_PAGES) + ' pages); refusing to treat partial list as complete');
}

/* PATCH with bounded retry; resolves the final response (never throws
   on HTTP failure). WHY: patchDoc returns the raw response and most
   callers ignored it — a failed final-state write left items in
   'sending' to be reclaimed and RE-SENT. Callers must check .ok.
   Precondition failures (409/412-style contention) are NOT retried:
   another run owns the doc, retrying cannot help. */
async function patchWithRetry(fs, path, fields, preconditionUpdateTime, opts) {
  const tries = (opts && opts.tries) || 3;
  const sleep = (opts && opts.sleep) || (ms => new Promise(r => setTimeout(r, ms)));
  let last = null;
  for (let i = 0; i < tries; i++) {
    try { last = await fs.patchDoc(path, fields, preconditionUpdateTime); }
    catch (e) { last = { ok: false, status: 0, error: e }; }
    if (last.ok) return last;
    if (preconditionUpdateTime && (last.status === 400 || last.status === 409 || last.status === 412)) return last;
    if (i < tries - 1) await sleep(250 * (i + 1));
  }
  return last;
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
      // WHY: collectPages follows tokens to the end (old cap silently
      // truncated at 6,000 docs); a 404 means 'no such collection yet'
      // and is an empty list, any other failure throws to the caller.
      return collectPages(async (pageToken) => {
        const url = base + '/' + path + '?pageSize=' + LIST_PAGE_SIZE + (pageToken ? '&pageToken=' + encodeURIComponent(pageToken) : '');
        const r = await httpJson(url, { headers });
        if (r.status === 404) return { docs: [], nextPageToken: '' };
        if (!r.ok) throw new Error('Firestore list failed (HTTP ' + r.status + ') for ' + path.split('/')[0]);
        return {
          docs: (r.json.documents || []).map(d => ({ id: d.name.split('/').pop(), ...decodeFields(d.fields) })),
          nextPageToken: r.json.nextPageToken || ''
        };
      });
    },
    async queryByStatusIn(collectionId, status) {
      const r = await httpJson(base + ':runQuery', {
        method: 'POST', headers,
        body: JSON.stringify({ structuredQuery: {
          from: [{ collectionId }],
          where: { fieldFilter: { field: { fieldPath: 'status' }, op: 'EQUAL', value: { stringValue: status } } },
          limit: 20
        } })
      });
      if (!r.ok) throw new Error('Firestore request query failed (HTTP ' + r.status + ')');
      return (Array.isArray(r.json) ? r.json : [])
        .filter(x => x && x.document)
        .map(x => ({ id: x.document.name.split('/').pop(), updateTime: x.document.updateTime, ...decodeFields(x.document.fields) }));
    },
    async queryPending(collectionId) { return this.queryByStatusIn(collectionId, 'pending'); },
    /* Batch delete by full document path, chunked under the 500 limit.
       WHY checked: :commit can fail per chunk; the old code counted a
       chunk as deleted on any 2xx without verifying writeResults, and
       a thrown chunk lost track of earlier confirmed deletes. Now the
       error carries .deleted (confirmed count) so callers keep stats
       truthful, and a short writeResults array is treated as failure. */
    async deleteDocs(paths) {
      let deleted = 0;
      for (let i = 0; i < paths.length; i += 400) {
        const chunk = paths.slice(i, i + 400);
        const r = await httpJson(base + ':commit', {
          method: 'POST', headers,
          body: JSON.stringify({ writes: chunk.map(path => ({ delete: this.docName(path) })) })
        });
        const results = r.json && r.json.writeResults;
        if (!r.ok || !Array.isArray(results) || results.length !== chunk.length) {
          const err = new Error('Firestore batch delete failed (HTTP ' + r.status + ') after ' + deleted + ' confirmed deletes');
          err.deleted = deleted;
          throw err;
        }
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
/* Returns true when the prune write landed (or there was nothing to
   prune). WHY checked: an ignored failure left dead tokens in place,
   so every later push retried them and inflated prune counts. */
async function pruneTokens(fs, uid, dead) {
  if (!dead.length) return true;
  const doc = await fs.getDoc('users/' + encodeURIComponent(uid) + '/private/push');
  if (!doc) return true;
  const keep = list => (Array.isArray(list) ? list.filter(t => !dead.includes(t)) : []);
  const r = await patchWithRetry(fs, 'users/' + encodeURIComponent(uid) + '/private/push', {
    tokens: keep(doc.tokens), webTokens: keep(doc.webTokens), androidTokens: keep(doc.androidTokens),
    updatedAt: new Date().toISOString()
  });
  return !!r.ok;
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
  let deleteError = null;
  if (opts.deleteAll || opts.cutoffIso) {
    const doomed = docs.filter(d => opts.deleteAll || isChatOld(d.at, opts.cutoffIso));
    if (doomed.length) {
      try {
        // WHY encodeURIComponent: uid/id are doc ids, never raw path
        // segments — a stray '/' would delete in the wrong collection.
        deleted = await fs.deleteDocs(doomed.map(d => 'users/' + encodeURIComponent(uid) + '/messages/' + encodeURIComponent(d.id)));
        const gone = new Set(doomed.map(d => d.id));
        kept = docs.filter(d => !gone.has(d.id));
      } catch (e) {
        // WHY: only CONFIRMED deletes (e.deleted, in doomed order)
        // leave the kept set; the rest stay counted so chatStats
        // never claims messages are gone when they are not. The
        // error is rethrown AFTER stats so the caller marks the
        // request/user failed instead of silently succeeding.
        deleted = e.deleted || 0;
        const gone = new Set(doomed.slice(0, deleted).map(d => d.id));
        kept = docs.filter(d => !gone.has(d.id));
        deleteError = e;
      }
    }
  }
  const s = summarizeChats(kept);
  const stats = await patchWithRetry(fs, 'chatStats/' + encodeURIComponent(uid), {
    name: user.name || '', email: user.email || '',
    count: s.count, bytes: s.bytes, oldestAt: s.oldestAt, newestAt: s.newestAt,
    retentionDays: CHAT_RETENTION_DAYS, updatedAt: new Date().toISOString()
  });
  // WHY checked: ignored stats-write failures left the dashboard
  // showing stale sizes forever with no signal in the logs.
  if (!stats.ok && !deleteError) throw new Error('chatStats write failed (HTTP ' + stats.status + ')');
  if (deleteError) throw deleteError;
  return { uid, ...s, deleted };
}
async function scanAllChats(fs, opts) {
  const users = await fs.listDocs('users');
  let scanned = 0, deleted = 0, count = 0, bytes = 0, errors = 0;
  for (const u of users) {
    // WHY per-user isolation: one corrupt/huge user previously threw
    // out of the loop, aborting every later user AND skipping the
    // lastAutoAt write — so the full scan repeated every 5 minutes.
    // Now the failure is counted (no uid/PII in logs) and the scan
    // completes for everyone else.
    try {
      const r = await scanUserChats(fs, u, opts);
      scanned++; deleted += r.deleted; count += r.count; bytes += r.bytes;
    } catch (e) {
      errors++;
      console.error('chat scan: one user failed: ' + e.message);
    }
  }
  return { scanned, deleted, count, bytes, errors };
}
async function processChatCleanup(fs, now) {
  const out = { requests: 0, auto: false, deleted: 0, scanned: 0 };
  let scannedAll = false;
  // Owner requests first (refresh / delete-old / delete-all-user).
  let requests = [];
  try {
    requests = await fs.queryPending('chatCleanupRequests');
    // WHY: a crashed run (or a failed 'done' write) left requests in
    // 'processing' forever — only 'pending' was ever queried again.
    // Reclaim stale processing claims like stale push claims.
    const processing = await fs.queryByStatusIn('chatCleanupRequests', 'processing');
    for (const r of processing) {
      const claimed = Date.parse(r.claimedAt || '');
      if (isNaN(claimed) || (now - claimed) > STALE_SENDING_MS) requests.push(r);
    }
    requests = dedupeItems(requests);
  } catch (e) { console.error('chat cleanup request query: ' + e.message); }
  for (const req of requests) {
    const path = 'chatCleanupRequests/' + encodeURIComponent(req.id);
    if (!isValidCleanupRequest(req)) {
      // WHY checked+retried: an ignored failure re-processed the same
      // invalid request every run.
      const r = await patchWithRetry(fs, path, { status: 'failed', lastError: 'invalid-request', processedAt: new Date().toISOString() }, req.updateTime);
      if (!r.ok) console.error('chat cleanup request ' + req.id + ': invalid-request write failed (HTTP ' + r.status + ')');
      continue;
    }
    const claim = await patchWithRetry(fs, path, { status: 'processing', claimedAt: new Date().toISOString(), claimId: claimIdFor(req) }, req.updateTime);
    if (!claim.ok) continue; // another run claimed it (precondition) or write failed; stale reclaim retries later
    try {
      let result;
      if (req.type === 'delete-all-user') {
        const profile = await fs.getDoc('users/' + encodeURIComponent(req.uid)).catch(() => null);
        result = await scanUserChats(fs, { id: req.uid, ...(profile || {}) }, { deleteAll: true });
        result = { scanned: 1, deleted: result.deleted, count: result.count, bytes: result.bytes, errors: 0 };
      } else if (req.uid) {
        const profile = await fs.getDoc('users/' + encodeURIComponent(req.uid)).catch(() => null);
        const r = await scanUserChats(fs, { id: req.uid, ...(profile || {}) },
          req.type === 'delete-old' ? { cutoffIso: chatCutoffIso(now, req.days) } : {});
        result = { scanned: 1, deleted: r.deleted, count: r.count, bytes: r.bytes, errors: 0 };
      } else {
        result = await scanAllChats(fs,
          req.type === 'delete-old' ? { cutoffIso: chatCutoffIso(now, req.days) } : {});
        scannedAll = true;
      }
      const done = await patchWithRetry(fs, path, { status: 'done', deleted: result.deleted, scanned: result.scanned,
        remaining: result.count, bytes: result.bytes, errors: result.errors || 0, processedAt: new Date().toISOString(), lastError: '' });
      // WHY checked: if 'done' cannot be written the request stays
      // 'processing' and the stale reclaim above re-runs it — deletes
      // are idempotent (already-gone docs stay gone), so that is safe,
      // but it must be visible in logs, not silent.
      if (!done.ok) console.error('chat cleanup request ' + req.id + ': done write failed (HTTP ' + done.status + '); stale reclaim will retry');
      out.requests++; out.deleted += result.deleted; out.scanned += result.scanned;
    } catch (e) {
      console.error('chat cleanup request ' + req.id + ' error: ' + e.message);
      const r = await patchWithRetry(fs, path, { status: 'failed', lastError: 'sender-error', processedAt: new Date().toISOString() });
      if (!r.ok) console.error('chat cleanup request ' + req.id + ': failed write failed (HTTP ' + r.status + '); stale reclaim will retry');
    }
  }
  // Daily automatic cleanup + size refresh (quota-light: at most 1/day).
  const cfg = await fs.getDoc('config/chatCleanup').catch(() => null);
  const lastAuto = cfg && Date.parse(cfg.lastAutoAt || '');
  const lastAttempt = cfg && Date.parse(cfg.lastAutoAttemptAt || '');
  // WHY attempt throttle: if the scan itself throws (e.g. users list
  // unreadable), lastAutoAt never advances and the old code re-ran the
  // full scan every 5 minutes, burning quota. A failed attempt now
  // waits CHAT_AUTO_RETRY_MS before the next try.
  const due = (!lastAuto || isNaN(lastAuto) || (now - lastAuto) >= CHAT_AUTO_INTERVAL_MS)
    && (!lastAttempt || isNaN(lastAttempt) || (now - lastAttempt) >= CHAT_AUTO_RETRY_MS || (now - lastAuto) >= CHAT_AUTO_INTERVAL_MS);
  if (due && !scannedAll) {
    try {
      const r = await scanAllChats(fs, { cutoffIso: chatCutoffIso(now, CHAT_RETENTION_DAYS) });
      out.auto = true; out.deleted += r.deleted; out.scanned += r.scanned; out.errors = r.errors;
      // WHY: per-user errors no longer block lastAutoAt (scanAllChats
      // isolates them); the error COUNT is recorded for the dashboard.
      const w = await patchWithRetry(fs, 'config/chatCleanup', {
        lastAutoAt: new Date(now).toISOString(), lastAutoAttemptAt: new Date(now).toISOString(),
        retentionDays: CHAT_RETENTION_DAYS,
        lastDeleted: r.deleted, lastScanned: r.scanned, lastRemaining: r.count, lastBytes: r.bytes,
        lastErrors: r.errors
      });
      if (!w.ok) console.error('chat cleanup config write failed (HTTP ' + w.status + ')');
    } catch (e) {
      console.error('chat auto-cleanup scan failed: ' + e.message);
      const w = await patchWithRetry(fs, 'config/chatCleanup', {
        lastAutoAttemptAt: new Date(now).toISOString(), retentionDays: CHAT_RETENTION_DAYS, lastError: 'scan-failed'
      });
      if (!w.ok) console.error('chat cleanup attempt write failed (HTTP ' + w.status + ')');
    }
  } else if (scannedAll) {
    const w = await patchWithRetry(fs, 'config/chatCleanup', {
      lastAutoAt: new Date(now).toISOString(), lastAutoAttemptAt: new Date(now).toISOString(),
      retentionDays: CHAT_RETENTION_DAYS,
      lastDeleted: out.deleted, lastScanned: out.scanned
    });
    if (!w.ok) console.error('chat cleanup config write failed (HTTP ' + w.status + ')');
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
  items = dedupeItems(items).filter(i => isEligible(i, now))
               .sort((a, b) => String(a.at || '').localeCompare(String(b.at || '')))
               .slice(0, BATCH);
  const summary = { queued: items.length, sent: 0, failed: 0, waitingNoToken: 0, pruned: 0, skippedClaim: 0, invalid: 0, stateWriteFailed: 0, pruneWriteFailed: 0 };
  if (!items.length) console.log('Malle push sender: queue empty, nothing to send.');

  // WHY: belt-and-braces against the same doc appearing twice in one
  // run (dedupeItems above is the first line; this set is the second).
  const processed = new Set();
  for (const item of items) {
    if (processed.has(item.id)) { summary.skippedClaim++; continue; }
    processed.add(item.id);
    const path = 'pushQueue/' + encodeURIComponent(item.id);
    // Validate BEFORE claiming/sending. WHY: a malformed doc must be
    // failed once with a reason, never reach FCM and never burn the
    // retry loop. The precondition makes this write race-safe too.
    const invalidReason = validateQueueItem(item);
    if (invalidReason) {
      const r = await patchWithRetry(fs, path,
        { status: 'failed', attempts: MAX_ATTEMPTS, lastError: 'invalid-payload:' + invalidReason, failedAt: new Date().toISOString() },
        item.updateTime);
      if (r.ok) summary.invalid++;
      else { summary.stateWriteFailed++; console.error('queue item ' + item.id + ': invalid-payload write failed (HTTP ' + r.status + ')'); }
      continue;
    }
    // WHY: a stale 'sending' item whose attempt budget is already
    // spent crashed during/after its last send; sending again would
    // exceed MAX_ATTEMPTS and risk another duplicate. Fail it
    // deterministically instead (inbox copy still exists).
    if (item.status === 'sending' && (item.attempts || 0) >= MAX_ATTEMPTS) {
      const r = await patchWithRetry(fs, path,
        { status: 'failed', attempts: item.attempts, lastError: 'delivery-unknown-attempts-exhausted', failedAt: new Date().toISOString() },
        item.updateTime);
      if (r.ok) summary.failed++; else summary.stateWriteFailed++;
      continue;
    }
    // Claim atomically so overlapping runs can never double-send.
    // WHY attempts+claimId written AT CLAIM: if this run crashes after
    // FCM accepts but before the final write, the stale reclaim sees
    // the attempt was consumed, so total sends stay bounded by
    // MAX_ATTEMPTS instead of looping forever. (FCM v1 has no
    // idempotency key; the inbox copy means a rare duplicate is a
    // nuisance, an unbounded resend loop would be worse.)
    const attempts = (item.attempts || 0) + 1;
    const claim = await patchWithRetry(fs, path,
      { status: 'sending', claimedAt: new Date().toISOString(), attempts, claimId: claimIdFor(item) }, item.updateTime);
    if (!claim.ok) { summary.skippedClaim++; continue; }

    // WHY helper: every final-state write is checked+retried; a failed
    // 'sent' write is exactly what caused duplicate pushes on reclaim.
    const writeFinal = async (fields) => {
      const r = await patchWithRetry(fs, path, fields);
      if (!r.ok) {
        summary.stateWriteFailed++;
        console.error('queue item ' + item.id + ': final state write failed (HTTP ' + r.status + ', status=' + fields.status + ')');
      }
      return r.ok;
    };
    try {
      const pushDoc = await fs.getDoc('users/' + encodeURIComponent(item.uid) + '/private/push');
      const devices = extractTokens(pushDoc);

      if (!devices.length) {
        const age = now - (Date.parse(item.at || '') || now);
        if (age > NO_TOKEN_EXPIRE_MS) {
          if (await writeFinal({ status: 'failed', attempts: MAX_ATTEMPTS, lastError: 'no-device-registered', failedAt: new Date().toISOString() })) summary.failed++;
        } else {
          // Customer has not tapped Enable yet: stay pending (inbox
          // already has it), retry next runs for up to 7 days.
          // WHY attempts reset: waiting for a device is not a send
          // attempt; claim-time increment must not eat the retry budget.
          if (await writeFinal({ status: 'pending', attempts: item.attempts || 0, lastError: 'no-device-yet', lastCheckedAt: new Date().toISOString() })) summary.waitingNoToken++;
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
      if (dead.length) {
        if (await pruneTokens(fs, item.uid, dead)) summary.pruned += dead.length;
        else summary.pruneWriteFailed++;
      }

      if (delivered > 0) {
        if (await writeFinal({ status: 'sent', attempts, delivered, pruned: dead.length, sentAt: new Date().toISOString(), lastError: '' })) summary.sent++;
      } else if (retryable > 0 && attempts < MAX_ATTEMPTS) {
        const backoffMin = attempts === 1 ? 10 : 30;
        if (await writeFinal({ status: 'failed', attempts, lastError: 'fcm-temporary',
          nextRetryAt: new Date(now + backoffMin * 60000).toISOString() })) summary.failed++;
      } else {
        if (await writeFinal({ status: 'failed', attempts: Math.max(attempts, retryable ? attempts : MAX_ATTEMPTS),
          lastError: dead.length ? 'all-tokens-invalid' : 'fcm-rejected', failedAt: new Date().toISOString() })) summary.failed++;
      }
    } catch (e) {
      // Never log the item body/token; message only.
      console.error('queue item ' + item.id + ' error: ' + e.message);
      // WHY checked: previously a failed write here silently left the
      // item 'sending' for stale reclaim (possible duplicate send).
      if (await writeFinal({ status: 'failed', attempts,
        lastError: 'sender-error',
        nextRetryAt: new Date(now + 10 * 60000).toISOString() })) summary.failed++;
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
                   buildFcmMessage, classifyFcmError, isEligible, MAX_ATTEMPTS,
                   validateQueueItem, dedupeItems, claimIdFor, collectPages, patchWithRetry, ALLOWED_URLS };
