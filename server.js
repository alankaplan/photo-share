// HTTP server: accounts, introductions between browsers, and a temporary drop-off for encrypted photos.
// It never receives a password, a private key or an unencrypted photo.
import dgram from 'node:dgram';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/crypto.js': ['crypto.js', 'text/javascript; charset=utf-8'],
  '/api.js': ['api.js', 'text/javascript; charset=utf-8'],
  '/courier.js': ['courier.js', 'text/javascript; charset=utf-8'],
  '/direct.js': ['direct.js', 'text/javascript; charset=utf-8'],
  '/store.js': ['store.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
};
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; " +
    "form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

const DAY = 86_400_000;
const SESSION_MS = 14 * DAY;
const INVITE_MS = 7 * DAY;
const DROP_MS = 7 * DAY;
const RECORD_MS = 30 * DAY; // how long delivery results are kept for the sender
const MAX_STREAMS = 10; // live connections per person
const CHALLENGE_MS = 5 * 60_000;
const MAX_PASSKEYS = 20;
const MAX_JSON = 256 * 1024;
const MAX_UPLOAD = 30 * 1024 * 1024;
const WRAPPED_KEY_BYTES = 384; // RSA-3072 output
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const fail = (status, message) => { throw new HttpError(status, message); };

const scrypt = promisify(crypto.scrypt);
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const token = () => crypto.randomBytes(32).toString('base64url');

async function hashSecret(secret) {
  const salt = crypto.randomBytes(16);
  return `${salt.toString('base64')}:${(await scrypt(secret, salt, 32)).toString('base64')}`;
}
const DUMMY_HASH = await hashSecret(token());
async function checkSecret(secret, stored) {
  const [salt, hash] = (stored ?? DUMMY_HASH).split(':').map((p) => Buffer.from(p, 'base64'));
  const ok = crypto.timingSafeEqual(await scrypt(secret, salt, 32), hash);
  return ok && stored != null;
}

// Input validation -----------------------------------------------------------
function b64(value, name, min, max = min) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) fail(400, `Invalid ${name}`);
  const size = Buffer.from(value, 'base64').length;
  if (size < min || size > max) fail(400, `Invalid ${name}`);
  return value;
}
function username(value) {
  const name = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!/^[a-z0-9][a-z0-9._-]{1,31}$/.test(name)) {
    fail(400, 'Usernames are 2–32 characters: letters, numbers, dots, dashes and underscores');
  }
  return name;
}
const credentials = (b) => ({
  salt: b64(b.salt, 'salt', 16),
  authKey: b64(b.authKey, 'key', 32),
  encPriv: b64(b.encPriv, 'private key', 500, 4000),
});

// WebAuthn (passkeys) ---------------------------------------------------------
// Checks shared by registration and sign-in: https://www.w3.org/TR/webauthn-3/
// Returns the challenge, which the caller must still look up and consume.
function checkCeremony({ type, clientData, authData, origin, rpId }) {
  const client = parseJson(clientData);
  if (client.type !== type || client.origin !== origin || client.crossOrigin === true
    || typeof client.challenge !== 'string') fail(400, 'Invalid passkey response');
  const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
  if (!authData.subarray(0, 32).equals(rpIdHash)) fail(400, 'Invalid passkey response');
  // 0x01: user present. 0x04: user verified by fingerprint, face or PIN.
  if ((authData[32] & 0x05) !== 0x05) fail(400, 'Your device did not confirm it was you');
  return client.challenge;
}
function passkeyPublicKey(spki) {
  let key;
  try { key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' }); } catch { fail(400, 'Invalid passkey'); }
  const { namedCurve, modulusLength } = key.asymmetricKeyDetails;
  const ok = key.asymmetricKeyType === 'ed25519'
    || (key.asymmetricKeyType === 'ec' && namedCurve === 'prime256v1')
    || (key.asymmetricKeyType === 'rsa' && modulusLength >= 2048 && modulusLength <= 4096);
  return ok ? key : fail(400, 'This type of passkey is not supported');
}
function validSignature(spki, authData, clientData, signature) {
  const key = passkeyPublicKey(spki);
  const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientData).digest()]);
  return crypto.verify(key.asymmetricKeyType === 'ed25519' ? null : 'sha256', signed, key, signature);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const tooBig = () => reject(new HttpError(413, 'That is too large to upload'));
    if (Number(req.headers['content-length']) > limit) return tooBig();
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { chunks.length = 0; req.pause(); tooBig(); } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
    req.on('close', () => reject(new HttpError(400, 'Upload interrupted')));
  });
}
function parseJson(buf) {
  let value;
  try { value = JSON.parse(buf.toString('utf8')); } catch { fail(400, 'Invalid request'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(400, 'Invalid request');
  return value;
}

export function createApp({ dataDir, quotaBytes = 1024 ** 3, trustedProxies = 0, origin, iceServers = [], dropMs = DROP_MS }) {
  const rpId = new URL(origin).hostname;
  const blobDir = path.join(dataDir, 'blobs');
  fs.mkdirSync(blobDir, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(path.join(dataDir, 'photo-share.db'));
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, is_admin INTEGER NOT NULL,
      salt TEXT NOT NULL, auth_hash TEXT NOT NULL, recovery_hash TEXT NOT NULL,
      public_key TEXT NOT NULL, enc_priv TEXT NOT NULL, enc_priv_recovery TEXT NOT NULL,
      created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
    -- enc_priv is another copy of the private key, encrypted with a secret only the passkey can produce.
    CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      public_key TEXT NOT NULL, enc_priv TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
    CREATE TABLE IF NOT EXISTS invites (code_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
    -- Photos waiting to be collected. The blob is deleted when nobody is left to collect it, or at expires_at;
    -- the row stays for RECORD_MS so the sender can learn what happened.
    CREATE TABLE IF NOT EXISTS drops (
      id TEXT PRIMARY KEY, photo_id TEXT NOT NULL, blob TEXT UNIQUE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      meta TEXT NOT NULL, thumb_size INTEGER NOT NULL, bytes INTEGER NOT NULL,
      created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS drops_owner ON drops(owner_id);
    CREATE TABLE IF NOT EXISTS deliveries (
      drop_id TEXT NOT NULL REFERENCES drops(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      wrapped_key TEXT NOT NULL,
      state TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'cancelled', 'expired')),
      PRIMARY KEY (drop_id, user_id));
    CREATE INDEX IF NOT EXISTS deliveries_user ON deliveries(user_id, state);
    -- Requests from a sender asking a recipient's app to delete a photo it already received.
    CREATE TABLE IF NOT EXISTS recalls (
      photo_id TEXT NOT NULL,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      done INTEGER NOT NULL, created_at INTEGER NOT NULL,
      PRIMARY KEY (photo_id, owner_id, user_id));
    CREATE INDEX IF NOT EXISTS recalls_user ON recalls(user_id);
  `);
  const statements = new Map();
  const q = (sql) => {
    if (!statements.has(sql)) statements.set(sql, db.prepare(sql));
    return statements.get(sql);
  };
  const tx = (fn) => {
    db.exec('BEGIN IMMEDIATE');
    try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
  };

  q("INSERT OR IGNORE INTO config VALUES ('salt_secret', ?)").run(token());
  const saltSecret = q("SELECT value FROM config WHERE key = 'salt_secret'").get().value;

  const blobPath = (blob) => path.join(blobDir, `${blob}.drop`);
  const removeBlob = (blob) => fs.rmSync(blobPath(blob), { force: true });
  // Deletes the stored data of every drop that nobody is waiting for any more.
  function clearFinishedDrops() {
    const done = q(`SELECT id, blob FROM drops WHERE blob IS NOT NULL AND NOT EXISTS
                    (SELECT 1 FROM deliveries WHERE drop_id = drops.id AND state = 'pending')`).all();
    for (const d of done) {
      removeBlob(d.blob);
      q("UPDATE drops SET blob = NULL, meta = '' WHERE id = ?").run(d.id);
    }
  }
  const findUser = (name) => q('SELECT * FROM users WHERE username = ?').get(name);
  const isEmpty = () => !q('SELECT 1 FROM users LIMIT 1').get();

  function createInvite() {
    const code = token();
    q('INSERT INTO invites VALUES (?, ?)').run(sha256(code), Date.now() + INVITE_MS);
    return code;
  }

  // Rate limiting (in memory) -------------------------------------------------
  const hits = new Map();
  function limit(key, max, windowMs) {
    const now = Date.now();
    let h = hits.get(key);
    if (!h || h.reset < now) hits.set(key, (h = { n: 0, reset: now + windowMs }));
    if (++h.n > max) fail(429, 'Too many attempts. Please wait 15 minutes and try again');
  }
  function limitAuth(req, name = '') {
    const ip = clientIp(req);
    limit(`ip:${ip}`, 60, 15 * 60_000);
    if (name) {
      limit(`ip-user:${ip}:${name}`, 10, 15 * 60_000);
      limit(`user:${name}`, 100, 15 * 60_000);
    }
  }
  // Passkey challenges (in memory): single use, short lived, and tied to one purpose.
  const challenges = new Map();
  function newChallenge(purpose) {
    if (challenges.size >= 10_000) challenges.delete(challenges.keys().next().value);
    const challenge = token();
    challenges.set(challenge, { purpose, expires: Date.now() + CHALLENGE_MS });
    return challenge;
  }
  function useChallenge(challenge, purpose) {
    const c = challenges.get(challenge);
    challenges.delete(challenge);
    if (!c || c.purpose !== purpose || c.expires < Date.now()) fail(400, 'That took too long. Please try again');
  }
  function clientIp(req) {
    if (trustedProxies > 0) {
      // Each trusted proxy appends one address; anything further left is client-supplied.
      const chain = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
      const ip = chain.at(-trustedProxies);
      if (ip) return ip;
    }
    return req.socket.remoteAddress;
  }
  // Live connections (server-sent events) -------------------------------------
  const streams = new Map(); // connection id -> { userId, session, expires, res }, oldest first
  const waiting = new Map(); // offline user id -> ids of the people who tried to reach them
  const streamsOf = (userId) => [...streams.entries()].filter(([, s]) => s.userId === userId);
  const write = (stream, event, data = {}) => stream.res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  const push = (userId, event, data) => { for (const [, s] of streamsOf(userId)) write(s, event, data); };
  function closeStreams(match) {
    for (const [id, s] of streams) if (match(s)) { streams.delete(id); s.res.end(); }
  }
  const heartbeat = setInterval(() => { for (const s of streams.values()) s.res.write(':\n\n'); }, 25_000);
  heartbeat.unref();

  function expireDrops(now) {
    const owners = q(`SELECT DISTINCT d.owner_id AS id FROM drops d JOIN deliveries v ON v.drop_id = d.id
                      WHERE d.expires_at <= ? AND v.state = 'pending'`).all(now);
    q(`UPDATE deliveries SET state = 'expired', wrapped_key = '' WHERE state = 'pending'
       AND drop_id IN (SELECT id FROM drops WHERE expires_at <= ?)`).run(now);
    clearFinishedDrops();
    q('DELETE FROM drops WHERE created_at < ? AND blob IS NULL').run(now - RECORD_MS);
    q('DELETE FROM recalls WHERE created_at < ?').run(now - RECORD_MS);
    for (const o of owners) push(o.id, 'sync');
  }
  const cleanup = () => {
    const now = Date.now();
    for (const [k, h] of hits) if (h.reset < now) hits.delete(k);
    for (const [k, c] of challenges) if (c.expires < now) challenges.delete(k);
    q('DELETE FROM sessions WHERE expires_at < ?').run(now);
    q('DELETE FROM invites WHERE expires_at < ?').run(now);
    closeStreams((s) => s.expires < now);
    expireDrops(now);
  };
  cleanup();
  const timer = setInterval(cleanup, 10 * 60_000);
  timer.unref();

  // Sessions ------------------------------------------------------------------
  // Cookies are always Secure, except on localhost, where Safari would drop them.
  const isLocal = (req) => /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(req.headers.host ?? '');
  const cookieName = (req) => (isLocal(req) ? 'session' : '__Host-session');
  function setCookie(req, res, value, maxAge) {
    res.setHeader('Set-Cookie',
      `${cookieName(req)}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${isLocal(req) ? '' : '; Secure'}`);
  }
  function startSession(req, res, userId) {
    const t = token();
    q('INSERT INTO sessions VALUES (?, ?, ?)').run(sha256(t), userId, Date.now() + SESSION_MS);
    setCookie(req, res, t, SESSION_MS / 1000);
  }
  function sessionHash(req) {
    const prefix = `${cookieName(req)}=`;
    const c = (req.headers.cookie ?? '').split(';').map((s) => s.trim()).find((s) => s.startsWith(prefix));
    return c ? sha256(c.slice(prefix.length)) : '';
  }
  function requireUser(req) {
    return q('SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?')
      .get(sessionHash(req), Date.now()) ?? fail(401, 'Please sign in');
  }
  function requireAdmin(req) {
    const user = requireUser(req);
    if (!user.is_admin) fail(403, 'Only the administrator can do that');
    return user;
  }
  const self = (u) => ({ id: u.id, username: u.username, isAdmin: !!u.is_admin });

  const member = (id) => {
    if (!UUID.test(id) || !q('SELECT 1 FROM users WHERE id = ?').get(id)) fail(404, 'That person no longer has an account');
    return id;
  };
  const photoId = (id) => (UUID.test(id) ? id : fail(400, 'Invalid photo'));

  // Routes --------------------------------------------------------------------
  const routes = {
    'POST /api/salt': async (req, _res, body) => {
      const name = username(body.username);
      limit(`salt:${clientIp(req)}`, 120, 15 * 60_000);
      // Unknown names get a stable fake salt, so this does not reveal who has an account.
      const fake = crypto.createHmac('sha256', saltSecret).update(name).digest().subarray(0, 16).toString('base64');
      return { salt: findUser(name)?.salt ?? fake };
    },
    'POST /api/register': async (req, res, body) => {
      limitAuth(req);
      const name = username(body.username);
      const c = credentials(body);
      const recoveryAuth = b64(body.recoveryAuth, 'recovery key', 32);
      const publicKey = b64(body.publicKey, 'public key', 400, 450);
      const encPrivRecovery = b64(body.encPrivRecovery, 'private key', 500, 4000);
      const invite = sha256(String(body.invite ?? ''));
      const validInvite = () =>
        q('SELECT 1 FROM invites WHERE code_hash = ? AND expires_at > ?').get(invite, Date.now())
        ?? fail(403, 'This invitation has expired or was already used. Ask for a new one');
      validInvite();
      const [authHash, recoveryHash] = [await hashSecret(c.authKey), await hashSecret(recoveryAuth)];
      const id = crypto.randomUUID();
      tx(() => {
        validInvite(); // again: another request may have used it while we were hashing
        if (findUser(name)) fail(409, 'That username is taken');
        q('INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?,?)').run(id, name, isEmpty() ? 1 : 0, c.salt, authHash,
          recoveryHash, publicKey, c.encPriv, encPrivRecovery, Date.now());
        q('DELETE FROM invites WHERE code_hash = ?').run(invite);
      });
      startSession(req, res, id);
      return { user: self(findUser(name)) };
    },
    'POST /api/login': async (req, res, body) => {
      const name = username(body.username);
      const authKey = b64(body.authKey, 'key', 32);
      limitAuth(req, name);
      const user = findUser(name);
      if (!(await checkSecret(authKey, user?.auth_hash))) fail(401, 'Wrong username or password');
      startSession(req, res, user.id);
      return { user: self(user), encPriv: user.enc_priv };
    },
    'POST /api/recover/start': async (req, _res, body) => {
      const name = username(body.username);
      limitAuth(req, name);
      const user = findUser(name);
      if (!(await checkSecret(b64(body.recoveryAuth, 'recovery key', 32), user?.recovery_hash))) {
        fail(401, 'Wrong username or recovery code');
      }
      return { encPrivRecovery: user.enc_priv_recovery };
    },
    'POST /api/recover/finish': async (req, res, body) => {
      const name = username(body.username);
      limitAuth(req, name);
      const user = findUser(name);
      if (!(await checkSecret(b64(body.recoveryAuth, 'recovery key', 32), user?.recovery_hash))) {
        fail(401, 'Wrong username or recovery code');
      }
      const c = credentials(body);
      const hash = await hashSecret(c.authKey);
      tx(() => {
        q('UPDATE users SET salt = ?, auth_hash = ?, enc_priv = ? WHERE id = ?').run(c.salt, hash, c.encPriv, user.id);
        q('DELETE FROM sessions WHERE user_id = ?').run(user.id);
      });
      closeStreams((s) => s.userId === user.id);
      startSession(req, res, user.id);
      return { user: self(user) };
    },
    'POST /api/password/start': async (req, _res, body) => {
      const user = requireUser(req);
      limitAuth(req, user.username);
      if (!(await checkSecret(b64(body.currentAuthKey, 'key', 32), user.auth_hash))) fail(403, 'Wrong current password');
      return { encPriv: user.enc_priv };
    },
    'POST /api/password/finish': async (req, res, body) => {
      const user = requireUser(req);
      limitAuth(req, user.username);
      if (!(await checkSecret(b64(body.currentAuthKey, 'key', 32), user.auth_hash))) fail(403, 'Wrong current password');
      const c = credentials(body);
      const hash = await hashSecret(c.authKey);
      tx(() => {
        q('UPDATE users SET salt = ?, auth_hash = ?, enc_priv = ? WHERE id = ?').run(c.salt, hash, c.encPriv, user.id);
        q('DELETE FROM sessions WHERE user_id = ?').run(user.id);
      });
      closeStreams((s) => s.userId === user.id);
      startSession(req, res, user.id);
      return {};
    },
    // Adding a passkey needs the current password: the browser must decrypt the private key
    // to make the new copy, and a borrowed signed-in browser must not be enough.
    'POST /api/passkeys/options': async (req, _res, body) => {
      const user = requireUser(req);
      limitAuth(req, user.username);
      if (!(await checkSecret(b64(body.currentAuthKey, 'key', 32), user.auth_hash))) fail(403, 'Wrong password');
      return {
        challenge: newChallenge(`register:${user.id}`), origin, rpId, encPriv: user.enc_priv,
        existing: q('SELECT credential_id FROM passkeys WHERE user_id = ?').all(user.id).map((r) => r.credential_id),
      };
    },
    'POST /api/passkeys': async (req, _res, body) => {
      const user = requireUser(req);
      const authData = Buffer.from(b64(body.authData, 'passkey', 55, 4096), 'base64');
      const clientData = Buffer.from(b64(body.clientData, 'passkey', 1, 4096), 'base64');
      useChallenge(checkCeremony({ type: 'webauthn.create', clientData, authData, origin, rpId }), `register:${user.id}`);
      // authData: rpIdHash 32, flags 1, counter 4, aaguid 16, id length 2, id
      const idEnd = 55 + authData.readUInt16BE(53);
      if (!(authData[32] & 0x40) || idEnd === 55 || idEnd > 55 + 1023 || idEnd > authData.length) fail(400, 'Invalid passkey');
      const credentialId = authData.subarray(55, idEnd).toString('base64');
      // No attestation is requested, so the key is as trustworthy as the signed-in user who sends it.
      const publicKey = b64(body.publicKey, 'passkey', 32, 1000);
      passkeyPublicKey(Buffer.from(publicKey, 'base64'));
      const encPriv = b64(body.encPriv, 'private key', 500, 4000);
      const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 60) : 'Passkey';
      tx(() => {
        if (q('SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?').get(user.id).n >= MAX_PASSKEYS) {
          fail(400, 'You have too many passkeys. Remove one first');
        }
        if (q('SELECT 1 FROM passkeys WHERE credential_id = ?').get(credentialId)) fail(409, 'That passkey is already added');
        q('INSERT INTO passkeys VALUES (?,?,?,?,?,?,?)').run(
          crypto.randomUUID(), credentialId, user.id, publicKey, encPriv, name, Date.now());
      });
      return {};
    },
    'GET /api/passkeys': async (req) => ({
      rpId,
      passkeys: q('SELECT id, credential_id, name, created_at FROM passkeys WHERE user_id = ? ORDER BY created_at')
        .all(requireUser(req).id)
        .map((p) => ({ id: p.id, credentialId: p.credential_id, name: p.name, createdAt: p.created_at })),
    }),
    'DELETE /api/passkeys/:id': async (req, _res, _body, id) => {
      const user = requireUser(req);
      if (!q('DELETE FROM passkeys WHERE id = ? AND user_id = ?').run(id, user.id).changes) fail(404, 'Passkey not found');
      return {};
    },
    'POST /api/passkey-login/options': async (req) => {
      limit(`challenge:${clientIp(req)}`, 120, 15 * 60_000);
      return { challenge: newChallenge('login'), origin, rpId };
    },
    'POST /api/passkey-login': async (req, res, body) => {
      limitAuth(req);
      const authData = Buffer.from(b64(body.authData, 'passkey', 37, 4096), 'base64');
      const clientData = Buffer.from(b64(body.clientData, 'passkey', 1, 4096), 'base64');
      const signature = Buffer.from(b64(body.signature, 'passkey', 1, 1024), 'base64');
      useChallenge(checkCeremony({ type: 'webauthn.get', clientData, authData, origin, rpId }), 'login');
      const passkey = q('SELECT * FROM passkeys WHERE credential_id = ?').get(b64(body.credentialId, 'passkey', 1, 1023));
      if (!passkey || !validSignature(Buffer.from(passkey.public_key, 'base64'), authData, clientData, signature)) {
        fail(401, 'This passkey is no longer accepted here. Sign in with your password');
      }
      startSession(req, res, passkey.user_id);
      return { user: self(q('SELECT * FROM users WHERE id = ?').get(passkey.user_id)), encPriv: passkey.enc_priv };
    },
    'POST /api/logout': async (req, res) => {
      const session = sessionHash(req);
      q('DELETE FROM sessions WHERE token_hash = ?').run(session);
      closeStreams((s) => s.session === session);
      setCookie(req, res, '', 0);
      return {};
    },
    'GET /api/me': async (req) => ({ user: self(requireUser(req)) }),
    'GET /api/users': async (req) => {
      requireUser(req);
      return {
        users: q('SELECT id, username, public_key FROM users ORDER BY username').all()
          .map((u) => ({ id: u.id, username: u.username, publicKey: u.public_key })),
      };
    },
    'DELETE /api/users/:id': async (req, _res, _body, id) => {
      const admin = requireAdmin(req);
      if (id === admin.id) fail(400, 'You cannot remove your own administrator account');
      const blobs = q('SELECT blob FROM drops WHERE owner_id = ? AND blob IS NOT NULL').all(id).map((r) => r.blob);
      if (!q('DELETE FROM users WHERE id = ?').run(id).changes) fail(404, 'Person not found');
      blobs.forEach(removeBlob);
      clearFinishedDrops(); // they may have been the last person a drop was waiting for
      closeStreams((s) => s.userId === id);
      return {};
    },
    'POST /api/invites': async (req) => {
      requireAdmin(req);
      return { code: createInvite() };
    },
    // Live updates: 'hello' on connecting, 'sync' when GET /api/sync has news, 'online' when someone
    // this person tried to reach connects, and 'signal' to set up a direct connection.
    'GET /api/events': async (req, res) => {
      const user = requireUser(req);
      const session = sessionHash(req);
      const mine = streamsOf(user.id);
      if (mine.length >= MAX_STREAMS) closeStreams((s) => s === mine[0][1]);
      const conn = crypto.randomUUID();
      const { expires_at: expires } = q('SELECT expires_at FROM sessions WHERE token_hash = ?').get(session);
      const stream = { userId: user.id, session, expires, res };
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'X-Accel-Buffering': 'no' });
      streams.set(conn, stream);
      res.on('close', () => streams.delete(conn));
      write(stream, 'hello', { conn, iceServers });
      const callers = waiting.get(user.id) ?? [];
      waiting.delete(user.id);
      for (const caller of callers) push(caller, 'online', { userId: user.id });
    },
    // Passes a connection offer or answer to someone else's browser. Photos never travel this way.
    'POST /api/signal': async (req, _res, body) => {
      const user = requireUser(req);
      limit(`signal:${user.id}`, 300, 60_000);
      const to = member(body.to);
      const { type, sdp } = body.data ?? {};
      if (!UUID.test(body.session) || !['offer', 'answer', 'decline'].includes(type)
        || (type !== 'decline' && (typeof sdp !== 'string' || sdp.length > 32_768))) fail(400, 'Invalid signal');
      // An answer names the exact connection; an offer goes to the one opened most recently.
      const target = body.conn ? streams.get(body.conn) : streamsOf(to).at(-1)?.[1];
      if (!target || target.userId !== to) {
        if (type === 'offer') {
          if (!waiting.has(to)) waiting.set(to, new Set());
          waiting.get(to).add(user.id);
        }
        return { online: false };
      }
      const from = streams.get(body.from);
      if (from?.userId !== user.id) fail(400, 'Invalid signal');
      write(target, 'signal', { from: user.id, conn: body.from, session: body.session, data: { type, sdp } });
      return { online: true };
    },
    'GET /api/sync': async (req) => {
      const user = requireUser(req);
      return {
        inbox: q(`SELECT d.id AS dropId, d.photo_id AS photoId, d.meta, d.thumb_size AS thumbSize, v.wrapped_key AS key,
                    u.id AS fromId, u.username AS fromName
                  FROM deliveries v JOIN drops d ON d.id = v.drop_id JOIN users u ON u.id = d.owner_id
                  WHERE v.user_id = ? AND v.state = 'pending' AND d.expires_at > ? ORDER BY d.created_at`)
          .all(user.id, Date.now()),
        outbox: q(`SELECT v.drop_id AS dropId, d.photo_id AS photoId, v.user_id AS userId, v.state
                   FROM deliveries v JOIN drops d ON d.id = v.drop_id WHERE d.owner_id = ?`).all(user.id),
        recalls: q('SELECT photo_id AS photoId, owner_id AS fromId FROM recalls WHERE user_id = ? AND done = 0').all(user.id),
        recalled: q('SELECT photo_id AS photoId, user_id AS userId FROM recalls WHERE owner_id = ? AND done = 1').all(user.id),
      };
    },
    // Body: 4-byte big-endian header length, JSON header, thumbnail, full image.
    // The browser picks the id, so repeating an upload whose reply was lost is harmless.
    'POST /api/drops': async (req) => {
      const user = requireUser(req);
      const buf = await readBody(req, MAX_UPLOAD);
      const headerLen = buf.length >= 4 ? buf.readUInt32BE(0) : 0;
      if (!headerLen || headerLen > MAX_JSON || 4 + headerLen > buf.length) fail(400, 'Invalid upload');
      const header = parseJson(buf.subarray(4, 4 + headerLen));
      const data = buf.subarray(4 + headerLen);
      if (!UUID.test(header.dropId)) fail(400, 'Invalid upload');
      const photo = photoId(header.photoId);
      const meta = b64(header.meta, 'details', 28, 8192);
      if (!Number.isInteger(header.thumbSize) || header.thumbSize < 28 || data.length - header.thumbSize < 28) {
        fail(400, 'Invalid upload');
      }
      if (!Array.isArray(header.keys) || !header.keys.length || header.keys.length > 500) fail(400, 'Invalid recipients');
      const blob = crypto.randomUUID();
      let recipients;
      try {
        await fs.promises.writeFile(blobPath(blob), data, { flag: 'wx', mode: 0o600 });
        recipients = tx(() => {
          const existing = q('SELECT owner_id FROM drops WHERE id = ?').get(header.dropId);
          if (existing) return existing.owner_id === user.id ? null : fail(409, 'Already uploaded');
          const keys = header.keys.map((k) => {
            if (k?.userId === user.id) fail(400, 'Invalid recipients');
            return { userId: member(k?.userId), key: b64(k.key, 'photo key', WRAPPED_KEY_BYTES) };
          });
          const used = q('SELECT COALESCE(SUM(bytes), 0) AS n FROM drops WHERE owner_id = ? AND blob IS NOT NULL').get(user.id).n;
          if (used + data.length > quotaBytes) {
            fail(413, 'Too many of your photos are waiting in the drop-off. Try again when some have been collected');
          }
          const now = Date.now();
          q('INSERT INTO drops VALUES (?,?,?,?,?,?,?,?,?)').run(
            header.dropId, photo, blob, user.id, meta, header.thumbSize, data.length, now, now + dropMs);
          for (const k of keys) q("INSERT OR REPLACE INTO deliveries VALUES (?,?,?,'pending')").run(header.dropId, k.userId, k.key);
          return keys.map((k) => k.userId);
        });
      } catch (e) {
        removeBlob(blob);
        throw e;
      }
      if (!recipients) removeBlob(blob);
      for (const r of recipients ?? []) push(r, 'sync');
      return {};
    },
    'GET /api/drops/:id': async (req, res, _body, id) => {
      const user = requireUser(req);
      const d = q(`SELECT d.blob FROM drops d JOIN deliveries v ON v.drop_id = d.id
                   WHERE d.id = ? AND v.user_id = ? AND v.state = 'pending' AND d.expires_at > ?`)
        .get(id, user.id, Date.now()) ?? fail(404, 'Photo not found');
      const data = await fs.promises.readFile(blobPath(d.blob)).catch((e) => {
        if (e.code === 'ENOENT') fail(404, 'Photo not found'); // cancelled a moment ago
        throw e;
      });
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': data.length });
      res.end(data);
    },
    // The recipient has saved the photo. 404 means it was cancelled or expired first.
    'POST /api/drops/:id/ack': async (req, _res, _body, id) => {
      const user = requireUser(req);
      const { changes } = q(`UPDATE deliveries SET state = 'delivered', wrapped_key = '' WHERE drop_id = ? AND user_id = ?
        AND state = 'pending' AND EXISTS (SELECT 1 FROM drops WHERE id = drop_id AND expires_at > ?)`).run(id, user.id, Date.now());
      if (changes) {
        clearFinishedDrops();
        push(q('SELECT owner_id FROM drops WHERE id = ?').get(id).owner_id, 'sync');
      } else if (!q("SELECT 1 FROM deliveries WHERE drop_id = ? AND user_id = ? AND state = 'delivered'").get(id, user.id)) {
        fail(404, 'Photo not found');
      }
      return {};
    },
    'POST /api/drops/:id/cancel': async (req, _res, body, id) => {
      const user = requireUser(req);
      const who = String(body.userId);
      const row = q(`SELECT v.state FROM deliveries v JOIN drops d ON d.id = v.drop_id
                     WHERE d.id = ? AND d.owner_id = ? AND v.user_id = ?`).get(id, user.id, who) ?? fail(404, 'Photo not found');
      if (row.state === 'delivered') fail(409, 'It has already been delivered');
      if (row.state === 'pending') {
        q("UPDATE deliveries SET state = 'cancelled', wrapped_key = '' WHERE drop_id = ? AND user_id = ?").run(id, who);
        clearFinishedDrops();
      }
      return {};
    },
    'POST /api/recalls': async (req, _res, body) => {
      const user = requireUser(req);
      const photo = photoId(body.photoId);
      const to = member(body.userId);
      if (body.withdraw) {
        q('DELETE FROM recalls WHERE photo_id = ? AND owner_id = ? AND user_id = ?').run(photo, user.id, to);
      } else {
        limit(`recall:${user.id}`, 1000, 60 * 60_000);
        q('INSERT OR REPLACE INTO recalls VALUES (?,?,?,0,?)').run(photo, user.id, to, Date.now());
        push(to, 'sync');
      }
      return {};
    },
    'POST /api/recalls/done': async (req, _res, body) => {
      const user = requireUser(req);
      const from = String(body.fromId);
      if (q('UPDATE recalls SET done = 1 WHERE photo_id = ? AND owner_id = ? AND user_id = ?')
        .run(photoId(body.photoId), from, user.id).changes) push(from, 'sync');
      return {};
    },
  };

  async function handle(req, res) {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    if (!isLocal(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    const { pathname } = new URL(req.url, 'http://x');

    if (!pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') fail(405, 'Method not allowed');
      if (pathname === '/healthz') return void res.end('ok');
      const file = Object.hasOwn(STATIC, pathname) ? STATIC[pathname] : fail(404, 'Not found');
      res.writeHead(200, { 'Content-Type': file[1], 'Cache-Control': 'no-cache' });
      return void res.end(await fs.promises.readFile(path.join(PUBLIC_DIR, file[0])));
    }

    res.setHeader('Cache-Control', 'private, no-store');
    // CSRF: other sites cannot send this header without a CORS preflight, which we never grant.
    if (req.method !== 'GET' && req.headers['x-photo-share'] !== '1') fail(403, 'Request refused');
    const [, , resource, id, ...rest] = pathname.split('/');
    let route = routes[`${req.method} ${pathname}`];
    if (!route && UUID.test(id)) route = routes[`${req.method} ${['/api', resource, ':id', ...rest].join('/')}`];
    if (!route) fail(404, 'Not found');
    const isUpload = req.method === 'POST' && pathname === '/api/drops';
    const hasJson = !isUpload && (req.method === 'POST' || req.method === 'PUT');
    const body = hasJson ? parseJson(await readBody(req, MAX_JSON)) : null;
    const result = await route(req, res, body, id);
    if (result) {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(result));
    }
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      const status = e instanceof HttpError ? e.status : 500;
      if (status === 500) console.error(e);
      if (res.headersSent) return res.destroy();
      // The body may be only partly read, so do not reuse this connection.
      if (!req.complete) res.setHeader('Connection', 'close');
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: status === 500 ? 'Something went wrong on the server' : e.message }));
    });
  });
  server.on('close', () => { clearInterval(timer); clearInterval(heartbeat); db.close(); });
  const legacy = q("SELECT 1 FROM sqlite_master WHERE name = 'photos'").get() && db.prepare('SELECT COUNT(*) AS n FROM photos').get().n;

  return { server, isEmpty, createInvite, expireDrops, legacyPhotos: legacy || 0 };
}

// A minimal STUN server (RFC 8489 binding requests only). It tells a browser its own public address,
// which two browsers need to connect directly, without involving a third-party service.
export function startStun(port, host) {
  const COOKIE = 0x2112a442;
  const socket = dgram.createSocket('udp4');
  socket.on('message', (msg, peer) => {
    if (msg.length < 20 || msg.readUInt16BE(0) !== 0x0001 || msg.readUInt32BE(4) !== COOKIE) return;
    const out = Buffer.alloc(32);
    out.writeUInt16BE(0x0101, 0); // binding success
    out.writeUInt16BE(12, 2);
    msg.copy(out, 4, 4, 20); // cookie and transaction id
    out.writeUInt16BE(0x0020, 20); // XOR-MAPPED-ADDRESS
    out.writeUInt16BE(8, 22);
    out[25] = 1; // IPv4
    out.writeUInt16BE(peer.port ^ (COOKIE >>> 16), 26);
    peer.address.split('.').forEach((n, i) => { out[28 + i] = Number(n) ^ msg[4 + i]; });
    socket.send(out, peer.port, peer.address);
  });
  socket.on('error', (e) => console.error(`Direct connections will be limited: the STUN port failed (${e.message})`));
  socket.bind(port, host);
  return socket;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 3000);
  const baseUrl = (process.env.BASE_URL ?? `http://localhost:${port}`).replace(/\/$/, '');
  const host = process.env.HOST ?? '127.0.0.1';
  // STUN_URL points at another STUN server, for hosts that cannot accept UDP.
  const stunPort = Number(process.env.STUN_PORT ?? 3478);
  const stunUrl = process.env.STUN_URL ?? (stunPort ? `stun:${new URL(baseUrl).hostname}:${stunPort}` : '');
  const stun = stunPort && !process.env.STUN_URL ? startStun(stunPort, host) : null;
  const app = createApp({
    iceServers: stunUrl ? [{ urls: stunUrl }] : [],
    origin: new URL(baseUrl).origin,
    dataDir: path.resolve(process.env.DATA_DIR ?? 'data'),
    quotaBytes: Number(process.env.QUOTA_MB ?? 1024) * 1024 * 1024,
    trustedProxies: Number(process.env.TRUSTED_PROXIES ?? 0),
  });
  if (app.legacyPhotos) {
    console.warn(`This data folder still holds ${app.legacyPhotos} photos from the earlier photo-library version. They have been `
      + 'left untouched, but this version cannot show them. Run git commit 1dbf420 to open and save them.');
  }
  app.server.listen(port, host, () => {
    console.log(`Photo Share is running at ${baseUrl}`);
    if (app.isEmpty()) {
      console.log(`\nCreate the administrator account with this one-time link:\n  ${baseUrl}/#invite=${app.createInvite()}\n`);
    }
  });
  for (const s of ['SIGINT', 'SIGTERM']) {
    process.on(s, () => { stun?.close(); app.server.close(() => process.exit(0)); app.server.closeAllConnections(); });
  }
}
