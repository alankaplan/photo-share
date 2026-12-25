// HTTP server: accounts, access control and storage of encrypted blobs.
// It never receives a password, a private key or an unencrypted photo.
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

export function createApp({ dataDir, quotaBytes = 5 * 1024 ** 3, trustedProxies = 0, origin }) {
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
    CREATE TABLE IF NOT EXISTS photos (
      id TEXT PRIMARY KEY, blob TEXT NOT NULL UNIQUE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      meta TEXT NOT NULL, bytes INTEGER NOT NULL, created_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS photos_owner ON photos(owner_id);
    -- One row per person who can open a photo, the owner included.
    CREATE TABLE IF NOT EXISTS shares (
      photo_id TEXT NOT NULL REFERENCES photos(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      wrapped_key TEXT NOT NULL, PRIMARY KEY (photo_id, user_id));
    CREATE INDEX IF NOT EXISTS shares_user ON shares(user_id);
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

  const blobPath = (blob, kind) => path.join(blobDir, `${blob}.${kind}`);
  const removeBlobs = (blobs) => {
    for (const b of blobs) for (const k of ['thumb', 'full']) fs.rmSync(blobPath(b, k), { force: true });
  };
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
  const cleanup = () => {
    const now = Date.now();
    for (const [k, h] of hits) if (h.reset < now) hits.delete(k);
    for (const [k, c] of challenges) if (c.expires < now) challenges.delete(k);
    q('DELETE FROM sessions WHERE expires_at < ?').run(now);
    q('DELETE FROM invites WHERE expires_at < ?').run(now);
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

  function shareKeys(list) {
    if (!Array.isArray(list) || list.length > 500) fail(400, 'Invalid recipients');
    return list.map((k) => {
      if (!UUID.test(k?.userId) || !q('SELECT 1 FROM users WHERE id = ?').get(k.userId)) {
        fail(400, 'One of those people no longer has an account');
      }
      return { userId: k.userId, key: b64(k.key, 'photo key', WRAPPED_KEY_BYTES) };
    });
  }
  const ownPhoto = (id, user) =>
    q('SELECT * FROM photos WHERE id = ? AND owner_id = ?').get(id, user.id) ?? fail(404, 'Photo not found');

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
      q('DELETE FROM sessions WHERE token_hash = ?').run(sessionHash(req));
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
      const blobs = q('SELECT blob FROM photos WHERE owner_id = ?').all(id).map((r) => r.blob);
      if (!q('DELETE FROM users WHERE id = ?').run(id).changes) fail(404, 'Person not found');
      removeBlobs(blobs);
      return {};
    },
    'POST /api/invites': async (req) => {
      requireAdmin(req);
      return { code: createInvite() };
    },
    'GET /api/photos': async (req) => {
      const user = requireUser(req);
      const recipients = new Map();
      for (const r of q(`SELECT s.photo_id, s.user_id FROM shares s JOIN photos p ON p.id = s.photo_id
                         WHERE p.owner_id = ? AND s.user_id <> p.owner_id`).all(user.id)) {
        if (!recipients.has(r.photo_id)) recipients.set(r.photo_id, []);
        recipients.get(r.photo_id).push(r.user_id);
      }
      return {
        photos: q(`SELECT p.*, s.wrapped_key, u.username AS owner FROM shares s
                   JOIN photos p ON p.id = s.photo_id JOIN users u ON u.id = p.owner_id
                   WHERE s.user_id = ? ORDER BY p.created_at DESC, p.rowid DESC`).all(user.id).map((p) => ({
          id: p.id, owner: p.owner, mine: p.owner_id === user.id, createdAt: p.created_at,
          meta: p.meta, key: p.wrapped_key,
          // Only the owner learns who else a photo was shared with.
          ...(p.owner_id === user.id && { recipients: recipients.get(p.id) ?? [] }),
        })),
      };
    },
    // Body: 4-byte big-endian header length, JSON header, thumbnail, full image.
    'POST /api/photos': async (req) => {
      const user = requireUser(req);
      const buf = await readBody(req, MAX_UPLOAD);
      const headerLen = buf.length >= 4 ? buf.readUInt32BE(0) : 0;
      if (!headerLen || headerLen > MAX_JSON || 4 + headerLen > buf.length) fail(400, 'Invalid upload');
      const header = parseJson(buf.subarray(4, 4 + headerLen));
      const data = buf.subarray(4 + headerLen);
      if (!UUID.test(header.id)) fail(400, 'Invalid upload');
      const meta = b64(header.meta, 'details', 28, 8192);
      if (!Number.isInteger(header.thumbSize) || header.thumbSize < 28 || data.length - header.thumbSize < 28) {
        fail(400, 'Invalid upload');
      }
      const blob = crypto.randomUUID();
      try {
        const opts = { flag: 'wx', mode: 0o600 };
        await fs.promises.writeFile(blobPath(blob, 'thumb'), data.subarray(0, header.thumbSize), opts);
        await fs.promises.writeFile(blobPath(blob, 'full'), data.subarray(header.thumbSize), opts);
        tx(() => {
          const keys = shareKeys(header.keys);
          if (!keys.some((k) => k.userId === user.id)) fail(400, 'Invalid upload');
          if (q('SELECT 1 FROM photos WHERE id = ?').get(header.id)) fail(409, 'Already uploaded');
          const used = q('SELECT COALESCE(SUM(bytes), 0) AS n FROM photos WHERE owner_id = ?').get(user.id).n;
          if (used + data.length > quotaBytes) fail(413, 'Your storage is full. Delete some photos first');
          q('INSERT INTO photos VALUES (?,?,?,?,?,?)').run(header.id, blob, user.id, meta, data.length, Date.now());
          for (const k of keys) q('INSERT OR REPLACE INTO shares VALUES (?,?,?)').run(header.id, k.userId, k.key);
        });
      } catch (e) {
        removeBlobs([blob]);
        throw e;
      }
      return { id: header.id };
    },
    'GET /api/photos/:id/:sub': async (req, res, _body, id, kind) => {
      const user = requireUser(req);
      if (kind !== 'thumb' && kind !== 'full') fail(404, 'Not found');
      const p = q(`SELECT p.blob FROM photos p JOIN shares s ON s.photo_id = p.id
                   WHERE p.id = ? AND s.user_id = ?`).get(id, user.id) ?? fail(404, 'Photo not found');
      const data = await fs.promises.readFile(blobPath(p.blob, kind));
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': data.length });
      res.end(data);
    },
    'PUT /api/photos/:id/:sub': async (req, _res, body, id, sub) => {
      const user = requireUser(req);
      if (sub !== 'recipients') fail(404, 'Not found');
      ownPhoto(id, user);
      if (!Array.isArray(body.remove) || body.remove.some((r) => !UUID.test(r) || r === user.id)) {
        fail(400, 'Invalid recipients');
      }
      tx(() => {
        for (const r of body.remove) q('DELETE FROM shares WHERE photo_id = ? AND user_id = ?').run(id, r);
        for (const k of shareKeys(body.add)) {
          if (k.userId === user.id) fail(400, 'Invalid recipients');
          q('INSERT OR REPLACE INTO shares VALUES (?,?,?)').run(id, k.userId, k.key);
        }
      });
      return {};
    },
    // The owner deletes the photo for everyone; a recipient only drops their own access.
    'DELETE /api/photos/:id': async (req, _res, _body, id) => {
      const user = requireUser(req);
      const p = q('SELECT blob FROM photos WHERE id = ? AND owner_id = ?').get(id, user.id);
      if (p) {
        q('DELETE FROM photos WHERE id = ?').run(id);
        removeBlobs([p.blob]);
      } else if (!q('DELETE FROM shares WHERE photo_id = ? AND user_id = ?').run(id, user.id).changes) {
        fail(404, 'Photo not found');
      }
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
    const [, , resource, id, sub] = pathname.split('/');
    let route = routes[`${req.method} ${pathname}`];
    if (!route && UUID.test(id)) {
      const pattern = `/api/${resource}/:id${sub ? '/:sub' : ''}`;
      if (pathname === `/api/${resource}/${id}${sub ? `/${sub}` : ''}`) route = routes[`${req.method} ${pattern}`];
    }
    if (!route) fail(404, 'Not found');
    const isUpload = req.method === 'POST' && pathname === '/api/photos';
    const hasJson = !isUpload && (req.method === 'POST' || req.method === 'PUT');
    const body = hasJson ? parseJson(await readBody(req, MAX_JSON)) : null;
    const result = await route(req, res, body, id, sub);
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
  server.on('close', () => { clearInterval(timer); db.close(); });

  return { server, isEmpty, createInvite };
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 3000);
  const baseUrl = (process.env.BASE_URL ?? `http://localhost:${port}`).replace(/\/$/, '');
  const app = createApp({
    origin: new URL(baseUrl).origin,
    dataDir: path.resolve(process.env.DATA_DIR ?? 'data'),
    quotaBytes: Number(process.env.QUOTA_MB ?? 5120) * 1024 * 1024,
    trustedProxies: Number(process.env.TRUSTED_PROXIES ?? 0),
  });
  app.server.listen(port, process.env.HOST ?? '127.0.0.1', () => {
    console.log(`Photo Share is running at ${baseUrl}`);
    if (app.isEmpty()) {
      console.log(`\nCreate the administrator account with this one-time link:\n  ${baseUrl}/#invite=${app.createInvite()}\n`);
    }
  });
  for (const s of ['SIGINT', 'SIGTERM']) {
    process.on(s, () => { app.server.close(() => process.exit(0)); app.server.closeAllConnections(); });
  }
}
