// Runs the real browser crypto module against a real server.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.js';
import nodeCrypto from 'node:crypto';
import * as C from '../public/crypto.js';

let app, base, dataDir;
const ORIGIN = 'https://photos.test';
const PASSWORD = 'correct horse battery';
const PIXELS = new TextEncoder().encode('SECRET-PIXELS '.repeat(50));

class Client {
  async req(method, url, body, headers = { 'X-Photo-Share': '1' }) {
    const raw = !body || body instanceof Blob;
    const res = await fetch(base + url, {
      method, body: raw ? body : JSON.stringify(body), headers: { ...headers, ...(this.cookie && { Cookie: this.cookie }) },
    });
    const set = res.headers.get('set-cookie');
    if (set) { this.cookie = set.split(';')[0]; this.setCookie = set; }
    const json = res.headers.get('content-type') === 'application/json';
    return { status: res.status, headers: res.headers, data: json ? await res.json() : await res.arrayBuffer() };
  }
  async register(username, invite) {
    const { pkcs8, publicKey } = await C.generateIdentity();
    this.code = C.newRecoveryCode();
    const rec = await C.deriveFromRecoveryCode(this.code);
    const res = await this.req('POST', '/api/register', {
      invite, username, publicKey, ...await seal(PASSWORD, pkcs8),
      recoveryAuth: rec.authKey, encPrivRecovery: await C.sealPrivateKey(rec.wrapKey, pkcs8),
    });
    if (res.status === 200) Object.assign(this, res.data.user, await C.loadIdentity(pkcs8));
    this.registeredPublicKey = publicKey;
    return res;
  }
  async login(username, password) {
    const { data } = await this.req('POST', '/api/salt', { username });
    const { authKey, wrapKey } = await C.deriveFromPassword(password, data.salt);
    const res = await this.req('POST', '/api/login', { username, authKey });
    if (res.status === 200) Object.assign(this, await C.loadIdentity(await C.openPrivateKey(wrapKey, res.data.encPriv)));
    return res;
  }
  async upload(recipients, id = crypto.randomUUID()) {
    const body = await C.buildUpload({ id, meta: { caption: 'Beach' }, thumb: PIXELS, full: PIXELS, recipients: [this, ...recipients] });
    return { id, ...await this.req('POST', '/api/photos', body) };
  }
  async photos() { return (await this.req('GET', '/api/photos')).data.photos; }
}
async function seal(password, pkcs8) {
  const salt = C.toB64(C.randomBytes(16));
  const { authKey, wrapKey } = await C.deriveFromPassword(password, salt);
  return { salt, authKey, encPriv: await C.sealPrivateKey(wrapKey, pkcs8) };
}
const [ann, bob, eve] = [new Client(), new Client(), new Client()];
const invite = async () => (await ann.req('POST', '/api/invites', {})).data.code;

before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'photo-share-'));
  app = createApp({ dataDir, quotaBytes: 20_000, origin: ORIGIN });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
  assert.equal((await ann.register('ann', app.createInvite())).status, 200);
  assert.equal((await bob.register('bob', await invite())).status, 200);
  assert.equal((await eve.register('eve', await invite())).status, 200);
});
after(async () => {
  app.server.closeAllConnections();
  await new Promise((r) => app.server.close(r));
  fs.rmSync(dataDir, { recursive: true });
});

test('accounts need an unused invitation, and only the first is an administrator', async () => {
  assert.deepEqual([ann.isAdmin, bob.isAdmin], [true, false]);
  assert.equal((await new Client().register('mallory', 'nope')).status, 403);
  const code = await invite();
  const results = await Promise.all([new Client().register('twin1', code), new Client().register('twin2', code)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 403]);
  assert.equal((await bob.req('POST', '/api/invites', {})).status, 403);
  assert.equal((await bob.req('DELETE', `/api/users/${eve.id}`)).status, 403);
});

test('only the chosen recipient can fetch and decrypt a photo', async () => {
  const { id, status } = await ann.upload([bob]);
  assert.equal(status, 200);
  const photo = (await bob.photos()).find((p) => p.id === id);
  assert.equal(photo.owner, 'ann');
  assert.equal(photo.recipients, undefined);
  const key = await C.importPhotoKey(await C.unwrapPhotoKey(photo.key, bob.privateKey));
  assert.equal((await C.openMeta(key, id, photo.meta)).caption, 'Beach');
  const { data } = await bob.req('GET', `/api/photos/${id}/full`);
  assert.deepEqual(new Uint8Array(await C.decrypt(key, data, `full:${id}`)), PIXELS);
  await assert.rejects(C.decrypt(key, data, `thumb:${id}`));
  await assert.rejects(C.unwrapPhotoKey(photo.key, eve.privateKey));

  assert.ok(!(await eve.photos()).some((p) => p.id === id));
  for (const c of [eve, new Client()]) {
    const expected = c === eve ? 404 : 401;
    for (const kind of ['full', 'thumb']) assert.equal((await c.req('GET', `/api/photos/${id}/${kind}`)).status, expected);
    assert.equal((await c.req('DELETE', `/api/photos/${id}`)).status, expected);
  }
});

test('only the owner changes sharing, and revoking takes effect at once', async () => {
  const { id } = await ann.upload([bob]);
  const mine = (await ann.photos()).find((p) => p.id === id);
  assert.deepEqual(mine.recipients, [bob.id]);
  const raw = await C.unwrapPhotoKey(mine.key, ann.privateKey);
  const add = [{ userId: eve.id, key: await C.wrapPhotoKey(raw, eve.publicKey) }];
  assert.equal((await bob.req('PUT', `/api/photos/${id}/recipients`, { add, remove: [] })).status, 404);
  assert.equal((await ann.req('PUT', `/api/photos/${id}/recipients`, { add, remove: [bob.id] })).status, 200);
  assert.equal((await bob.req('GET', `/api/photos/${id}/full`)).status, 404);
  assert.equal((await eve.req('GET', `/api/photos/${id}/full`)).status, 200);
  // A recipient's delete only drops their own access.
  assert.equal((await eve.req('DELETE', `/api/photos/${id}`)).status, 200);
  assert.equal((await eve.req('GET', `/api/photos/${id}/full`)).status, 404);
  assert.equal((await ann.req('GET', `/api/photos/${id}/full`)).status, 200);
});

test('nothing readable is stored on the server', async () => {
  await ann.upload([bob]);
  const files = fs.readdirSync(dataDir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile());
  assert.ok(files.length > 3);
  for (const f of files) {
    const data = fs.readFileSync(path.join(f.parentPath, f.name));
    for (const secret of ['SECRET-PIXELS', 'Beach', PASSWORD, ann.cookie.split('=')[1]]) {
      assert.ok(!data.includes(secret), `${f.name} contains ${secret}`);
    }
  }
});

test('an upload cannot replace an existing photo or exceed the quota', async () => {
  const { id } = await bob.upload([]);
  assert.equal((await eve.upload([], id)).status, 409);
  assert.equal((await bob.req('GET', `/api/photos/${id}/full`)).status, 200);
  let last;
  for (let i = 0; i < 15; i++) last = await bob.upload([]);
  assert.equal(last.status, 413);
  const stored = fs.readdirSync(path.join(dataDir, 'blobs')).length;
  await bob.upload([]);
  assert.equal(fs.readdirSync(path.join(dataDir, 'blobs')).length, stored);
});

test('sign-in, sign-out and the recovery code', async () => {
  const c = new Client();
  assert.equal((await c.login('bob', 'wrong password!')).status, 401);
  assert.equal((await c.login('nobody', PASSWORD)).status, 401);
  assert.equal((await c.login('BOB', PASSWORD)).status, 200);
  assert.equal(c.publicKey, bob.registeredPublicKey);
  assert.match(c.setCookie, /HttpOnly; SameSite=Strict/);
  await c.req('POST', '/api/logout', {});
  assert.equal((await c.req('GET', '/api/me')).status, 401);

  const session = new Client();
  await session.login('bob', PASSWORD);
  const rec = await C.deriveFromRecoveryCode(bob.code.toLowerCase());
  const { data } = await c.req('POST', '/api/recover/start', { username: 'bob', recoveryAuth: rec.authKey });
  const pkcs8 = await C.openPrivateKey(rec.wrapKey, data.encPrivRecovery);
  const res = await c.req('POST', '/api/recover/finish', {
    username: 'bob', recoveryAuth: rec.authKey, ...await seal('another long password', pkcs8),
  });
  assert.equal(res.status, 200);
  assert.equal((await session.req('GET', '/api/me')).status, 401, 'old sessions end');
  assert.equal((await new Client().login('bob', PASSWORD)).status, 401);
  assert.equal((await bob.login('bob', 'another long password')).status, 200);
});

// A minimal software passkey.
class Authenticator {
  constructor() {
    this.id = nodeCrypto.randomBytes(16);
    this.keys = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.secret = nodeCrypto.randomBytes(32); // stands in for the PRF output
  }
  respond(type, challenge, { origin = ORIGIN, rpId = 'photos.test', flags = 0x05 } = {}) {
    const create = type === 'webauthn.create';
    const idLength = Buffer.from([0, this.id.length]);
    const authData = Buffer.concat([nodeCrypto.createHash('sha256').update(rpId).digest(),
      Buffer.from([flags | (create ? 0x40 : 0), 0, 0, 0, 0]), ...(create ? [Buffer.alloc(16), idLength, this.id] : [])]);
    const clientData = Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
    const signed = Buffer.concat([authData, nodeCrypto.createHash('sha256').update(clientData).digest()]);
    return {
      credentialId: this.id.toString('base64'), authData: authData.toString('base64'), clientData: clientData.toString('base64'),
      signature: nodeCrypto.sign('sha256', signed, this.keys.privateKey).toString('base64'),
    };
  }
}

test('passkeys: adding, signing in, forgeries and removal', async () => {
  const c = new Client();
  await c.register('pat', await invite());
  const { data: { salt } } = await c.req('POST', '/api/salt', { username: 'pat' });
  const { authKey, wrapKey } = await C.deriveFromPassword(PASSWORD, salt);
  const key = new Authenticator();
  const options = () => c.req('POST', '/api/passkeys/options', { currentAuthKey: authKey });
  assert.equal((await c.req('POST', '/api/passkeys/options', { currentAuthKey: C.toB64(C.randomBytes(32)) })).status, 403);

  const { data: opts } = await options();
  const pkcs8 = await C.openPrivateKey(wrapKey, opts.encPriv);
  const registration = {
    ...key.respond('webauthn.create', opts.challenge), name: 'Test',
    publicKey: key.keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    encPriv: await C.sealPrivateKey(await C.deriveFromPasskey(key.secret), pkcs8),
  };
  assert.equal((await new Client().req('POST', '/api/passkeys', registration)).status, 401);
  assert.equal((await c.req('POST', '/api/passkeys', registration)).status, 200);
  assert.equal((await c.req('POST', '/api/passkeys', registration)).status, 400, 'challenge works once');

  const challenge = async () => (await new Client().req('POST', '/api/passkey-login/options', {})).data.challenge;
  const login = (body, client = new Client()) => client.req('POST', '/api/passkey-login', body);
  const fresh = new Client();
  const good = key.respond('webauthn.get', await challenge());
  const res = await login(good, fresh);
  assert.equal(res.status, 200);
  assert.equal(res.data.user.username, 'pat');
  const identity = await C.loadIdentity(await C.openPrivateKey(await C.deriveFromPasskey(key.secret), res.data.encPriv));
  assert.equal(identity.publicKey, c.registeredPublicKey);
  assert.equal((await fresh.req('GET', '/api/me')).status, 200);

  assert.equal((await login(good)).status, 400, 'replay');
  assert.equal((await login(key.respond('webauthn.get', 'made-up'))).status, 400);
  assert.equal((await login(key.respond('webauthn.get', (await options()).data.challenge))).status, 400, 'wrong purpose');
  assert.equal((await login(key.respond('webauthn.create', await challenge()))).status, 400);
  for (const bad of [{ origin: 'https://evil.test' }, { rpId: 'evil.test' }, { flags: 0x01 }]) {
    assert.equal((await login(key.respond('webauthn.get', await challenge(), bad))).status, 400, JSON.stringify(bad));
  }
  const forged = new Authenticator();
  forged.id = key.id;
  assert.equal((await login(forged.respond('webauthn.get', await challenge()))).status, 401);

  const { data: { passkeys: [saved] } } = await c.req('GET', '/api/passkeys');
  assert.equal((await ann.req('DELETE', `/api/passkeys/${saved.id}`)).status, 404);
  assert.equal((await c.req('DELETE', `/api/passkeys/${saved.id}`)).status, 200);
  assert.equal((await login(key.respond('webauthn.get', await challenge()))).status, 401);
  assert.equal((await new Client().login('pat', PASSWORD)).status, 200, 'the password still works');
});

test('password guessing is rate limited', async () => {
  const authKey = C.toB64(C.randomBytes(32));
  const statuses = [];
  for (let i = 0; i < 12; i++) statuses.push((await new Client().req('POST', '/api/login', { username: 'eve', authKey })).status);
  assert.equal(statuses[0], 401);
  assert.equal(statuses.at(-1), 429);
});

test('cross-site requests, bad input and odd paths are refused; headers are set', async () => {
  assert.equal((await ann.req('POST', '/api/invites', {}, {})).status, 403);
  assert.equal((await ann.req('POST', '/api/photos', new Blob(['junk']))).status, 400);
  assert.equal((await ann.req('POST', '/api/login', { username: { a: 1 }, authKey: 5 })).status, 400);
  assert.equal((await ann.req('GET', '/..%2fserver.js')).status, 404);
  assert.equal((await ann.req('GET', '/constructor')).status, 404);
  assert.equal((await ann.req('POST', '/api/logout', { x: 'a'.repeat(300_000) })).status, 413);
  const { headers } = await ann.req('GET', '/');
  assert.match(headers.get('content-security-policy'), /default-src 'none'/);
});

test('removing a person deletes their account, photos and sessions', async () => {
  const { id } = await eve.upload([ann]);
  assert.equal((await ann.req('DELETE', `/api/users/${eve.id}`)).status, 200);
  assert.equal((await eve.req('GET', '/api/me')).status, 401);
  assert.equal((await ann.req('GET', `/api/photos/${id}/full`)).status, 404);
});
