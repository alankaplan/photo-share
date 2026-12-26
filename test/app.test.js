// Accounts, sign-in and request handling.
import test from 'node:test';
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import * as C from '../public/crypto.js';
import { Client, ORIGIN, PASSWORD, ann, bob, eve, invite, seal } from './helpers.js';

test('accounts need an unused invitation, and only the first is an administrator', async () => {
  assert.deepEqual([ann.isAdmin, bob.isAdmin], [true, false]);
  assert.equal((await new Client().register('mallory', 'nope')).status, 403);
  const code = await invite();
  const results = await Promise.all([new Client().register('twin1', code), new Client().register('twin2', code)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 403]);
  assert.equal((await bob.req('POST', '/api/invites', {})).status, 403);
  assert.equal((await bob.req('DELETE', `/api/users/${eve.id}`)).status, 403);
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
  assert.equal((await ann.req('POST', '/api/drops', new Blob(['junk']))).status, 400);
  assert.equal((await ann.req('POST', '/api/login', { username: { a: 1 }, authKey: 5 })).status, 400);
  assert.equal((await ann.req('GET', '/..%2fserver.js')).status, 404);
  assert.equal((await ann.req('GET', '/constructor')).status, 404);
  assert.equal((await ann.req('POST', '/api/logout', { x: 'a'.repeat(300_000) })).status, 413);
  const { headers } = await ann.req('GET', '/');
  assert.match(headers.get('content-security-policy'), /default-src 'none'/);
});
