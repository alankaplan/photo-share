// Drives a real server with the real browser crypto module.
import { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.js';
import * as C from '../public/crypto.js';

export let app, base, dataDir;
export const ORIGIN = 'https://photos.test';
export const PASSWORD = 'correct horse battery';
export const PIXELS = new TextEncoder().encode('SECRET-PIXELS '.repeat(50));

export class Client {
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
  // Leaves a photo in the drop-off.
  async drop(recipients, { photoId = crypto.randomUUID(), dropId = crypto.randomUUID() } = {}) {
    const sealed = await C.sealPhoto({ id: photoId, meta: { caption: 'Beach' }, thumb: PIXELS, full: PIXELS, publicKey: this.publicKey });
    const raw = await C.unwrapPhotoKey(sealed.key, this.privateKey);
    const keys = await Promise.all(recipients.map(async (r) => ({ userId: r.id, key: await C.wrapPhotoKey(raw, r.publicKey) })));
    const body = C.packDrop({ dropId, photoId, meta: sealed.meta, keys }, sealed.thumb, sealed.full);
    return { photoId, dropId, ...await this.req('POST', '/api/drops', body) };
  }
  fetchDrop(id) { return this.req('GET', `/api/drops/${id}`); }
  ack(id) { return this.req('POST', `/api/drops/${id}/ack`, {}); }
  async sync() { return (await this.req('GET', '/api/sync')).data; }
  async stateOf(dropId, user) { return (await this.sync()).outbox.find((o) => o.dropId === dropId && o.userId === user.id)?.state; }
  // Opens the live event stream. `next(name)` resolves to the next event of that name.
  async listen() {
    const abort = new AbortController();
    const res = await fetch(`${base}/api/events`, { headers: { Cookie: this.cookie }, signal: abort.signal });
    const seen = [];
    let wake = () => {};
    const stream = { status: res.status, ended: false, close: () => abort.abort() };
    (async () => {
      let text = '';
      try {
        for await (const chunk of res.body.pipeThrough(new TextDecoderStream())) {
          text += chunk;
          const parts = text.split('\n\n');
          text = parts.pop();
          for (const p of parts) {
            const m = p.match(/^event: (\w+)\ndata: (.*)$/);
            if (m) seen.push({ name: m[1], data: JSON.parse(m[2]) });
          }
          wake();
        }
      } catch { /* closed by the test */ }
      stream.ended = true;
      wake();
    })();
    stream.until = async (test) => {
      const deadline = setTimeout(() => wake(new Error('No such event')), 3000);
      try {
        for (;;) {
          const found = test();
          if (found) return found;
          const err = await new Promise((r) => { wake = r; });
          if (err) throw err;
        }
      } finally { clearTimeout(deadline); }
    };
    stream.next = (name) => stream.until(() => {
      const i = seen.findIndex((e) => e.name === name);
      return i >= 0 && seen.splice(i, 1)[0].data;
    });
    return stream;
  }
}
export async function seal(password, pkcs8) {
  const salt = C.toB64(C.randomBytes(16));
  const { authKey, wrapKey } = await C.deriveFromPassword(password, salt);
  return { salt, authKey, encPriv: await C.sealPrivateKey(wrapKey, pkcs8) };
}
export const [ann, bob, eve] = [new Client(), new Client(), new Client()];
export const invite = async () => (await ann.req('POST', '/api/invites', {})).data.code;
export const blobCount = () => fs.readdirSync(path.join(dataDir, 'blobs')).length;

before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'photo-share-'));
  app = createApp({ dataDir, quotaBytes: 20_000, origin: ORIGIN, iceServers: [{ urls: 'stun:photos.test:3478' }] });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
  assert.equal((await ann.register('ann', app.createInvite())).status, 200);
  for (const [c, name] of [[bob, 'bob'], [eve, 'eve']]) assert.equal((await c.register(name, await invite())).status, 200);
});
after(async () => {
  app.server.closeAllConnections();
  await new Promise((r) => app.server.close(r));
  fs.rmSync(dataDir, { recursive: true });
});
