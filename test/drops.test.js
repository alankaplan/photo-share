// The drop-off, live events, connection set-up and the STUN server.
import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { startStun } from '../server.js';
import * as C from '../public/crypto.js';
import { Client, PASSWORD, PIXELS, ann, app, blobCount, bob, dataDir, eve, invite } from './helpers.js';

test('only the chosen recipient can collect and decrypt a photo', async () => {
  const { dropId, photoId, status } = await ann.drop([bob]);
  assert.equal(status, 200);
  const item = (await bob.sync()).inbox.find((i) => i.dropId === dropId);
  assert.equal(item.fromName, 'ann');
  const key = await C.importPhotoKey(await C.unwrapPhotoKey(item.key, bob.privateKey));
  assert.equal((await C.openMeta(key, photoId, item.meta)).caption, 'Beach');
  const { data } = await bob.fetchDrop(dropId);
  assert.deepEqual(new Uint8Array(await C.decrypt(key, data.slice(0, item.thumbSize), `thumb:${photoId}`)), PIXELS);
  assert.deepEqual(new Uint8Array(await C.decrypt(key, data.slice(item.thumbSize), `full:${photoId}`)), PIXELS);
  await assert.rejects(C.unwrapPhotoKey(item.key, eve.privateKey));

  assert.ok(!(await eve.sync()).inbox.length);
  for (const [c, expected] of [[eve, 404], [ann, 404], [new Client(), 401]]) {
    assert.equal((await c.fetchDrop(dropId)).status, expected);
    assert.equal((await c.ack(dropId)).status, expected);
  }
  for (const c of [bob, eve]) assert.equal((await c.req('POST', `/api/drops/${dropId}/cancel`, { userId: bob.id })).status, 404);
  await bob.ack(dropId);
});

test('a photo leaves the server once everyone has collected it', async () => {
  const before = blobCount();
  const { dropId } = await ann.drop([bob, eve]);
  assert.equal(blobCount(), before + 1);
  assert.equal((await bob.ack(dropId)).status, 200);
  assert.equal((await bob.ack(dropId)).status, 200, 'repeating it is harmless');
  assert.equal((await bob.fetchDrop(dropId)).status, 404);
  assert.equal(blobCount(), before + 1, 'eve still needs it');
  assert.deepEqual([await ann.stateOf(dropId, bob), await ann.stateOf(dropId, eve)], ['delivered', 'pending']);
  assert.equal((await eve.ack(dropId)).status, 200);
  assert.equal(blobCount(), before);
});

test('cancelling stops delivery at once, unless it has already happened', async () => {
  const before = blobCount();
  const { dropId } = await ann.drop([bob, eve]);
  await eve.ack(dropId);
  const cancel = (who) => ann.req('POST', `/api/drops/${dropId}/cancel`, { userId: who.id });
  assert.equal((await cancel(eve)).status, 409);
  assert.equal((await cancel(bob)).status, 200);
  assert.equal((await bob.fetchDrop(dropId)).status, 404);
  assert.equal((await bob.ack(dropId)).status, 404);
  assert.equal(await ann.stateOf(dropId, bob), 'cancelled');
  assert.equal(blobCount(), before);
});

test('uncollected photos are deleted after seven days', async () => {
  const before = blobCount();
  const { dropId } = await ann.drop([bob]);
  const day = 86_400_000;
  app.expireDrops(Date.now() + 6.9 * day);
  assert.equal(blobCount(), before + 1);
  app.expireDrops(Date.now() + 7.1 * day);
  assert.equal(blobCount(), before);
  assert.equal(await ann.stateOf(dropId, bob), 'expired');
  assert.equal((await bob.ack(dropId)).status, 404);
  app.expireDrops(Date.now() + 31 * day);
  assert.equal(await ann.stateOf(dropId, bob), undefined);
});

test('nothing readable is stored on the server', async () => {
  const { dropId } = await ann.drop([bob]);
  const files = fs.readdirSync(dataDir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile());
  assert.ok(files.length > 2);
  for (const f of files) {
    const data = fs.readFileSync(path.join(f.parentPath, f.name));
    for (const secret of ['SECRET-PIXELS', 'Beach', PASSWORD, ann.cookie.split('=')[1]]) {
      assert.ok(!data.includes(secret), `${f.name} contains ${secret}`);
    }
  }
  await bob.ack(dropId);
});

test('repeated uploads, id clashes, bad recipients and the quota', async () => {
  const before = blobCount();
  const { dropId } = await ann.drop([bob]);
  assert.equal((await ann.drop([bob], { dropId })).status, 200, 'a retry is harmless');
  assert.equal((await eve.drop([bob], { dropId })).status, 409);
  assert.equal(blobCount(), before + 1);
  await bob.ack(dropId);
  assert.equal((await ann.drop([ann])).status, 400);
  assert.equal((await ann.drop([])).status, 400);
  assert.equal((await ann.drop([{ id: crypto.randomUUID(), publicKey: bob.publicKey }])).status, 404);

  const sent = [];
  let last;
  do { last = await eve.drop([bob]); if (last.status === 200) sent.push(last.dropId); } while (last.status === 200 && sent.length < 30);
  assert.equal(last.status, 413);
  assert.equal(blobCount(), before + sent.length);
  for (const id of sent) await bob.ack(id);
  assert.equal((await eve.drop([bob])).status, 200, 'collected photos no longer count');
});

test('asking a recipient to delete a photo', async () => {
  const photoId = crypto.randomUUID();
  const ask = (extra) => ann.req('POST', '/api/recalls', { photoId, userId: bob.id, ...extra });
  await ask();
  assert.deepEqual((await bob.sync()).recalls, [{ photoId, fromId: ann.id }]);
  assert.deepEqual((await eve.sync()).recalls, []);
  await eve.req('POST', '/api/recalls/done', { photoId, fromId: ann.id });
  assert.deepEqual((await ann.sync()).recalled, []);
  await bob.req('POST', '/api/recalls/done', { photoId, fromId: ann.id });
  assert.deepEqual((await ann.sync()).recalled, [{ photoId, userId: bob.id }]);
  assert.deepEqual((await bob.sync()).recalls, []);
  await ask();
  await ask({ withdraw: true });
  assert.deepEqual((await bob.sync()).recalls, []);
});

test('live events and connection set-up', async () => {
  assert.equal((await new Client().req('GET', '/api/events')).status, 401);
  const a = await ann.listen();
  const { conn: annConn, iceServers } = await a.next('hello');
  assert.deepEqual(iceServers, [{ urls: 'stun:photos.test:3478' }]);
  const session = crypto.randomUUID();
  const signal = (c, body) => c.req('POST', '/api/signal', { session, ...body });
  const offer = { to: bob.id, from: annConn, data: { type: 'offer', sdp: 'OFFER' } };
  assert.deepEqual((await signal(ann, offer)).data, { online: false });

  const b = await bob.listen();
  const { conn: bobConn } = await b.next('hello');
  assert.deepEqual(await a.next('online'), { userId: bob.id });
  assert.deepEqual((await signal(ann, offer)).data, { online: true });
  assert.deepEqual(await b.next('signal'), { from: ann.id, conn: annConn, session, data: { type: 'offer', sdp: 'OFFER' } });
  const answer = { to: ann.id, conn: annConn, from: bobConn, data: { type: 'answer', sdp: 'ANSWER' } };
  assert.equal((await signal(eve, answer)).status, 400, 'cannot use another person’s connection as the sender');
  assert.deepEqual((await signal(eve, { ...answer, to: bob.id })).data, { online: false });
  await signal(bob, answer);
  assert.equal((await a.next('signal')).data.sdp, 'ANSWER');

  const { dropId } = await ann.drop([bob]);
  await b.next('sync');
  await bob.ack(dropId);
  await a.next('sync');

  const second = new Client();
  await second.login('bob', PASSWORD);
  const s = await second.listen();
  await s.next('hello');
  await second.req('POST', '/api/logout', {});
  await s.until(() => s.ended);
  assert.equal(b.ended, false, 'other sessions stay connected');
  a.close();
  b.close();
});

test('removing a person cancels what they sent and what was waiting for them', async () => {
  const pat = new Client();
  await pat.register('pat', await invite());
  const stream = await pat.listen();
  await stream.next('hello');
  const before = blobCount();
  const from = await pat.drop([ann]);
  await ann.drop([pat]);
  assert.equal(blobCount(), before + 2);
  assert.equal((await bob.req('DELETE', `/api/users/${pat.id}`)).status, 403);
  assert.equal((await ann.req('DELETE', `/api/users/${pat.id}`)).status, 200);
  assert.equal(blobCount(), before);
  assert.equal((await ann.fetchDrop(from.dropId)).status, 404);
  assert.equal((await pat.req('GET', '/api/me')).status, 401);
  await stream.until(() => stream.ended);
});

test('the STUN server reports the caller’s own address and ignores anything else', async () => {
  const server = startStun(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const client = dgram.createSocket('udp4');
  await new Promise((r) => client.bind(0, '127.0.0.1', r));
  const replies = [];
  client.on('message', (m) => replies.push(m));
  const request = Buffer.concat([Buffer.from([0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]), randomBytes(12)]);
  client.send(randomBytes(40).fill(0, 0, 8), server.address().port, '127.0.0.1');
  client.send(request, server.address().port, '127.0.0.1');
  await new Promise((r) => client.once('message', r));
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(replies.length, 1);
  const [reply] = replies;
  assert.equal(reply.readUInt16BE(0), 0x0101);
  assert.deepEqual(reply.subarray(4, 20), request.subarray(4, 20));
  assert.equal(reply.readUInt16BE(26) ^ 0x2112, client.address().port);
  assert.deepEqual([...reply.subarray(28)].map((b, i) => b ^ request[4 + i]), [127, 0, 0, 1]);
  client.close();
  server.close();
});
