// Sends and receives photos in the background. Everything still to be done is recorded in the local
// store, so work continues after a reload, a lost connection or a switch to another tab.
//
// Each recipient of a photo you sent has a state:
//   queued     about to be sent                     waiting    direct only: waiting for a connection
//   dropped    in the drop-off, not yet collected   delivered  stored on their device
//   expired / cancelled / failed                    recalling / recalled   asked to delete / deleted
import { api } from './api.js';
import * as C from './crypto.js';
import * as direct from './direct.js';
import * as store from './store.js';

const LOCK = 'photo-share-courier';
const ANSWER_MS = 10_000;
const RETRY_MS = 15_000;
const MAX_INCOMING = 5;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

let ctx = null; // { me, people(), changed(), notify(message) }
let leading = false; // only one tab at a time does the work
let events = null;
let conn = null;
let iceServers = [];
const tabs = new BroadcastChannel('photo-share');
const answers = new Map(); // session -> { from, resolve }
const incoming = new Set(); // people currently sending to us directly
const connections = new Set(); // open direct connections, closed when another tab takes over
const retry = new Set(); // people whose 'waiting' photos should be tried again
const undeliverable = new Set(); // drops that could not be opened, so they are not fetched over and over

const settingKey = () => `direct:${ctx.me.id}`;
export const directAllowed = () => direct.directSupported() && localStorage.getItem(settingKey()) !== 'off';
export const setDirectAllowed = (on) => localStorage.setItem(settingKey(), on ? 'on' : 'off');

const keyOf = (id) => store.photoKey(ctx.me.id, id);
async function changed() {
  tabs.postMessage('changed');
  await ctx?.changed();
}
async function setState(photoId, userId, state, extra = {}, only = null) {
  await store.updatePhoto(keyOf(photoId), (p) => {
    const r = p.recipients?.find((x) => x.id === userId);
    if (r && (!only || only.includes(r.state))) Object.assign(r, { error: undefined, ...extra, state });
  });
  await changed();
}

// Starting, and choosing the working tab ---------------------------------------------
export function start(context) {
  ctx = context;
  lead();
}
export function stop() {
  ctx = null;
  stepDown();
}
function lead() {
  if (!ctx || leading) return;
  leading = true;
  connectEvents();
  // The tab in use takes over from any other, because phones suspend tabs in the background.
  navigator.locks?.request(LOCK, { steal: true }, () => new Promise(() => {})).catch(stepDown);
}
function stepDown() {
  leading = false;
  events?.close();
  events = null;
  conn = null;
  for (const c of connections) c.close();
  connections.clear();
}
addEventListener('focus', lead);
document.addEventListener('visibilitychange', () => {
  // A resumed tab first needs a moment to find out that it was replaced.
  if (!document.hidden) setTimeout(() => { if (!document.hidden) lead(); }, 500);
});
tabs.onmessage = async () => {
  await ctx?.changed();
  deliver();
};

function connectEvents() {
  const source = events = new EventSource('/api/events');
  const on = (name, fn) => source.addEventListener(name, (e) => { if (source === events) fn(JSON.parse(e.data)); });
  on('hello', (data) => {
    ({ conn, iceServers } = data);
    retry.add('everyone');
    sync();
    deliver();
  });
  on('sync', () => sync());
  on('online', ({ userId }) => { retry.add(userId); deliver(); });
  on('signal', onSignal);
  source.onerror = () => {
    conn = null;
    if (source !== events || source.readyState !== EventSource.CLOSED) return; // the browser reconnects by itself
    setTimeout(async () => {
      if (source !== events) return;
      await api('GET', '/api/me').catch(() => {}); // notices if we have been signed out
      if (source === events) connectEvents();
    }, 5000);
  };
}

// Receiving --------------------------------------------------------------------------
// Checks that the photo really opens before accepting it. Resolves to whether it is new.
async function receive({ photoId, meta, key, thumbSize, fromId, fromName }, data) {
  if (!UUID.test(photoId) || !Number.isInteger(thumbSize) || thumbSize < 28 || thumbSize > data.byteLength - 28) {
    throw new Error('Invalid photo');
  }
  const existing = await store.getPhoto(keyOf(photoId));
  if (existing) {
    if (existing.mine || existing.peerId !== fromId) throw new Error('Conflicting photo id');
    return false;
  }
  const photoKey = await C.importPhotoKey(await C.unwrapPhotoKey(key, ctx.me.privateKey));
  const thumb = data.slice(0, thumbSize);
  const full = data.slice(thumbSize);
  await C.openMeta(photoKey, photoId, meta);
  for (const [kind, part] of [['thumb', thumb], ['full', full]]) {
    const head = new Uint8Array(await C.decrypt(photoKey, part, `${kind}:${photoId}`), 0, 2);
    if (head[0] !== 0xff || head[1] !== 0xd8) throw new Error('Not a JPEG');
  }
  const added = await store.addPhoto({
    key: keyOf(photoId), id: photoId, mine: false, peerId: fromId, peerName: fromName,
    createdAt: Date.now(), meta, wrapped: key, saved: false,
  }, thumb, full);
  navigator.storage?.persist?.().catch(() => {});
  return added;
}

let syncing = Promise.resolve();
const sync = () => (syncing = syncing.then(syncOnce).catch((e) => console.warn('Sync failed', e)));
async function syncOnce() {
  if (!leading) return;
  // Read first: a photo dropped off after the server replied is missing from its answer, not expired.
  const sent = await store.listPhotos(ctx.me.id);
  const news = await api('GET', '/api/sync');
  let count = 0;
  const senders = new Set();
  for (const item of news.inbox) {
    if (!leading) return;
    if (undeliverable.has(item.dropId)) continue;
    let added = false;
    try {
      added = await receive(item, await api('GET', `/api/drops/${item.dropId}`));
    } catch (e) {
      console.error('Could not receive a photo', e);
      if (!e.status) {
        undeliverable.add(item.dropId);
        ctx?.notify(`A photo from ${item.fromName} could not be saved. ${e.message}`);
      }
      continue;
    }
    try { await api('POST', `/api/drops/${item.dropId}/ack`, {}); } catch (e) {
      // Cancelled while we were downloading it.
      if (e.status === 404 && added) { await store.deletePhoto(keyOf(item.photoId)); added = false; }
    }
    if (added) { count += 1; senders.add(item.fromName); await changed(); }
  }
  if (count) ctx?.notify(`${count === 1 ? 'New photo' : `${count} new photos`} from ${[...senders].join(', ')}`);

  for (const { photoId, fromId } of news.recalls) {
    const photo = await store.getPhoto(keyOf(photoId));
    // Not here: it may be on another of our devices, so leave the request open.
    if (!photo || photo.mine || photo.peerId !== fromId) continue;
    await store.deletePhoto(photo.key);
    await api('POST', '/api/recalls/done', { photoId, fromId });
    await changed();
  }

  const results = new Map(news.outbox.map((o) => [`${o.dropId}:${o.userId}`, o.state]));
  const recalled = new Set(news.recalled.map((r) => `${r.photoId}:${r.userId}`));
  for (const photo of sent) {
    for (const r of photo.recipients ?? []) {
      if (r.state === 'dropped') {
        const state = results.get(`${r.dropId}:${r.id}`) ?? 'expired';
        if (state !== 'pending') await setState(photo.id, r.id, state, {}, ['dropped']);
      } else if (r.state === 'recalling' && recalled.has(`${photo.id}:${r.id}`)) {
        await setState(photo.id, r.id, 'recalled', {}, ['recalling']);
      }
    }
  }
}

async function onSignal({ from, conn: fromConn, session, data }) {
  if (data.type !== 'offer') {
    const pending = answers.get(session);
    if (pending?.from === from) pending.resolve(data.type === 'answer' ? data.sdp : null);
    return;
  }
  const respond = (reply) => api('POST', '/api/signal', { to: from, conn: fromConn, from: conn, session, data: reply });
  try {
    if (!directAllowed() || incoming.has(from) || incoming.size >= MAX_INCOMING) return void await respond({ type: 'decline' });
    incoming.add(from);
    const fromName = (await api('GET', '/api/users')).users.find((u) => u.id === from)?.username ?? 'someone';
    let link = null;
    link = await direct.accept({
      iceServers,
      sdp: data.sdp,
      onphoto: async (header, bytes) => {
        if (await receive({ ...header, fromId: from, fromName }, bytes)) {
          await changed();
          ctx?.notify(`New photo from ${fromName}`);
        }
      },
      onclose: () => { incoming.delete(from); connections.delete(link); },
    });
    connections.add(link);
    await respond({ type: 'answer', sdp: link.sdp });
  } catch (e) {
    console.warn('Could not accept a direct connection', e);
    incoming.delete(from);
  }
}

// Sending ----------------------------------------------------------------------------
export const isQueued = (photo) => !!photo.recipients?.some((r) => r.state === 'queued');

let delivering = false;
let deliverAgain = false;
export async function deliver() {
  if (!leading) return;
  if (delivering) { deliverAgain = true; return; }
  delivering = true;
  try {
    do {
      deliverAgain = false;
      await deliverOnce();
    } while (deliverAgain && leading);
  } catch (e) {
    console.warn('Will try sending again', e);
    setTimeout(deliver, RETRY_MS);
  } finally { delivering = false; }
}
async function deliverOnce() {
  const again = new Set(retry);
  retry.clear();
  const due = (r) => r.state === 'queued' || (r.state === 'waiting' && (again.has('everyone') || again.has(r.id)));
  const jobs = new Map(); // person id -> photo ids
  const photos = (await store.listPhotos(ctx.me.id)).filter((p) => p.mine).sort((x, y) => x.createdAt - y.createdAt);
  for (const p of photos) for (const r of p.recipients.filter(due)) jobs.set(r.id, [...(jobs.get(r.id) ?? []), p.id]);
  if (!jobs.size) return;

  await Promise.all([...jobs].map(async ([userId, ids]) => {
    const person = ctx.people().find((p) => p.id === userId);
    if (!person || person.changed) {
      const error = person ? 'Their security code changed, so sending is blocked' : 'They no longer have an account';
      for (const id of ids) await setState(id, userId, 'failed', { error });
    } else if (directAllowed() && conn) {
      await sendDirect(person, ids).catch((e) => console.info('No direct connection:', e.message));
    }
  }));

  for (const { id } of photos) {
    if (!leading || !ctx) return;
    const photo = await store.getPhoto(keyOf(id));
    const left = photo?.recipients.filter((r) => r.state === 'queued') ?? [];
    if (!left.length) continue;
    if (photo.directOnly) {
      for (const r of left) await setState(id, r.id, 'waiting', {}, ['queued']);
      continue;
    }
    for (const dropId of new Set(left.map((r) => r.dropId))) await dropOff(photo, dropId, left.filter((r) => r.dropId === dropId));
  }
}
const wrapFor = async (photo, person) =>
  C.wrapPhotoKey(await C.unwrapPhotoKey(photo.wrapped, ctx.me.privateKey), person.publicKey);

async function sendDirect(person, ids) {
  const session = crypto.randomUUID();
  const link = await direct.connect({
    iceServers,
    exchange: async (sdp) => {
      const answer = new Promise((resolve) => {
        answers.set(session, { from: person.id, resolve });
        setTimeout(() => resolve(null), ANSWER_MS);
      });
      try {
        const { online } = await api('POST', '/api/signal', { to: person.id, from: conn, session, data: { type: 'offer', sdp } });
        if (!online) throw new Error('they are offline');
        return await answer ?? (() => { throw new Error('they did not accept one'); })();
      } finally { answers.delete(session); }
    },
  });
  connections.add(link);
  try {
    for (const id of ids) {
      const photo = await store.getPhoto(keyOf(id));
      if (!photo?.recipients.some((r) => r.id === person.id && ['queued', 'waiting'].includes(r.state))) continue;
      const [thumb, full] = [await store.getBlob(photo.key, 'thumb'), await store.getBlob(photo.key, 'full')];
      const ok = await link.send({ photoId: id, meta: photo.meta, key: await wrapFor(photo, person) }, thumb, full);
      if (ok) await setState(id, person.id, 'delivered', { via: 'direct' });
    }
  } finally {
    connections.delete(link);
    link.close();
  }
}
async function dropOff(photo, dropId, recipients) {
  const [thumb, full] = [await store.getBlob(photo.key, 'thumb'), await store.getBlob(photo.key, 'full')];
  const people = recipients.map((r) => ctx.people().find((p) => p.id === r.id)).filter((p) => p && !p.changed);
  if (!people.length) return;
  const keys = await Promise.all(people.map(async (p) => ({ userId: p.id, key: await wrapFor(photo, p) })));
  try {
    await api('POST', '/api/drops', C.packDrop({ dropId, photoId: photo.id, meta: photo.meta, keys }, thumb, full));
  } catch (e) {
    if (!(e.status >= 400 && e.status < 500 && e.status !== 401)) throw e; // temporary: stay queued
    for (const p of people) await setState(photo.id, p.id, 'failed', { error: e.message }, ['queued']);
    return;
  }
  for (const p of people) await setState(photo.id, p.id, 'dropped', { via: 'dropoff' }, ['queued']);
  // Someone may have been cancelled, or the photo deleted, during the upload.
  const now = await store.getPhoto(photo.key);
  for (const p of people) {
    if (now?.recipients.find((r) => r.id === p.id)?.state !== 'dropped') {
      await api('POST', `/api/drops/${dropId}/cancel`, { userId: p.id }).catch(console.warn);
    }
  }
  sync(); // it may have been collected before we recorded it
}

// Actions ----------------------------------------------------------------------------
export async function addOwnPhoto({ id, sealed, people, directOnly }) {
  const dropId = crypto.randomUUID();
  await store.addPhoto({
    key: keyOf(id), id, mine: true, createdAt: Date.now(), meta: sealed.meta, wrapped: sealed.key, directOnly,
    recipients: people.map((p) => ({ id: p.id, name: p.username, state: 'queued', dropId })),
  }, sealed.thumb, sealed.full);
  navigator.storage?.persist?.().catch(() => {});
}
// Tells every tab that there is new work.
export async function wake() {
  await changed();
  deliver();
}
// Sends to new people, or again to people it did not reach.
export async function sendTo(photo, people, directOnly = photo.directOnly) {
  const dropId = crypto.randomUUID();
  for (const p of people) {
    const old = photo.recipients.find((r) => r.id === p.id);
    if (['recalling', 'recalled'].includes(old?.state)) {
      await api('POST', '/api/recalls', { photoId: photo.id, userId: p.id, withdraw: true });
    }
  }
  await store.updatePhoto(photo.key, (record) => {
    record.directOnly = directOnly;
    for (const p of people) {
      record.recipients = record.recipients.filter((r) => r.id !== p.id);
      record.recipients.push({ id: p.id, name: p.username, state: 'queued', dropId });
    }
  });
  await wake();
}
export async function cancel(photo, recipient) {
  if (recipient.state === 'dropped' || recipient.state === 'queued') {
    try { await api('POST', `/api/drops/${recipient.dropId}/cancel`, { userId: recipient.id }); } catch (e) {
      if (e.status === 409) { await sync(); throw new Error('Too late to cancel. It has just been delivered'); }
      if (e.status !== 404) throw e;
    }
  }
  await setState(photo.id, recipient.id, 'cancelled', {}, ['queued', 'waiting', 'dropped']);
}
export async function recall(photo, recipient) {
  await api('POST', '/api/recalls', { photoId: photo.id, userId: recipient.id });
  await setState(photo.id, recipient.id, 'recalling', {}, ['delivered']);
}
export async function removePhoto(photo) {
  for (const r of photo.recipients ?? []) {
    if (['queued', 'waiting', 'dropped'].includes(r.state)) await cancel(photo, r).catch((e) => { if (e.status) throw e; });
  }
  await store.deletePhoto(photo.key);
  await changed();
}
export async function markSaved(photo) {
  await store.updatePhoto(photo.key, (p) => { p.saved = true; });
  await changed();
}
