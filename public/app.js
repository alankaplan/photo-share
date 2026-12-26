import { api, whenSignedOut } from './api.js';
import * as courier from './courier.js';
import * as C from './crypto.js';
import { directSupported } from './direct.js';
import * as store from './store.js';

const root = document.getElementById('app');
const MIN_PASSWORD = 12;
const FULL_EDGE = 4096;
const THUMB_EDGE = 480;

let me = null; // { id, username, isAdmin, privateKey, publicKey }
let people = []; // everyone else: { id, username, publicKey, changed }
let photos = []; // what this browser holds, newest first; see courier.js for recipient states
let view = 'received';
const thumbs = new Map(); // photo id -> Promise of object URL

// Small helpers ----------------------------------------------------------------
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k in el) el[k] = v;
    else el.setAttribute(k, v);
  }
  el.append(...children.flat().filter((c) => c != null && c !== false));
  return el;
}
let toastTimer;
function toast(message) {
  const el = document.getElementById('toast');
  // Modal dialogs sit in the top layer, so the message has to move into the open one.
  ([...document.querySelectorAll('dialog[open]')].at(-1) ?? document.body).append(el);
  el.textContent = message;
  el.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('visible'), 5000);
}
// Runs an action with its button disabled and any error shown.
async function busy(button, label, action, onError = (e) => toast(e.message)) {
  const text = button.textContent;
  button.disabled = true;
  if (label) button.textContent = label;
  try { await action(); } catch (e) { console.error(e); onError(e); } finally {
    button.disabled = false;
    button.textContent = text;
  }
}
const field = (label, props) => h('label', { class: 'field' }, h('span', {}, label), h('input', props));
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const formatDate = (ms) => new Date(ms).toLocaleDateString(undefined, { dateStyle: 'medium' });

function openDialog(className, ...children) {
  const dialog = h('dialog', { class: className }, ...children);
  dialog.addEventListener('close', () => {
    document.body.append(document.getElementById('toast'));
    dialog.remove();
  });
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}

async function signIn(user, pkcs8) {
  const identity = await C.loadIdentity(pkcs8);
  await store.putIdentity({ userId: user.id, ...identity });
  me = { ...user, ...identity };
  history.replaceState(null, '', '/');
}

// Passkeys -------------------------------------------------------------------------
const passkeysSupported = () => 'PublicKeyCredential' in window;
const NO_PRF = 'This browser or passkey provider cannot unlock encrypted photos with a passkey. Please use your password';
const prf = { eval: { first: C.PASSKEY_PRF_INPUT } };
const prfOutput = (credential) => credential.getClientExtensionResults().prf?.results?.first;
// Asks the passkey manager to drop a passkey this site does not accept. Not all browsers have this.
const discardPasskey = (rpId, credentialId) => PublicKeyCredential.signalUnknownCredential?.({
  rpId, credentialId: credentialId.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''),
})?.catch(console.warn);

async function passkeyPrompt(run) {
  try { return await run(); } catch (e) {
    if (e.name === 'NotAllowedError' || e.name === 'AbortError') throw new Error('The passkey request was cancelled or timed out');
    if (e.name === 'InvalidStateError') throw new Error('This device already has a passkey for your account');
    throw e;
  }
}
function checkOrigin(options) {
  if (options.origin !== location.origin) throw new Error(`Passkeys only work at ${options.origin}`);
}
const getPasskey = (options, allowCredentials = []) => passkeyPrompt(() => navigator.credentials.get({
  publicKey: {
    challenge: C.fromB64Url(options.challenge), rpId: options.rpId, allowCredentials,
    userVerification: 'required', extensions: { prf },
  },
}));

async function addPasskey(user, { authKey, wrapKey, pkcs8 }) {
  const options = await api('POST', '/api/passkeys/options', { currentAuthKey: authKey });
  checkOrigin(options);
  pkcs8 ??= await C.openPrivateKey(wrapKey, options.encPriv);
  const credential = await passkeyPrompt(() => navigator.credentials.create({
    publicKey: {
      challenge: C.fromB64Url(options.challenge),
      rp: { id: options.rpId, name: 'Photo Share' },
      user: { id: new TextEncoder().encode(user.id), name: user.username, displayName: user.username },
      pubKeyCredParams: [-7, -8, -257].map((alg) => ({ type: 'public-key', alg })),
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
      excludeCredentials: options.existing.map((id) => ({ type: 'public-key', id: C.fromB64(id) })),
      attestation: 'none',
      extensions: { prf },
    },
  }));
  try {
    let secret = prfOutput(credential);
    // Some devices only give the secret when signing in, so ask once more. The server never sees this response.
    if (!secret && credential.getClientExtensionResults().prf?.enabled) {
      secret = prfOutput(await getPasskey(options, [{ type: 'public-key', id: credential.rawId }]));
    }
    if (!secret) throw new Error(NO_PRF);
    const { response } = credential;
    const device = navigator.userAgent.match(/iPhone|iPad|Android|Windows|Mac|CrOS|Linux/)?.[0];
    await api('POST', '/api/passkeys', {
      authData: C.toB64(response.getAuthenticatorData()),
      clientData: C.toB64(response.clientDataJSON),
      publicKey: C.toB64(response.getPublicKey()),
      encPriv: await C.sealPrivateKey(await C.deriveFromPasskey(secret), pkcs8),
      name: device ? `Created on ${device.replace('CrOS', 'Chromebook')}` : 'Passkey',
    });
  } catch (e) {
    discardPasskey(options.rpId, C.toB64(credential.rawId));
    throw e;
  }
}
async function signInWithPasskey() {
  const options = await api('POST', '/api/passkey-login/options', {});
  checkOrigin(options);
  const credential = await getPasskey(options);
  const secret = prfOutput(credential);
  if (!secret) throw new Error(NO_PRF);
  const { response } = credential;
  const { user, encPriv } = await api('POST', '/api/passkey-login', {
    credentialId: C.toB64(credential.rawId),
    authData: C.toB64(response.authenticatorData),
    clientData: C.toB64(response.clientDataJSON),
    signature: C.toB64(response.signature),
  });
  await signIn(user, await C.openPrivateKey(await C.deriveFromPasskey(secret), encPriv));
  await showApp();
}

// Signed-out screens -------------------------------------------------------------
function authScreen({ title, intro, before, fields, action, busyLabel, onsubmit, links = [] }) {
  const error = h('p', { class: 'error', role: 'alert' });
  const button = h('button', { class: 'primary' }, action);
  const form = h('form', {
    onsubmit: (e) => {
      e.preventDefault();
      error.textContent = '';
      const values = Object.fromEntries(new FormData(form));
      busy(button, busyLabel, () => onsubmit(values), (err) => { error.textContent = err.message; });
    },
  }, h('h1', {}, title), intro && h('p', { class: 'muted' }, intro), before?.(error), fields, error, button, links);
  root.replaceChildren(h('main', { class: 'auth' }, h('p', { class: 'brand' }, 'Photo Share'), form));
  form.querySelector('input, button')?.focus();
}
const usernameField = () => field('Username', {
  name: 'username', required: true, maxLength: 32, autocomplete: 'username', autocapitalize: 'none', spellcheck: false,
});
const newPasswordFields = () => [
  field(`New password (at least ${MIN_PASSWORD} characters)`, {
    name: 'password', type: 'password', required: true, minLength: MIN_PASSWORD, autocomplete: 'new-password',
  }),
  field('Repeat password', { name: 'repeat', type: 'password', required: true, autocomplete: 'new-password' }),
];
function checkNewPassword({ password, repeat }) {
  if (password.length < MIN_PASSWORD) throw new Error(`Use at least ${MIN_PASSWORD} characters`);
  if (password !== repeat) throw new Error('The passwords do not match');
}
async function sealWithPassword(password, pkcs8) {
  const salt = C.toB64(C.randomBytes(16));
  const { authKey, wrapKey } = await C.deriveFromPassword(password, salt);
  return { salt, authKey, encPriv: await C.sealPrivateKey(wrapKey, pkcs8) };
}
async function passwordKeys(username, password) {
  const { salt } = await api('POST', '/api/salt', { username });
  return C.deriveFromPassword(password, salt);
}

function showLogin() {
  authScreen({
    title: 'Sign in',
    before: (error) => passkeysSupported() && [
      h('button', {
        type: 'button',
        class: 'primary',
        onclick: (e) => {
          error.textContent = '';
          busy(e.currentTarget, 'Waiting for your passkey…', signInWithPasskey, (err) => { error.textContent = err.message; });
        },
      }, 'Sign in with a passkey'),
      h('p', { class: 'divider' }, 'or use your password'),
    ],
    fields: [usernameField(), field('Password', {
      name: 'password', type: 'password', required: true, autocomplete: 'current-password',
    })],
    action: 'Sign in',
    busyLabel: 'Signing in…',
    onsubmit: async ({ username, password }) => {
      const { authKey, wrapKey } = await passwordKeys(username, password);
      const { user, encPriv } = await api('POST', '/api/login', { username, authKey });
      await signIn(user, await C.openPrivateKey(wrapKey, encPriv));
      await showApp();
    },
    links: [
      h('button', { type: 'button', class: 'link', onclick: showRecover }, 'Forgot your password?'),
      h('p', { class: 'muted small' }, 'New here? You need an invitation link from the person who runs this site.'),
    ],
  });
}

function showRegister(invite) {
  authScreen({
    title: 'Create your account',
    intro: 'You have been invited to send photos privately. Only the people you choose can open them.',
    fields: [usernameField(), ...newPasswordFields()],
    action: 'Create account',
    busyLabel: 'Creating your keys…',
    onsubmit: async (values) => {
      checkNewPassword(values);
      const { pkcs8, publicKey } = await C.generateIdentity();
      const code = C.newRecoveryCode();
      const recovery = await C.deriveFromRecoveryCode(code);
      const sealed = await sealWithPassword(values.password, pkcs8);
      const { user } = await api('POST', '/api/register', {
        invite, username: values.username, publicKey, ...sealed,
        recoveryAuth: recovery.authKey,
        encPrivRecovery: await C.sealPrivateKey(recovery.wrapKey, pkcs8),
      });
      await signIn(user, pkcs8);
      showRecoveryCode(code, () => offerPasskey(user, { authKey: sealed.authKey, pkcs8 }));
    },
    links: [h('button', { type: 'button', class: 'link', onclick: showLogin }, 'I already have an account')],
  });
}

async function offerPasskey(user, keys) {
  const capabilities = passkeysSupported() && await PublicKeyCredential.getClientCapabilities?.().catch(() => null);
  if (capabilities === false || capabilities?.['extension:prf'] === false) return showApp();
  authScreen({
    title: 'Skip the password next time',
    intro: 'Create a passkey to sign in with your fingerprint, face or device PIN. Your password still works as a backup.',
    fields: [],
    action: 'Create a passkey',
    busyLabel: 'Waiting for your device…',
    onsubmit: async () => {
      await addPasskey(user, keys);
      await showApp();
      toast('Passkey added');
    },
    links: [h('button', { type: 'button', class: 'link', onclick: (e) => busy(e.currentTarget, null, showApp) }, 'Not now')],
  });
}

function showRecoveryCode(code, next) {
  authScreen({
    title: 'Save your recovery code',
    intro: 'If you forget your password, this code is the only way to reset it. Nobody, including the person who runs this '
      + 'site, can reset it for you. It will not be shown again.',
    fields: [
      h('code', { class: 'recovery' }, code),
      h('button', {
        type: 'button',
        onclick: () => navigator.clipboard.writeText(code).then(() => toast('Copied'), () => toast('Select the code and copy it')),
      }, 'Copy code'),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', required: true }), 'I have saved it somewhere safe'),
    ],
    action: 'Continue',
    onsubmit: next,
  });
}

function showRecover() {
  authScreen({
    title: 'Reset your password',
    intro: 'Enter the recovery code you saved when you created your account.',
    fields: [usernameField(), field('Recovery code', {
      name: 'code', required: true, autocomplete: 'off', spellcheck: false,
    }), ...newPasswordFields()],
    action: 'Reset password',
    busyLabel: 'Resetting…',
    onsubmit: async (values) => {
      checkNewPassword(values);
      const { username } = values;
      const { authKey: recoveryAuth, wrapKey } = await C.deriveFromRecoveryCode(values.code);
      const { encPrivRecovery } = await api('POST', '/api/recover/start', { username, recoveryAuth });
      const pkcs8 = await C.openPrivateKey(wrapKey, encPrivRecovery);
      const { user } = await api('POST', '/api/recover/finish', {
        username, recoveryAuth, ...await sealWithPassword(values.password, pkcs8),
      });
      await signIn(user, pkcs8);
      await showApp();
    },
    links: [h('button', { type: 'button', class: 'link', onclick: showLogin }, 'Back to sign in')],
  });
}

// Data ---------------------------------------------------------------------------
async function loadPeople() {
  const { users } = await api('GET', '/api/users');
  // Remember everyone's key the first time we see it. A key never legitimately changes,
  // so if one does, refuse to send to it.
  const pinKey = `known-keys:${me.id}`;
  const pins = JSON.parse(localStorage.getItem(pinKey) ?? '{}');
  people = users.filter((x) => x.id !== me.id).map((x) => {
    pins[x.id] ??= x.publicKey;
    return { ...x, changed: pins[x.id] !== x.publicKey };
  });
  localStorage.setItem(pinKey, JSON.stringify(pins));
}
async function loadPhotos() {
  const known = new Map(photos.map((x) => [x.key, x]));
  const loaded = await Promise.all((await store.listPhotos(me.id)).map(async (record) => {
    const old = known.get(record.key);
    if (old) return Object.assign(old, record);
    try {
      const cryptoKey = await C.importPhotoKey(await C.unwrapPhotoKey(record.wrapped, me.privateKey));
      const { caption } = await C.openMeta(cryptoKey, record.id, record.meta);
      return { ...record, cryptoKey, caption: String(caption ?? '').slice(0, 500) };
    } catch (e) {
      console.error('Could not decrypt photo', record.id, e);
      return null;
    }
  }));
  photos = loaded.filter(Boolean).sort((a, b) => b.createdAt - a.createdAt);
}
const listeners = new Set(); // open dialogs that show delivery states
async function photosChanged() {
  if (!me) return;
  await loadPhotos();
  if (root.querySelector('nav') && (view === 'received' || view === 'sent')) render();
  listeners.forEach((fn) => fn());
}
async function fetchImage(photo, kind) {
  const stored = await store.getBlob(photo.key, kind);
  if (!stored) throw new Error('This photo is no longer on this device');
  const data = await C.decrypt(photo.cryptoKey, stored, `${kind}:${photo.id}`);
  return new Blob([data], { type: 'image/jpeg' });
}
function thumbUrl(photo) {
  if (!thumbs.has(photo.id)) {
    const p = fetchImage(photo, 'thumb').then((b) => URL.createObjectURL(b));
    p.catch(() => thumbs.delete(photo.id));
    thumbs.set(photo.id, p);
  }
  return thumbs.get(photo.id);
}
const STATES = {
  queued: 'Sending…',
  waiting: 'Waiting for a direct connection',
  dropped: 'In the drop-off, not collected yet',
  delivered: 'Delivered',
  expired: 'Not collected in time',
  cancelled: 'Cancelled',
  failed: 'Not sent',
  recalling: 'Asked to delete',
  recalled: 'Deleted from their device',
};
const stateText = (r) => (r.error ? `${STATES[r.state]}. ${r.error}` : STATES[r.state]);
function summary(photo) {
  if (!photo.mine) return `From ${photo.peerName}`;
  const names = photo.recipients.map((r) => r.name);
  const to = names.length > 2 ? `${names.slice(0, 2).join(', ')} +${names.length - 2}` : names.join(', ');
  const open = ['failed', 'expired', 'queued', 'waiting', 'dropped'].find((s) => photo.recipients.some((r) => r.state === s));
  return `${to} · ${{ dropped: 'In drop-off', waiting: 'Waiting', expired: 'Not collected' }[open] ?? (open ? STATES[open] : 'Done')}`;
}

// Main app -----------------------------------------------------------------------
const VIEWS = { received: 'Received', sent: 'Sent', people: 'People', account: 'Account' };

async function showApp() {
  root.replaceChildren(h('p', { class: 'empty' }, 'Loading your photos…'));
  await Promise.all([loadPeople(), loadPhotos()]);
  render();
  courier.start({ me, people: () => people, changed: photosChanged, notify: toast });
}

function render() {
  const nav = h('nav', { 'aria-label': 'Main' }, Object.entries(VIEWS).map(([id, label]) => h('button', {
    'aria-current': view === id ? 'page' : 'false',
    onclick: () => { view = id; scrollTo(0, 0); render(); if (id === 'people') refreshPeople(); },
  }, label)));
  const picker = h('input', {
    type: 'file', accept: 'image/jpeg,image/png,image/webp,image/gif,image/avif', multiple: true, hidden: true,
    onchange: () => { if (picker.files.length) sendDialog([...picker.files]); picker.value = ''; },
  });
  root.replaceChildren(
    h('header', {},
      h('span', { class: 'brand' }, 'Photo Share'), nav,
      h('button', { class: 'primary', onclick: () => picker.click() }, 'Send photos'), picker),
    h('main', {}, { received: gallery, sent: gallery, people: peopleView, account: accountView }[view]()));
}
async function refreshPeople() {
  try {
    const before = JSON.stringify(people);
    await loadPeople();
    if (JSON.stringify(people) !== before && view === 'people') render();
  } catch (e) { toast(e.message); }
}
document.addEventListener('visibilitychange', () => {
  if (me && root.querySelector('nav') && !document.hidden) refreshPeople();
});
addEventListener('beforeunload', (e) => { if (me && photos.some(courier.isQueued)) e.preventDefault(); });

const lazy = new IntersectionObserver((entries) => {
  for (const { isIntersecting, target } of entries) {
    if (!isIntersecting) continue;
    lazy.unobserve(target);
    thumbUrl(target.photo).then((url) => { target.src = url; }, () => { target.alt = 'Could not load this photo'; });
  }
}, { rootMargin: '400px' });

const visiblePhotos = () => photos.filter((p) => p.mine === (view === 'sent'));
function gallery() {
  const list = visiblePhotos();
  if (!list.length) {
    return h('p', { class: 'empty' }, view === 'sent'
      ? 'You have not sent any photos from this device yet. Use “Send photos”, or drop them anywhere on this page.'
      : 'Nothing on this device yet. Photos sent to you arrive here while this page is open.');
  }
  const unsaved = list.filter((p) => !p.mine && !p.saved);
  return h('div', {}, unsaved.length > 0 && saveNotice(unsaved), grid(list));
}
// Phones save one photo at a time, through their own share sheet.
const isPhone = () => matchMedia('(pointer: coarse)').matches;
function saveNotice(unsaved) {
  return h('div', { class: 'notice' },
    h('p', {}, `${plural(unsaved.length, 'photo')} not saved yet. These are only in this browser, which may clear them. `
      + 'Save the ones you want to keep.'),
    !isPhone() && h('button', {
      onclick: (e) => busy(e.currentTarget, 'Saving…', async () => {
        for (const photo of unsaved) {
          download(photo, await fetchImage(photo, 'full'));
          await store.updatePhoto(photo.key, (p) => { p.saved = true; });
          await new Promise((r) => setTimeout(r, 300)); // browsers drop downloads that start too close together
        }
        await photosChanged();
      }),
    }, 'Save all'));
}
const fileName = (photo) => `photo-${new Date(photo.createdAt).toISOString().slice(0, 10)}-${photo.id.slice(0, 4)}.jpg`;
function download(photo, blob) {
  const url = URL.createObjectURL(blob);
  h('a', { href: url, download: fileName(photo) }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
async function save(photo, blob) {
  const files = [new File([blob], fileName(photo), { type: 'image/jpeg' })];
  if (isPhone() && navigator.canShare?.({ files })) {
    try { await navigator.share({ files }); } catch (e) {
      if (e.name === 'AbortError') return;
      throw e;
    }
  } else download(photo, blob);
  if (!photo.mine) await courier.markSaved(photo);
}
function grid(list) {
  return h('div', { class: 'grid' }, list.map((photo) => {
    const img = h('img', { alt: photo.caption || `Photo, ${formatDate(photo.createdAt)}` });
    img.photo = photo;
    lazy.observe(img);
    return h('button', { class: 'tile', onclick: () => viewer(photo) }, img, h('span', {}, summary(photo)));
  }));
}

function recipientList(candidates = people) {
  if (!people.length) {
    return h('p', { class: 'muted' }, me.isAdmin
      ? 'Nobody else has joined yet. Invite someone from the People page first.' : 'Nobody else has joined yet.');
  }
  return h('fieldset', { class: 'recipients' }, h('legend', {}, 'Who should get this?'), candidates.map((p) =>
    h('label', { class: 'check' },
      h('input', { type: 'checkbox', name: 'recipient', value: p.id, disabled: p.changed }),
      p.username, p.changed && h('span', { class: 'error' }, 'Security code changed. Sending is blocked'))));
}
function directOnlyOption(checked = false) {
  return courier.directAllowed() && h('label', { class: 'check' },
    h('input', { type: 'checkbox', name: 'direct', checked }),
    h('span', {}, 'Direct only', h('span', { class: 'muted small block' },
      'Never use the drop-off. It is sent when you both have this site open.')));
}
const wantsDirectOnly = (dialog) => !!dialog.querySelector('input[name=direct]')?.checked;
const chosen = (dialog) =>
  [...dialog.querySelectorAll('input[name=recipient]:checked')].map((i) => people.find((p) => p.id === i.value));

// The checkbox is disabled too, but this is the check that counts.
function assertTrusted(recipients) {
  const bad = recipients.find((p) => p.changed);
  if (bad) throw new Error(`The security code for ${bad.username} has changed, so sending to them is blocked`);
}

// Redrawing the picture also drops everything hidden in the file, such as GPS location.
async function toJpeg(bitmap, maxEdge, quality) {
  const scale = Math.min(1, maxEdge / Math.max(bitmap.width, bitmap.height));
  const canvas = h('canvas', {
    width: Math.max(1, Math.round(bitmap.width * scale)), height: Math.max(1, Math.round(bitmap.height * scale)),
  });
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  const blob = await new Promise((r) => canvas.toBlob(r, 'image/jpeg', quality));
  if (!blob) throw new Error('This picture is too large for your browser to process');
  return blob.arrayBuffer();
}
async function sendOne(file, caption, recipients, directOnly) {
  let bitmap;
  try { bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' }); } catch {
    throw new Error('Your browser cannot open this type of picture. Try a JPEG or PNG');
  }
  const thumb = await toJpeg(bitmap, THUMB_EDGE, 0.8);
  const full = await toJpeg(bitmap, FULL_EDGE, 0.9);
  bitmap.close();
  const id = crypto.randomUUID();
  const sealed = await C.sealPhoto({ id, meta: { caption }, thumb, full, publicKey: me.publicKey });
  await courier.addOwnPhoto({ id, sealed, people: recipients, directOnly });
}

function sendDialog(files) {
  const urls = files.map((f) => URL.createObjectURL(f));
  const errors = h('div', { class: 'error', role: 'alert' });
  const previews = h('div', { class: 'previews' }, urls.slice(0, 8).map((src) => h('img', { src, alt: '' })),
    files.length > 8 && h('span', { class: 'muted' }, `+${files.length - 8} more`));
  const heading = h('h2', {}, `Send ${plural(files.length, 'photo')}`);
  const caption = h('input', { maxLength: 500 });
  const cancel = h('button', { type: 'button', onclick: () => dialog.close() }, 'Cancel');
  const submit = h('button', { class: 'primary' });
  let uploading = false;
  const form = h('form', {
    onsubmit: (e) => {
      e.preventDefault();
      const recipients = chosen(dialog);
      const directOnly = wantsDirectOnly(dialog);
      const inputs = form.querySelectorAll('input:enabled');
      errors.replaceChildren();
      busy(submit, null, async () => {
        assertTrusted(recipients);
        uploading = cancel.disabled = true;
        inputs.forEach((i) => { i.disabled = true; });
        const failed = [];
        let n = 0;
        for (const file of files) {
          submit.textContent = `Encrypting ${++n} of ${files.length}…`;
          try { await sendOne(file, caption.value.trim(), recipients, directOnly); } catch (err) {
            console.error(err);
            failed.push(file);
            errors.append(h('p', {}, `${file.name}: ${err.message}`));
          }
        }
        const sent = files.length - failed.length;
        files = failed; // a retry only sends what did not make it
        uploading = cancel.disabled = false;
        inputs.forEach((i) => { i.disabled = false; });
        heading.textContent = `Send ${plural(files.length, 'photo')}`;
        if (sent) { view = 'sent'; await courier.wake(); }
        if (!failed.length) {
          dialog.close();
          toast(`Sending ${plural(sent, 'photo')}. Keep this page open until it is done`);
        }
      }).then(label);
    },
  },
  heading, previews, recipientList(),
  h('label', { class: 'field' }, h('span', {}, files.length > 1 ? 'Caption for all of these (optional)' : 'Caption (optional)'), caption),
  h('p', { class: 'muted small' }, 'Location and camera details are removed before sending.'),
  directOnlyOption(), errors, h('div', { class: 'actions' }, cancel, submit));
  const dialog = openDialog('sheet', form);
  const label = () => {
    const n = chosen(dialog).length;
    submit.textContent = n ? `Send to ${n === 1 ? '1 person' : `${n} people`}` : 'Choose who gets this';
    submit.disabled = !n;
  };
  form.addEventListener('change', label);
  label();
  dialog.addEventListener('cancel', (e) => { if (uploading) e.preventDefault(); });
  dialog.addEventListener('close', () => urls.forEach((u) => URL.revokeObjectURL(u)));
}

// Shows where a sent photo has got to, with what can still be done about it.
function deliveryDialog(photo) {
  const list = h('ul', { class: 'people' });
  const more = h('div');
  const act = (label, action, danger) => h('button', {
    class: danger ? 'danger' : '', onclick: (e) => busy(e.currentTarget, null, action),
  }, label);
  const resend = (r, directOnly) => async () => {
    const person = people.find((p) => p.id === r.id);
    if (!person) throw new Error(`${r.name} no longer has an account`);
    assertTrusted([person]);
    await courier.sendTo(photo, [person], directOnly);
  };
  function actions(r) {
    if (r.state === 'delivered') {
      return [act('Ask to delete', async () => {
        if (confirm(`Ask ${r.name}’s app to delete this photo? It happens when they next open the site on the device that `
          + 'received it. It cannot remove a copy they saved.')) await courier.recall(photo, r);
      }, true)];
    }
    if (r.state === 'recalling') return [];
    if (['expired', 'cancelled', 'failed', 'recalled'].includes(r.state)) return [act('Send again', resend(r))];
    return [r.state === 'waiting' && act('Use the drop-off', resend(r, false)), act('Cancel', () => courier.cancel(photo, r), true)];
  }
  function draw() {
    if (!photos.includes(photo)) return dialog.close();
    list.replaceChildren(...photo.recipients.map((r) => h('li', {},
      h('div', {}, h('strong', {}, r.name), h('span', { class: 'muted small' }, stateText(r))),
      h('div', { class: 'actions' }, actions(r)))));
    const others = people.filter((p) => !photo.recipients.some((r) => r.id === p.id));
    // Leave the form alone while it is being filled in.
    if (more.querySelector('input:checked') && others.length) return;
    more.replaceChildren(others.length ? h('form', {
      onsubmit: (e) => {
        e.preventDefault();
        const wanted = chosen(more);
        if (!wanted.length) return;
        const directOnly = wantsDirectOnly(more);
        busy(e.submitter, 'Sending…', async () => {
          assertTrusted(wanted);
          more.replaceChildren();
          await courier.sendTo(photo, wanted, directOnly);
        });
      },
    }, h('h2', {}, 'Send to more people'), recipientList(others), directOnlyOption(photo.directOnly),
    h('div', { class: 'actions' }, h('button', { class: 'primary' }, 'Send'))) : '');
  }
  const dialog = openDialog('sheet', h('div', { class: 'stack' }, h('h2', {}, 'Delivery'), list, more,
    h('div', { class: 'actions' }, h('button', { onclick: () => dialog.close() }, 'Close'))));
  listeners.add(draw);
  dialog.addEventListener('close', () => listeners.delete(draw));
  draw();
}

function viewer(photo) {
  const list = visiblePhotos();
  let blob = null;
  let url = null;
  const img = h('img', {});
  const caption = h('p', { class: 'caption' });
  const info = h('p', { class: 'muted small' });
  const prev = h('button', { 'aria-label': 'Previous photo', onclick: () => step(-1) }, '‹');
  const next = h('button', { 'aria-label': 'Next photo', onclick: () => step(1) }, '›');
  const delivery = h('button', { onclick: () => deliveryDialog(photo) }, 'Delivery');
  const saveButton = h('button', { onclick: () => busy(saveButton, null, () => save(photo, blob)) }, 'Save');
  const remove = h('button', { class: 'danger', onclick: () => {
    const question = photo.mine
      ? 'Delete this photo from this device? Anything not delivered yet is cancelled. People who already have it keep it.'
      : `Delete this photo from this device?${photo.saved ? '' : ' You have not saved a copy.'} ${photo.peerName} would have to send it again.`;
    if (!confirm(question)) return;
    busy(remove, null, async () => {
      await courier.removePhoto(photo);
      dialog.close();
    });
  } }, 'Delete');

  function describe() {
    const date = formatDate(photo.createdAt);
    info.textContent = `${date} · ${photo.mine ? `To ${photo.recipients.map((r) => `${r.name} (${stateText(r)})`).join(', ')}`
      : `From ${photo.peerName}${photo.saved ? ' · Saved' : ''}`}`;
  }
  async function show() {
    const current = photo;
    const i = list.indexOf(photo);
    prev.disabled = i === 0;
    next.disabled = i === list.length - 1;
    delivery.hidden = !photo.mine;
    caption.textContent = photo.caption;
    img.alt = photo.caption || 'Photo';
    saveButton.disabled = true;
    describe();
    if (url) URL.revokeObjectURL(url);
    url = null;
    img.removeAttribute('src');
    try {
      const preview = await thumbUrl(current);
      if (photo === current && !url) img.src = preview;
      const full = await fetchImage(current, 'full');
      if (photo !== current || !dialog.open) return;
      blob = full;
      url = URL.createObjectURL(blob);
      img.src = url;
      saveButton.disabled = false;
    } catch (e) { if (photo === current) toast(e.message); }
  }
  function step(d) {
    const target = list[list.indexOf(photo) + d];
    if (target) { photo = target; show(); }
  }
  const dialog = openDialog('viewer',
    h('div', { class: 'stage' }, prev, img, next),
    h('footer', {}, h('div', {}, caption, info),
      h('div', { class: 'actions' }, delivery, saveButton, remove, h('button', { onclick: () => dialog.close() }, 'Close'))));
  dialog.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft') step(-1);
    if (e.key === 'ArrowRight') step(1);
  });
  // The sender may have asked for the photo to be deleted while it is open.
  const onchange = () => { if (photos.includes(photo)) describe(); else dialog.close(); };
  listeners.add(onchange);
  dialog.addEventListener('close', () => { listeners.delete(onchange); if (url) URL.revokeObjectURL(url); });
  show();
}

function securityCode(publicKey) {
  const el = h('code', {}, '…');
  C.fingerprint(publicKey).then((f) => { el.textContent = f; });
  return el;
}
function peopleView() {
  const inviteBox = h('div');
  return h('div', { class: 'page' },
    h('h1', {}, 'People'),
    h('p', { class: 'muted' }, 'Everyone here can be chosen when you send a photo. They get nothing until you choose them.'),
    me.isAdmin && h('section', {},
      h('button', {
        onclick: (e) => busy(e.currentTarget, 'Creating…', async () => {
          const { code } = await api('POST', '/api/invites', {});
          const link = `${location.origin}/#invite=${code}`;
          inviteBox.replaceChildren(
            h('label', { class: 'field' }, h('span', {}, 'Send this link privately to one person. It works once, for 7 days.'),
              h('input', { value: link, readOnly: true, onfocus: (ev) => ev.target.select() })),
            h('button', {
              onclick: () => navigator.clipboard.writeText(link).then(() => toast('Link copied'), () => toast('Select the link and copy it')),
            }, 'Copy link'));
        }),
      }, 'Invite someone'), inviteBox),
    people.length ? h('ul', { class: 'people' }, people.map((p) => h('li', {},
      h('div', {}, h('strong', {}, p.username), securityCode(p.publicKey),
        p.changed && h('p', { class: 'error' }, 'This security code has changed, which should never happen. Sending is blocked. Contact them another way.')),
      me.isAdmin && h('button', {
        class: 'danger',
        onclick: (e) => {
          if (!confirm(`Remove ${p.username}? ` + 'Their account is deleted, and photos they sent that are still in the drop-off are cancelled. '
            + 'Photos already delivered stay where they are.')) return;
          busy(e.currentTarget, null, async () => { await api('DELETE', `/api/users/${p.id}`); await loadPeople(); render(); });
        },
      }, 'Remove')))) : h('p', { class: 'empty' }, 'Nobody else has joined yet.'),
    h('details', {}, h('summary', {}, 'What are the codes for?'),
      h('p', { class: 'muted' }, 'To be certain nobody is impersonating a friend, call them and check that the code you see '
        + 'next to their name matches “Your security code” on their Account page.')));
}

function passkeySection() {
  const list = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  const load = async () => {
    const { rpId, passkeys } = await api('GET', '/api/passkeys');
    list.replaceChildren(passkeys.length ? h('ul', { class: 'people' }, passkeys.map((p) => h('li', {},
      h('div', {}, h('strong', {}, p.name), h('span', { class: 'muted small' }, `Added ${formatDate(p.createdAt)}`)),
      h('button', {
        class: 'danger',
        'aria-label': `Remove passkey: ${p.name}, added ${formatDate(p.createdAt)}`,
        onclick: (e) => {
          if (!confirm('Remove this passkey? You will no longer be able to sign in with it.')) return;
          busy(e.currentTarget, null, async () => {
            await api('DELETE', `/api/passkeys/${p.id}`);
            if (passkeysSupported()) discardPasskey(rpId, p.credentialId);
            await load();
          });
        },
      }, 'Remove')))) : h('p', { class: 'muted' }, 'You have no passkeys yet.'));
  };
  load().catch((e) => list.replaceChildren(h('p', { class: 'error' }, e.message)));
  return h('section', {},
    h('h2', {}, 'Passkeys'),
    h('p', { class: 'muted' }, 'Sign in with your fingerprint, face or device PIN. Passkeys keep working when you change '
      + 'your password, so remove any you do not recognise.'),
    list,
    passkeysSupported() ? h('button', { onclick: () => passkeyDialog(load) }, 'Add a passkey')
      : h('p', { class: 'muted' }, 'This browser does not support passkeys.'));
}
function passkeyDialog(onadded) {
  const error = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { class: 'primary' }, 'Continue');
  const password = field('Your password', {
    name: 'password', type: 'password', required: true, autocomplete: 'current-password',
  });
  const dialog = openDialog('sheet', h('form', {
    onsubmit: (e) => {
      e.preventDefault();
      error.textContent = '';
      busy(submit, 'Waiting for your device…', async () => {
        await addPasskey(me, await passwordKeys(me.username, password.querySelector('input').value));
        dialog.close();
        toast('Passkey added');
        await onadded();
      }, (err) => { error.textContent = err.message; });
    },
  },
  h('h2', {}, 'Add a passkey'),
  h('p', { class: 'muted' }, 'Enter your password so the passkey can be allowed to unlock your photos.'),
  password, error,
  h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => dialog.close() }, 'Cancel'), submit)));
}

function signOutDialog() {
  const wipe = h('input', { type: 'checkbox' });
  const submit = h('button', { class: 'primary' }, 'Sign out');
  const unsaved = photos.filter((p) => !p.mine && !p.saved).length;
  const dialog = openDialog('sheet', h('form', {
    onsubmit: (e) => {
      e.preventDefault();
      busy(submit, 'Signing out…', async () => {
        await api('POST', '/api/logout', {});
        courier.stop();
        if (wipe.checked) await store.deleteAllPhotos(me.id);
        await store.clearIdentity();
        me = null;
        location.reload();
      });
    },
  },
  h('h2', {}, 'Sign out'),
  photos.some(courier.isQueued) && h('p', { class: 'error' }, 'Some photos are still being sent. They will wait until you sign in here again.'),
  h('p', { class: 'muted' }, 'Photos on this device stay encrypted here, and open again when you sign in.'),
  h('label', { class: 'check' }, wipe, h('span', {}, 'Also delete them from this device',
    unsaved > 0 && h('span', { class: 'error small block' }, `${plural(unsaved, 'received photo')} not saved yet would be lost`))),
  h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => dialog.close() }, 'Cancel'), submit)));
}
function storageSection() {
  const usage = h('p', { class: 'muted' }, `${plural(photos.length, 'photo')} on this device.`);
  navigator.storage?.estimate?.().then(({ usage: n }) => { usage.append(` Using about ${Math.ceil(n / 1e6)} MB.`); }, () => {});
  return h('section', {},
    h('h2', {}, 'This device'), usage,
    h('p', { class: 'muted' }, 'Each photo is kept on the device that received it. It does not appear on your other devices.'),
    directSupported() && h('label', { class: 'check' },
      h('input', { type: 'checkbox', checked: courier.directAllowed(), onchange: (e) => courier.setDirectAllowed(e.target.checked) }),
      h('span', {}, 'Allow direct connections', h('span', { class: 'muted small block' },
        'Photos skip the server when you are both online. The other person could see your IP address. If this is off, '
        + 'everything goes through the drop-off.'))));
}

function accountView() {
  const error = h('p', { class: 'error', role: 'alert' });
  const button = h('button', {}, 'Change password');
  const form = h('form', {
    onsubmit: (e) => {
      e.preventDefault();
      error.textContent = '';
      const values = Object.fromEntries(new FormData(form));
      busy(button, 'Changing…', async () => {
        checkNewPassword(values);
        const { authKey: currentAuthKey, wrapKey } = await passwordKeys(me.username, values.current);
        const { encPriv } = await api('POST', '/api/password/start', { currentAuthKey });
        const pkcs8 = await C.openPrivateKey(wrapKey, encPriv);
        await api('POST', '/api/password/finish', { currentAuthKey, ...await sealWithPassword(values.password, pkcs8) });
        form.reset();
        toast('Password changed. Your other devices have been signed out');
      }, (err) => { error.textContent = err.message; });
    },
  },
  h('input', { type: 'text', autocomplete: 'username', value: me.username, hidden: true, readOnly: true }),
  field('Current password', { name: 'current', type: 'password', required: true, autocomplete: 'current-password' }),
  newPasswordFields(), error, button);
  return h('div', { class: 'page' },
    h('h1', {}, me.username),
    h('p', {}, 'Your security code ', securityCode(me.publicKey)),
    h('button', { onclick: signOutDialog }, 'Sign out'),
    storageSection(),
    passkeySection(),
    h('section', {}, h('h2', {}, 'Change password'), form));
}

// Drag and drop
addEventListener('dragover', (e) => { if (e.dataTransfer.types.includes('Files')) e.preventDefault(); });
addEventListener('drop', (e) => {
  if (!e.dataTransfer.types.includes('Files')) return;
  e.preventDefault();
  const files = [...e.dataTransfer.files].filter((f) => f.type.startsWith('image/'));
  if (files.length && root.querySelector('nav') && !document.querySelector('dialog')) sendDialog(files);
});

whenSignedOut(async () => {
  if (!me) return;
  me = null;
  await store.clearIdentity();
  location.reload();
});

// Start --------------------------------------------------------------------------
async function start() {
  if (!globalThis.crypto?.subtle) {
    root.replaceChildren(h('p', { class: 'empty' }, 'Photo Share needs a secure connection. Open this page with https://.'));
    return;
  }
  const saved = await store.getIdentity().catch(() => null);
  if (saved) {
    try {
      const { user } = await api('GET', '/api/me');
      if (user.id === saved.userId) {
        me = { ...user, privateKey: saved.privateKey, publicKey: saved.publicKey };
        history.replaceState(null, '', '/');
        return await showApp();
      }
    } catch (e) {
      if (e.status !== 401) {
        root.replaceChildren(h('div', { class: 'empty' }, h('p', {}, e.message),
          h('button', { onclick: () => location.reload() }, 'Try again')));
        return;
      }
    }
    me = null;
    await store.clearIdentity();
  }
  const invite = location.hash.match(/^#invite=([\w-]+)$/)?.[1];
  if (invite) showRegister(invite); else showLogin();
}
addEventListener('hashchange', () => { if (!me) start(); });
start();
