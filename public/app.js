import * as C from './crypto.js';

const root = document.getElementById('app');
const MIN_PASSWORD = 12;
const FULL_EDGE = 4096;
const THUMB_EDGE = 480;

let me = null; // { id, username, isAdmin, privateKey, publicKey }
let people = []; // everyone else: { id, username, publicKey, changed }
let photos = [];
let view = 'shared';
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
async function api(method, url, body) {
  const isBlob = body instanceof Blob;
  let res;
  try {
    res = await fetch(url, {
      method,
      headers: { 'X-Photo-Share': '1', ...(body && !isBlob && { 'Content-Type': 'application/json' }) },
      body: body && !isBlob ? JSON.stringify(body) : body,
    });
  } catch {
    throw new Error('Could not reach the server. Check your connection and try again');
  }
  if (!res.ok) {
    const err = new Error((await res.json().catch(() => ({}))).error ?? `Request failed (${res.status})`);
    err.status = res.status;
    // The session ended elsewhere (expired, or the password was changed).
    if (res.status === 401 && me) { await forgetIdentity(); location.reload(); }
    throw err;
  }
  return res.headers.get('Content-Type') === 'application/json' ? res.json() : res.arrayBuffer();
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

// The unlocked, non-extractable private key is kept in IndexedDB until sign-out ----
function identityStore(mode, run) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('photo-share', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('identity');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction('identity', mode);
      const req = run(tx.objectStore('identity'));
      tx.oncomplete = () => { open.result.close(); resolve(req.result); };
      tx.onabort = () => { open.result.close(); reject(tx.error); };
    };
  });
}
const forgetIdentity = () => identityStore('readwrite', (s) => s.clear());

async function signIn(user, pkcs8) {
  const identity = await C.loadIdentity(pkcs8);
  // If storage is unavailable (some private windows), you just sign in again after a reload.
  await identityStore('readwrite', (s) => s.put({ userId: user.id, ...identity }, 'current')).catch(console.warn);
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
    intro: 'You have been invited to share photos privately. Only the people you choose can open your photos.',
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
async function refresh() {
  const [u, p] = await Promise.all([api('GET', '/api/users'), api('GET', '/api/photos')]);
  // Remember everyone's key the first time we see it. A key never legitimately changes,
  // so if one does, refuse to share with it.
  const pinKey = `known-keys:${me.id}`;
  const pins = JSON.parse(localStorage.getItem(pinKey) ?? '{}');
  people = u.users.filter((x) => x.id !== me.id).map((x) => {
    pins[x.id] ??= x.publicKey;
    return { ...x, changed: pins[x.id] !== x.publicKey };
  });
  localStorage.setItem(pinKey, JSON.stringify(pins));

  const known = new Map(photos.map((x) => [x.id, x]));
  photos = (await Promise.all(p.photos.map(async (x) => {
    const old = known.get(x.id);
    if (old) return Object.assign(old, { recipients: x.recipients });
    try {
      const rawKey = await C.unwrapPhotoKey(x.key, me.privateKey);
      const key = await C.importPhotoKey(rawKey);
      return { ...x, cryptoKey: key, meta: await C.openMeta(key, x.id, x.meta) };
    } catch (e) {
      console.error('Could not decrypt photo', x.id, e);
      return null;
    }
  }))).filter(Boolean);
}
async function fetchImage(photo, kind) {
  const data = await C.decrypt(photo.cryptoKey, await api('GET', `/api/photos/${photo.id}/${kind}`), `${kind}:${photo.id}`);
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
const nameOf = (id) => people.find((p) => p.id === id)?.username ?? 'someone';
const audience = (photo) => {
  const names = photo.recipients.map(nameOf);
  if (!names.length) return 'Only you';
  return names.length > 2 ? `${names.slice(0, 2).join(', ')} +${names.length - 2}` : names.join(', ');
};

// Main app -----------------------------------------------------------------------
const VIEWS = { shared: 'Shared with me', mine: 'My photos', people: 'People', account: 'Account' };

async function showApp() {
  root.replaceChildren(h('p', { class: 'empty' }, 'Loading your photos…'));
  await refresh();
  if (!photos.some((p) => !p.mine) && photos.length) view = 'mine';
  render();
}

function render() {
  const nav = h('nav', { 'aria-label': 'Main' }, Object.entries(VIEWS).map(([id, label]) => h('button', {
    'aria-current': view === id ? 'page' : 'false',
    onclick: () => { view = id; scrollTo(0, 0); render(); if (id !== 'account') update(); },
  }, label)));
  const picker = h('input', {
    type: 'file', accept: 'image/jpeg,image/png,image/webp,image/gif,image/avif', multiple: true, hidden: true,
    onchange: () => { if (picker.files.length) uploadDialog([...picker.files]); picker.value = ''; },
  });
  root.replaceChildren(
    h('header', {},
      h('span', { class: 'brand' }, 'Photo Share'), nav,
      h('button', { class: 'primary', onclick: () => picker.click() }, 'Add photos'), picker),
    h('main', {}, { shared: gallery, mine: gallery, people: peopleView, account: accountView }[view]()));
}
async function update() {
  try {
    const signature = () => JSON.stringify([people, photos.map((p) => [p.id, p.recipients])]);
    const before = signature();
    await refresh();
    if (signature() !== before && view !== 'account') render();
  } catch (e) { toast(e.message); }
}
document.addEventListener('visibilitychange', () => {
  if (me && root.querySelector('nav') && !document.hidden && !document.querySelector('dialog')) update();
});

const lazy = new IntersectionObserver((entries) => {
  for (const { isIntersecting, target } of entries) {
    if (!isIntersecting) continue;
    lazy.unobserve(target);
    thumbUrl(target.photo).then((url) => { target.src = url; }, () => { target.alt = 'Could not load this photo'; });
  }
}, { rootMargin: '400px' });

const visiblePhotos = () => photos.filter((p) => p.mine === (view === 'mine'));
function gallery() {
  const list = visiblePhotos();
  if (!list.length) {
    return h('p', { class: 'empty' }, view === 'mine'
      ? 'You have not added any photos yet. Use “Add photos”, or drop them anywhere on this page.'
      : 'Nothing here yet. Photos appear here when someone chooses to share them with you.');
  }
  return h('div', { class: 'grid' }, list.map((photo) => {
    const who = photo.mine ? audience(photo) : `From ${photo.owner}`;
    const img = h('img', { alt: photo.meta.caption || `Photo, ${formatDate(photo.createdAt)}` });
    img.photo = photo;
    lazy.observe(img);
    return h('button', { class: 'tile', onclick: () => viewer(photo) }, img, h('span', {}, who));
  }));
}

function recipientList(selected = []) {
  if (!people.length) {
    return h('p', { class: 'muted' }, me.isAdmin
      ? 'Nobody else has joined yet. Invite someone from the People page.' : 'Nobody else has joined yet.');
  }
  return h('fieldset', { class: 'recipients' }, h('legend', {}, 'Who can see this?'), people.map((p) =>
    h('label', { class: 'check' },
      h('input', {
        type: 'checkbox', name: 'recipient', value: p.id, checked: selected.includes(p.id),
        disabled: p.changed && !selected.includes(p.id),
      }),
      p.username, p.changed && h('span', { class: 'error' }, 'Security code changed. Sharing is blocked'))));
}
const chosen = (dialog) =>
  [...dialog.querySelectorAll('input[name=recipient]:checked')].map((i) => people.find((p) => p.id === i.value));

// The checkbox is disabled too, but this is the check that counts.
function assertTrusted(recipients) {
  const bad = recipients.find((p) => p.changed);
  if (bad) throw new Error(`The security code for ${bad.username} has changed, so sharing with them is blocked`);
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
async function uploadOne(file, caption, recipients) {
  let bitmap;
  try { bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' }); } catch {
    throw new Error('Your browser cannot open this type of picture. Try a JPEG or PNG');
  }
  const thumb = await toJpeg(bitmap, THUMB_EDGE, 0.8);
  const full = await toJpeg(bitmap, FULL_EDGE, 0.9);
  bitmap.close();
  const body = await C.buildUpload({
    id: crypto.randomUUID(), meta: { caption }, thumb, full,
    recipients: [{ id: me.id, publicKey: me.publicKey }, ...recipients],
  });
  await api('POST', '/api/photos', body);
}

function uploadDialog(files) {
  const urls = files.map((f) => URL.createObjectURL(f));
  const errors = h('div', { class: 'error', role: 'alert' });
  const previews = h('div', { class: 'previews' }, urls.slice(0, 8).map((src) => h('img', { src, alt: '' })),
    files.length > 8 && h('span', { class: 'muted' }, `+${files.length - 8} more`));
  const heading = h('h2', {}, `Add ${plural(files.length, 'photo')}`);
  const caption = h('input', { maxLength: 500 });
  const cancel = h('button', { type: 'button', onclick: () => dialog.close() }, 'Cancel');
  const submit = h('button', { class: 'primary' });
  let uploading = false;
  const form = h('form', {
    onsubmit: (e) => {
      e.preventDefault();
      const recipients = chosen(dialog);
      const inputs = form.querySelectorAll('input:enabled');
      errors.replaceChildren();
      busy(submit, null, async () => {
        assertTrusted(recipients);
        uploading = cancel.disabled = true;
        inputs.forEach((i) => { i.disabled = true; });
        const failed = [];
        let n = 0;
        for (const file of files) {
          submit.textContent = `Encrypting and uploading ${++n} of ${files.length}…`;
          try { await uploadOne(file, caption.value.trim(), recipients); } catch (err) {
            console.error(err);
            failed.push(file);
            errors.append(h('p', {}, `${file.name}: ${err.message}`));
          }
        }
        const sent = files.length - failed.length;
        files = failed; // a retry only sends what did not make it
        uploading = cancel.disabled = false;
        inputs.forEach((i) => { i.disabled = false; });
        heading.textContent = `Add ${plural(files.length, 'photo')}`;
        if (sent) { view = 'mine'; await refresh(); render(); }
        if (!failed.length) {
          dialog.close();
          toast(`${plural(sent, 'photo')} added`);
        }
      }).then(label);
    },
  },
  heading, previews, recipientList(),
  h('label', { class: 'field' }, h('span', {}, files.length > 1 ? 'Caption for all of these (optional)' : 'Caption (optional)'), caption),
  h('p', { class: 'muted small' }, 'Location and camera details are removed before upload.'),
  errors, h('div', { class: 'actions' }, cancel, submit));
  const dialog = openDialog('sheet', form);
  const label = () => {
    const n = chosen(dialog).length;
    submit.textContent = n ? `Share with ${n === 1 ? '1 person' : `${n} people`}` : 'Save, only for me';
  };
  form.addEventListener('change', label);
  label();
  dialog.addEventListener('cancel', (e) => { if (uploading) e.preventDefault(); });
  dialog.addEventListener('close', () => urls.forEach((u) => URL.revokeObjectURL(u)));
}

function shareDialog(photo, onsaved) {
  const save = h('button', { class: 'primary' }, 'Save');
  const form = h('form', {
    onsubmit: (e) => {
      e.preventDefault();
      busy(save, 'Saving…', async () => {
        const wanted = chosen(dialog);
        const added = wanted.filter((p) => !photo.recipients.includes(p.id));
        assertTrusted(added);
        const remove = photo.recipients.filter((id) => !wanted.some((p) => p.id === id));
        const raw = added.length ? await C.unwrapPhotoKey(photo.key, me.privateKey) : null;
        const add = await Promise.all(added.map(async (p) => ({ userId: p.id, key: await C.wrapPhotoKey(raw, p.publicKey) })));
        await api('PUT', `/api/photos/${photo.id}/recipients`, { add, remove });
        photo.recipients = wanted.map((p) => p.id);
        dialog.close();
        render();
        onsaved();
      });
    },
  },
  h('h2', {}, 'Sharing'), recipientList(photo.recipients),
  h('p', { class: 'muted small' }, 'Unticking someone removes the photo from their account. It cannot undo a copy they already saved.'),
  h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => dialog.close() }, 'Cancel'), save));
  const dialog = openDialog('sheet', form);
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
  const share = h('button', { onclick: () => shareDialog(photo, describe) }, 'Sharing');
  const download = h('button', {
    onclick: () => {
      const link = h('a', { href: url, download: `photo-${new Date(photo.createdAt).toISOString().slice(0, 10)}-${photo.id.slice(0, 4)}.jpg` });
      link.click();
    },
  }, 'Download');
  const remove = h('button', { class: 'danger', onclick: () => {
    const question = photo.mine
      ? 'Delete this photo for you and everyone you shared it with? This cannot be undone.'
      : `Remove this photo from your account? ${photo.owner} would have to share it again.`;
    if (!confirm(question)) return;
    busy(remove, null, async () => {
      await api('DELETE', `/api/photos/${photo.id}`);
      photos = photos.filter((p) => p !== photo);
      dialog.close();
      render();
    });
  } });

  function describe() {
    const date = formatDate(photo.createdAt);
    info.textContent = photo.mine
      ? `${date} · Shared with: ${photo.recipients.map(nameOf).join(', ') || 'only you'}` : `${date} · From ${photo.owner}`;
  }
  async function show() {
    const current = photo;
    const i = list.indexOf(photo);
    prev.disabled = i === 0;
    next.disabled = i === list.length - 1;
    share.hidden = !photo.mine;
    remove.textContent = photo.mine ? 'Delete' : 'Remove';
    caption.textContent = photo.meta.caption;
    img.alt = photo.meta.caption || 'Photo';
    download.disabled = true;
    describe();
    if (url) URL.revokeObjectURL(url);
    url = null;
    img.removeAttribute('src');
    try {
      const preview = await thumbUrl(current);
      if (photo === current && !url) img.src = preview;
      blob = await fetchImage(current, 'full');
      if (photo !== current || !dialog.open) return;
      url = URL.createObjectURL(blob);
      img.src = url;
      download.disabled = false;
    } catch (e) { if (photo === current) toast(e.message); }
  }
  function step(d) {
    const target = list[list.indexOf(photo) + d];
    if (target) { photo = target; show(); }
  }
  const dialog = openDialog('viewer',
    h('div', { class: 'stage' }, prev, img, next),
    h('footer', {}, h('div', {}, caption, info),
      h('div', { class: 'actions' }, share, download, remove, h('button', { onclick: () => dialog.close() }, 'Close'))));
  dialog.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft') step(-1);
    if (e.key === 'ArrowRight') step(1);
  });
  dialog.addEventListener('close', () => { if (url) URL.revokeObjectURL(url); });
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
    h('p', { class: 'muted' }, 'Everyone here can be chosen when you share a photo. They see nothing until you choose them.'),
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
        p.changed && h('p', { class: 'error' }, 'This security code has changed, which should never happen. Sharing is blocked. Contact them another way.')),
      me.isAdmin && h('button', {
        class: 'danger',
        onclick: (e) => {
          if (!confirm(`Remove ${p.username}? Their account and every photo they added will be deleted for everyone.`)) return;
          busy(e.currentTarget, null, async () => { await api('DELETE', `/api/users/${p.id}`); await refresh(); render(); });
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
    h('button', {
      onclick: (e) => busy(e.currentTarget, 'Signing out…', async () => {
        await api('POST', '/api/logout', {});
        await forgetIdentity();
        location.reload();
      }),
    }, 'Sign out'),
    passkeySection(),
    h('section', {}, h('h2', {}, 'Change password'), form));
}

// Drag and drop
addEventListener('dragover', (e) => { if (e.dataTransfer.types.includes('Files')) e.preventDefault(); });
addEventListener('drop', (e) => {
  if (!e.dataTransfer.types.includes('Files')) return;
  e.preventDefault();
  const files = [...e.dataTransfer.files].filter((f) => f.type.startsWith('image/'));
  if (files.length && root.querySelector('nav') && !document.querySelector('dialog')) uploadDialog(files);
});

// Start --------------------------------------------------------------------------
async function start() {
  if (!globalThis.crypto?.subtle) {
    root.replaceChildren(h('p', { class: 'empty' }, 'Photo Share needs a secure connection. Open this page with https://.'));
    return;
  }
  const saved = await identityStore('readonly', (s) => s.get('current')).catch(() => null);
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
    await forgetIdentity();
  }
  const invite = location.hash.match(/^#invite=([\w-]+)$/)?.[1];
  if (invite) showRegister(invite); else showLogin();
}
addEventListener('hashchange', () => { if (!me) start(); });
start();
