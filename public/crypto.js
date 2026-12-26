// All encryption happens here, in the browser, using only the built-in Web Crypto API.
//
//   password      -PBKDF2-> master -HKDF-> authKey (sent to the server to sign in)
//                                       -> wrapKey (never leaves the browser)
//   wrapKey       encrypts the user's RSA private key; the server stores only the ciphertext
//   recovery code does the same job as the password, for a second copy of the private key
//   passkey       does it too: its PRF extension gives a secret that only the passkey can produce
//   photo         encrypted with its own random AES key; that key is encrypted once per recipient
const subtle = globalThis.crypto.subtle;
const PBKDF2_ITERATIONS = 600_000;
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 symbols, without I, O, 0, 1
const utf8 = (s) => new TextEncoder().encode(s);

export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export function toB64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export const fromB64Url = (s) => fromB64(s.replaceAll('-', '+').replaceAll('_', '/'));
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function splitSecret(ikm, label) {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const params = (use) => ({
    name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8(`photo-share ${label} ${use}`),
  });
  return {
    authKey: toB64(await subtle.deriveBits(params('auth'), base, 256)),
    wrapKey: await subtle.deriveKey(params('wrap'), base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
  };
}
export async function deriveFromPassword(password, saltB64) {
  const base = await subtle.importKey('raw', utf8(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const master = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: fromB64(saltB64), iterations: PBKDF2_ITERATIONS }, base, 256);
  return splitSecret(master, 'password');
}
export function deriveFromRecoveryCode(code) {
  return splitSecret(utf8(code.toUpperCase().replace(/[^A-Z0-9]/g, '')), 'recovery');
}
export const PASSKEY_PRF_INPUT = utf8('photo-share passkey v1');
export const deriveFromPasskey = async (prfOutput) => (await splitSecret(prfOutput, 'passkey')).wrapKey;
export function newRecoveryCode() {
  const chars = Array.from(randomBytes(32), (b) => ALPHABET[b & 31]).join(''); // 160 bits
  return chars.match(/.{4}/g).join('-');
}

// AES-GCM; output is iv || ciphertext. `context` ties data to its purpose, so that
// a server cannot swap one encrypted item for another.
export async function encrypt(key, data, context) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(context) }, key, data));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return out;
}
export async function decrypt(key, data, context) {
  const bytes = new Uint8Array(data);
  return subtle.decrypt(
    { name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: utf8(context) }, key, bytes.subarray(12));
}

export async function generateIdentity() {
  const pair = await subtle.generateKey(
    { ...RSA, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['encrypt', 'decrypt']);
  return {
    pkcs8: new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey)),
    publicKey: toB64(await subtle.exportKey('spki', pair.publicKey)),
  };
}
export const sealPrivateKey = async (wrapKey, pkcs8) => toB64(await encrypt(wrapKey, pkcs8, 'private-key'));
export const openPrivateKey = async (wrapKey, sealed) =>
  new Uint8Array(await decrypt(wrapKey, fromB64(sealed), 'private-key'));

// The key kept for daily use is non-extractable. The public half is recomputed from the
// private key instead of trusting the server's copy.
export async function loadIdentity(pkcs8) {
  const jwk = await subtle.exportKey('jwk', await subtle.importKey('pkcs8', pkcs8, RSA, true, ['decrypt']));
  const pub = await subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e }, RSA, true, ['encrypt']);
  return {
    privateKey: await subtle.importKey('pkcs8', pkcs8, RSA, false, ['decrypt']),
    publicKey: toB64(await subtle.exportKey('spki', pub)),
  };
}

export const newPhotoKey = () => randomBytes(32);
export const importPhotoKey = (raw) => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
export async function wrapPhotoKey(raw, publicKeyB64) {
  const pub = await subtle.importKey('spki', fromB64(publicKeyB64), RSA, false, ['encrypt']);
  return toB64(await subtle.encrypt(RSA, pub, raw));
}
export const unwrapPhotoKey = async (wrapped, privateKey) =>
  new Uint8Array(await subtle.decrypt(RSA, privateKey, fromB64(wrapped)));

// Encrypts a photo once. `key` is the photo key, wrapped for the sender's own copy.
export async function sealPhoto({ id, meta, thumb, full, publicKey }) {
  const raw = newPhotoKey();
  const key = await importPhotoKey(raw);
  return {
    key: await wrapPhotoKey(raw, publicKey),
    meta: toB64(await encrypt(key, utf8(JSON.stringify(meta)), `meta:${id}`)),
    thumb: await encrypt(key, thumb, `thumb:${id}`),
    full: await encrypt(key, full, `full:${id}`),
  };
}
export function packDrop(header, thumb, full) {
  const json = utf8(JSON.stringify({ ...header, thumbSize: thumb.byteLength }));
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, json.length);
  return new Blob([length, json, thumb, full]);
}
export async function openMeta(key, id, meta) {
  return JSON.parse(new TextDecoder().decode(await decrypt(key, fromB64(meta), `meta:${id}`)));
}

// Short code two people can compare to be sure the server gave them the right keys.
export async function fingerprint(publicKeyB64) {
  const hash = new Uint8Array(await subtle.digest('SHA-256', fromB64(publicKeyB64)));
  return Array.from(hash.subarray(0, 16), (b) => b.toString(16).padStart(2, '0')).join('').match(/.{4}/g).join(' ');
}
