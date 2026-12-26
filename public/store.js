// What this browser keeps, in IndexedDB. Photos are stored encrypted, exactly as they were sent, so after
// signing out they cannot be opened until the same person signs in again.
//
//   identity  the unlocked, non-extractable private key, until sign-out
//   photos    one record per photo; key is "<account id>:<photo id>"
//   blobs     encrypted image data; key is "<photo key>:thumb" or "<photo key>:full"
let opening;
function open() {
  opening ??= new Promise((resolve, reject) => {
    const req = indexedDB.open('photo-share', 2);
    req.onupgradeneeded = () => {
      const has = req.result.objectStoreNames;
      if (!has.contains('identity')) req.result.createObjectStore('identity');
      if (!has.contains('photos')) req.result.createObjectStore('photos', { keyPath: 'key' });
      if (!has.contains('blobs')) req.result.createObjectStore('blobs');
    };
    req.onsuccess = () => {
      const forget = () => { opening = null; };
      req.result.onversionchange = () => { req.result.close(); forget(); };
      req.result.onclose = forget;
      resolve(req.result);
    };
    req.onerror = () => { opening = null; reject(new Error('This browser is not letting the site store photos. Private windows often block this')); };
  });
  return opening;
}
async function run(stores, mode, fn) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(stores, mode);
    let result;
    fn(tx, (value) => { result = value; });
    tx.oncomplete = () => resolve(result);
    tx.onabort = () => reject(tx.error?.name === 'QuotaExceededError'
      ? new Error('This device is out of space for photos. Delete some and try again') : tx.error ?? new Error('Storage failed'));
  });
}
const read = (store, request) => run([store], 'readonly', (tx, set) => {
  const req = request(tx.objectStore(store));
  req.onsuccess = () => set(req.result);
});

export const getIdentity = () => read('identity', (s) => s.get('current'));
export const putIdentity = (identity) => run(['identity'], 'readwrite', (tx) => tx.objectStore('identity').put(identity, 'current'));
export const clearIdentity = () => run(['identity'], 'readwrite', (tx) => tx.objectStore('identity').clear());

export const photoKey = (account, id) => `${account}:${id}`;
const range = (prefix) => IDBKeyRange.bound(`${prefix}:`, `${prefix}:\uffff`);
export const listPhotos = (account) => read('photos', (s) => s.getAll(range(account)));
export const getPhoto = (key) => read('photos', (s) => s.get(key));
export const getBlob = (key, kind) => read('blobs', (s) => s.get(`${key}:${kind}`));

// Never overwrites: resolves to false if there already is a photo with this key.
export const addPhoto = (record, thumb, full) => run(['photos', 'blobs'], 'readwrite', (tx, set) => {
  const existing = tx.objectStore('photos').getKey(record.key);
  existing.onsuccess = () => {
    set(existing.result === undefined);
    if (existing.result !== undefined) return;
    tx.objectStore('photos').put(record);
    tx.objectStore('blobs').put(thumb, `${record.key}:thumb`);
    tx.objectStore('blobs').put(full, `${record.key}:full`);
  };
});
// Reads, changes and writes a record in one step, so that tabs cannot undo each other's changes.
export const updatePhoto = (key, change) => run(['photos'], 'readwrite', (tx, set) => {
  const store = tx.objectStore('photos');
  const req = store.get(key);
  req.onsuccess = () => {
    if (!req.result) return;
    change(req.result);
    store.put(req.result);
    set(req.result);
  };
});
const remove = (photos) => run(['photos', 'blobs'], 'readwrite', (tx) => {
  tx.objectStore('photos').delete(photos.key);
  tx.objectStore('blobs').delete(photos.blobs);
});
export const deletePhoto = (key) => remove({ key, blobs: range(key) });
export const deleteAllPhotos = (account) => remove({ key: range(account), blobs: range(account) });
