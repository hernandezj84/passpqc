// IndexedDB storage plus the pure merge rule for imports.

const DB_VERSION = 1;

// migrations[n] upgrades a database from version n to n + 1.
const migrations = [
  (db) => {
    db.createObjectStore('meta');
    db.createObjectStore('entries', { keyPath: 'id' });
  },
];

const promisify = (request) => new Promise((resolve, reject) => {
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});

export function openDb(name) {
  const request = indexedDB.open(name, DB_VERSION);
  request.onupgradeneeded = ({ oldVersion }) => {
    for (let v = oldVersion; v < DB_VERSION; v++) migrations[v](request.result, request.transaction);
  };
  return promisify(request).then((db) => {
    db.onversionchange = () => db.close();
    return db;
  });
}

export async function loadAll(db) {
  const tx = db.transaction(['meta', 'entries']);
  const [keys, values, entries] = await Promise.all([
    promisify(tx.objectStore('meta').getAllKeys()),
    promisify(tx.objectStore('meta').getAll()),
    promisify(tx.objectStore('entries').getAll()),
  ]);
  return { meta: Object.fromEntries(keys.map((key, i) => [key, values[i]])), entries };
}

// Applies every change in one transaction: all of it is saved, or none of it.
export function save(db, { meta = {}, put = [], remove = [] }) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(['meta', 'entries'], 'readwrite');
    tx.oncomplete = () => resolve();
    tx.onerror = tx.onabort = () => reject(tx.error);
    for (const [key, value] of Object.entries(meta)) tx.objectStore('meta').put(value, key);
    for (const entry of put) tx.objectStore('entries').put(entry);
    for (const id of remove) tx.objectStore('entries').delete(id);
  });
}

// Merge by id, keeping the newest. Returns only what has to be written.
export function mergeEntries(current, incoming) {
  const byId = new Map(current.map((entry) => [entry.id, entry]));
  const added = [];
  const updated = [];
  let unchanged = 0;
  for (const entry of incoming) {
    const existing = byId.get(entry.id);
    if (!existing) added.push(entry);
    else if (entry.updatedAt > existing.updatedAt) updated.push(entry);
    else unchanged++;
  }
  return { added, updated, unchanged };
}
