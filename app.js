// UI and session handling. User-facing text is English. User data only ever goes in via textContent.
import * as auth from './authenticator.js';
import * as c from './crypto.js';
import * as pqc from './pqc.js';
import { loadAll, mergeEntries, openDb, save } from './db.js';

const IDLE_MS = 60_000;
const REVEAL_MS = 15_000;
const BACKUP_REMINDER_MS = 7 * 24 * 3600_000;
const HIDDEN_VALUE = '••••••••';

const $ = (id) => document.getElementById(id);
let db;
let meta = {};
let entries = [];
let session = null; // { dek, secret, method } while unlocked
let current = null; // entry shown in the detail dialog
let editing = null; // entry being edited, or null for a new one
let prepared = null; // value waiting for a second "Copy" tap
let inCeremony = false;
let idleTimer;
let revealTimer;
let toastTimer;

// --- Helpers ---

function toast(text) {
  const box = $('toast');
  clearTimeout(toastTimer);
  if (box.matches(':popover-open')) box.hidePopover();
  box.textContent = text;
  box.showPopover(); // the top layer keeps it above open dialogs
  toastTimer = setTimeout(() => box.hidePopover(), 4000);
}

function errorText(error) {
  if (error instanceof auth.PrfUnavailableError) {
    return 'This device does not support the passkey PRF extension. iOS 18.4 or later is required.';
  }
  if (['NotAllowedError', 'AbortError'].includes(error?.name)) return 'Cancelled.';
  if (error?.name === 'OperationError') return 'Could not decrypt: the key is wrong or the data is damaged.';
  if (error?.name === 'QuotaExceededError') return 'There is no space left to save the data.';
  const known = {
    'Invalid recovery code': 'The recovery code is not valid.',
    'Not a vault backup': 'This file is not a Vault backup.',
    'Unsupported backup version': 'This backup version is not supported.',
    'Damaged backup': 'The backup is damaged.',
    'Public keys do not match the vault': 'The stored public keys have been changed. The vault was not unlocked.',
  };
  if (error instanceof SyntaxError) return known['Not a vault backup'];
  return known[error?.message] ?? 'Something went wrong. Try again.';
}

// Runs a click handler, blocks double taps and shows errors as text.
function onClick(id, handler) {
  $(id).addEventListener('click', async () => {
    const button = $(id);
    if (button.disabled) return;
    button.disabled = true;
    try {
      await handler();
    } catch (error) {
      toast(errorText(error));
    } finally {
      button.disabled = false;
    }
  });
}

// In-page question. Resolves with the chosen button's value, or null when dismissed.
let settleAsk = null;
function ask({ title, text = '', code = '', input = false, buttons }) {
  settleAsk?.(null);
  $('ask-title').textContent = title;
  $('ask-text').textContent = text;
  $('ask-code').textContent = code;
  $('ask-code').hidden = !code;
  $('ask-input').value = typeof input === 'string' ? input : '';
  $('ask-input').hidden = input === false;
  $('ask-buttons').replaceChildren(...buttons.map(([label, value, className = ''], i) => {
    const button = document.createElement('button');
    button.type = i === 0 ? 'submit' : 'button';
    button.textContent = label;
    button.className = className;
    button.addEventListener('click', (event) => {
      event.preventDefault();
      finishAsk(value === 'input' ? $('ask-input').value : value);
    });
    return button;
  }));
  $('ask').showModal();
  return new Promise((resolve) => { settleAsk = resolve; });
}
function finishAsk(value) {
  const settle = settleAsk;
  settleAsk = null;
  if ($('ask').open) $('ask').close();
  $('ask-input').value = '';
  $('ask-code').textContent = '';
  settle?.(value);
}
const confirmAsk = (title, text, label, className = 'primary') =>
  ask({ title, text, buttons: [[label, true, className], ['Cancel', null]] });

const cancelled = () => new DOMException('Cancelled', 'NotAllowedError');

async function askRecoveryCode() {
  const code = await ask({
    title: 'Recovery code', text: 'Enter the 7 groups of 4 characters.', input: true,
    buttons: [['Continue', 'input', 'primary'], ['Cancel', null]],
  });
  if (!code) throw cancelled();
  return code;
}

// The passkey sheet can hide the page for a moment, which must not count as leaving the app.
async function ceremony(run) {
  inCeremony = true;
  try {
    return await run();
  } finally {
    inCeremony = false;
    if (document.hidden && session) lock(); // the user left while the sheet was open
  }
}

// --- Unlocking and locking ---

// source: this vault's meta or a parsed backup.
async function openDek(source, method, options) {
  if (method === 'recovery') return c.openRecovery(source.recovery, await askRecoveryCode(), options);
  const { record, prfOutput } = await ceremony(() => auth.unlock(source.passkeys));
  try {
    return await c.openPasskeyRecord(record, prfOutput, options);
  } finally {
    prfOutput.fill(0);
  }
}

function startSession(dek, secret, method) {
  if (document.hidden) {
    secret.fill(0);
    return;
  }
  session?.secret.fill(0);
  session = { dek, secret, method };
  touch();
  render();
}

async function unlock(method = 'passkey') {
  const dek = await openDek(meta, method);
  startSession(dek, await pqc.openHybridSecret(dek, meta.hybridSecret, meta.hybridPublic), method);
}

async function requireSession() {
  if (!session) await unlock(meta.passkeys.length ? 'passkey' : 'recovery');
  if (!session) throw cancelled();
}

function lock() {
  session?.secret.fill(0);
  session = null;
  clearTimeout(idleTimer);
  finishAsk(null);
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  clearDetail();
  clearEditor();
  if (meta.vault) render();
}

function touch() {
  if (!session) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(lock, IDLE_MS);
}

// Wrapping the DEK again needs an extractable copy, so the user must authenticate again.
const extractableDek = () => openDek(meta, session.method, { extractable: true });

// --- Storage ---

async function commit(changes) {
  await save(db, changes);
  ({ meta, entries } = await loadAll(db));
  render();
}

async function makeEntry(name, value, previous) {
  const now = Date.now();
  const entry = {
    id: previous?.id ?? crypto.randomUUID(), name,
    format: session ? c.FORMAT_DEK : c.FORMAT_HYBRID,
    createdAt: previous?.createdAt ?? now, updatedAt: now,
  };
  return Object.assign(entry, session
    ? await c.encryptValue(session.dek, entry, value)
    : await pqc.encryptQuickValue(meta.hybridPublic, entry, value));
}

const readValue = (entry, { dek, secret } = session) =>
  entry.format === c.FORMAT_DEK ? c.decryptValue(dek, entry) : pqc.decryptQuickValue(secret, entry);

// --- Main screen ---

function render() {
  const unlocked = Boolean(session);
  $('setup').hidden = Boolean(meta.vault);
  $('vault').hidden = !meta.vault;
  if (!meta.vault) return;
  $('unlock').hidden = unlocked || !meta.passkeys.length;
  $('unlock-recovery').hidden = unlocked || !meta.recovery;
  $('lock').hidden = $('open-settings').hidden = !unlocked;
  $('add').textContent = unlocked ? 'Add' : 'Add without unlocking';

  const pending = entries.filter((entry) => entry.format === c.FORMAT_HYBRID).length;
  $('migrate-banner').hidden = !unlocked || !pending;
  $('migrate-text').textContent = pending === 1
    ? '1 entry was added without unlocking.' : `${pending} entries were added without unlocking.`;

  const lastBackup = meta.lastBackupAt ?? 0;
  $('backup-banner').hidden = !unlocked || Date.now() - lastBackup < BACKUP_REMINDER_MS ||
    !entries.some((entry) => entry.updatedAt > lastBackup);
  renderList();
}

const normalize = (text) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

function renderList() {
  const query = normalize($('search').value.trim());
  const visible = entries
    .filter((entry) => normalize(entry.name).includes(query))
    .sort((a, b) => a.name.localeCompare(b.name));
  $('entries').replaceChildren(...visible.map((entry) => {
    const button = document.createElement('button');
    button.textContent = entry.name;
    button.classList.toggle('pending', entry.format === c.FORMAT_HYBRID);
    button.addEventListener('click', () => openDetail(entry.id).catch((error) => toast(errorText(error))));
    const item = document.createElement('li');
    item.append(button);
    return item;
  }));
  $('empty').hidden = visible.length > 0;
  $('empty').textContent = entries.length ? 'No results.' : 'No entries yet.';
}

// --- Detail dialog ---

function hideValue() {
  clearTimeout(revealTimer);
  $('detail-value').textContent = HIDDEN_VALUE;
  $('detail-show').textContent = 'Show';
}

function clearDetail() {
  hideValue();
  current = null;
  prepared = null;
}

async function openDetail(id) {
  await requireSession();
  current = entries.find((entry) => entry.id === id);
  $('detail-name').textContent = current.name;
  hideValue();
  $('detail').showModal();
}

async function toggleValue() {
  if ($('detail-value').textContent !== HIDDEN_VALUE) return hideValue();
  const entry = current;
  const value = await readValue(entry);
  if (!session || current !== entry) return;
  $('detail-value').textContent = value;
  $('detail-show').textContent = 'Hide';
  revealTimer = setTimeout(hideValue, REVEAL_MS);
}

async function copyValue() {
  const entry = current;
  const value = prepared ?? await readValue(entry);
  if (!session || current !== entry) return;
  try {
    await navigator.clipboard.writeText(value);
    prepared = null;
    toast('Copied. Other apps can read the clipboard.');
  } catch {
    // Safari may reject the copy if decrypting outlived the tap. The next tap copies at once.
    prepared = value;
    toast('Tap “Copy” again.');
  }
}

async function deleteEntry() {
  const { id, name } = current;
  if (!(await confirmAsk('Delete this entry?', `“${name}” will be deleted from this device.`, 'Delete', 'danger'))) return;
  await commit({ remove: [id] });
  $('detail').close();
  toast('Entry deleted.');
}

// --- Editor dialog ---

function clearEditor() {
  $('editor-form').reset();
  editing = null;
}

function openEditor(entry = null, value = '') {
  clearEditor();
  editing = entry;
  $('editor-title').textContent = entry ? 'Edit entry' : 'New entry';
  $('editor-hint').hidden = Boolean(session);
  $('editor-name').value = entry?.name ?? '';
  $('editor-value').value = value;
  $('editor').showModal();
}

async function submitEditor() {
  const name = $('editor-name').value.trim();
  if (!name) return toast('Enter a name.');
  await commit({ put: [await makeEntry(name, $('editor-value').value, editing)] });
  $('editor').close();
  toast('Saved.');
}

async function migrateQuickEntries() {
  const put = [];
  for (const entry of entries.filter(({ format }) => format === c.FORMAT_HYBRID)) {
    const { id, name, createdAt, updatedAt } = entry;
    const migrated = { id, name, format: c.FORMAT_DEK, createdAt, updatedAt };
    put.push(Object.assign(migrated, await c.encryptValue(session.dek, migrated, await readValue(entry))));
  }
  await commit({ put });
  toast('Entries converted.');
}

// --- Setup, passkeys and recovery code ---

const askContinue = () => confirmAsk('Passkey created', 'Confirm once more to finish.', 'Continue');

async function newPasskeyRecord(dek, label) {
  const passkey = await ceremony(() => auth.register(label, askContinue));
  const record = await c.createPasskeyRecord(dek, { ...passkey, label });
  passkey.prfOutput.fill(0);
  return record;
}

async function createVault() {
  const setupDek = await c.generateDek();
  const { secret, publicKeys } = await pqc.generateHybridKeys();
  const passkey = await ceremony(() => auth.register('Main', askContinue));
  const record = await c.createPasskeyRecord(setupDek, { ...passkey, label: 'Main' });
  // Working key: the same DEK, but non-extractable. This also proves that the record opens.
  const dek = await c.openPasskeyRecord(record, passkey.prfOutput);
  passkey.prfOutput.fill(0);
  await commit({
    meta: {
      vault: { vaultId: crypto.randomUUID(), schemaVersion: 1, createdAt: Date.now() },
      passkeys: [record],
      hybridPublic: publicKeys,
      hybridSecret: await pqc.sealHybridSecret(dek, secret),
    },
  });
  startSession(dek, secret, 'passkey');
  const wanted = await ask({
    title: 'Create a recovery code',
    text: 'It is the only way to open your data or backups if you lose your passkey. Strongly recommended.',
    buttons: [['Create code', true, 'primary'], ['Not now', null]],
  });
  if (wanted) await showNewRecoveryCode(setupDek);
}

async function showNewRecoveryCode(dek) {
  const { code, record } = await c.createRecovery(dek);
  const confirmed = await ask({
    title: 'Write this code on paper',
    text: 'It will not be shown again. Keep it away from your backups: anyone who has both can read everything.',
    code, buttons: [['I have written it down', true, 'primary'], ['Cancel', null]],
  });
  // Saved only after confirmation, so a cancelled replacement keeps the old code working.
  if (!confirmed) return toast('Code discarded.');
  await commit({ meta: { recovery: record } });
  renderSettings();
  toast('Recovery code activated.');
}

async function createRecoveryCode() {
  if (meta.recovery && !(await confirmAsk('Replace the code?',
    'The old one will stop opening this vault, but will still open old backups. Export a new backup afterwards.', 'Replace'))) return;
  await showNewRecoveryCode(await extractableDek());
}

async function addPasskey() {
  const label = (await ask({
    title: 'Passkey name', input: `Passkey ${meta.passkeys.length + 1}`,
    buttons: [['Continue', 'input', 'primary'], ['Cancel', null]],
  }))?.trim();
  if (!label) return;
  const dek = await extractableDek();
  const record = await newPasskeyRecord(dek, label);
  await commit({ meta: { passkeys: [...meta.passkeys, record] } });
  renderSettings();
  toast('Passkey added.');
}

async function removePasskey(record) {
  if (meta.passkeys.length === 1 && !meta.recovery) {
    return toast('This is your only way to unlock. Add another passkey or a recovery code first.');
  }
  if (!(await confirmAsk('Remove this passkey?', `“${record.label}” will no longer open this vault, but will still open old backups.`, 'Remove', 'danger'))) return;
  await commit({
    meta: { passkeys: meta.passkeys.filter((other) => !c.equalBytes(other.credentialId, record.credentialId)) },
  });
  renderSettings();
}

function renderSettings() {
  $('passkeys').replaceChildren(...meta.passkeys.map((record) => {
    const label = document.createElement('span');
    label.textContent = `${record.label} · ${new Date(record.createdAt).toLocaleDateString()}`;
    const button = document.createElement('button');
    button.textContent = 'Remove';
    button.className = 'danger';
    button.addEventListener('click', () => removePasskey(record).catch((error) => toast(errorText(error))));
    const item = document.createElement('li');
    item.append(label, button);
    return item;
  }));
  $('recovery-status').textContent = meta.recovery
    ? `Active since ${new Date(meta.recovery.createdAt).toLocaleDateString()}.` : 'There is no recovery code.';
  $('create-recovery').textContent = meta.recovery ? 'Replace code' : 'Create code';
}

async function openSettings() {
  renderSettings();
  $('fingerprint').textContent = await pqc.publicKeyFingerprint(meta.hybridPublic);
  $('settings').showModal();
}

// --- Backups ---

async function exportBackup() {
  const text = await pqc.buildBackup({ ...meta, vaultId: meta.vault.vaultId }, entries);
  const name = `vault-${new Date().toISOString().slice(0, 10)}.json`;
  const file = new File([text], name, { type: 'application/json' });
  if (!auth.DEV && navigator.canShare?.({ files: [file] })) {
    await navigator.share({ files: [file] });
  } else {
    const url = URL.createObjectURL(file);
    Object.assign(document.createElement('a'), { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
  await commit({ meta: { lastBackupAt: Date.now() } });
  toast('Backup exported.');
}

async function importBackup(file) {
  const backup = pqc.parseBackup(await file.text());
  const sameVault = meta.vault?.vaultId === backup.vaultId;
  const when = new Date(backup.exportedAt).toLocaleString();

  let dek;
  let method = 'passkey';
  if (sameVault) {
    if (!(await confirmAsk('Import backup', `Backup of this vault, from ${when}.`, 'Continue'))) return;
    await requireSession();
    dek = session.dek;
  } else {
    const buttons = [];
    if (backup.passkeys.length) buttons.push([`Open with ${auth.METHOD_NAME}`, 'passkey', 'primary']);
    if (backup.recovery) buttons.push(['Use its recovery code', 'recovery']);
    method = await ask({
      title: meta.vault ? 'Backup from another vault' : 'Restore backup',
      text: `Backup from ${when}. How do you want to open it?`, buttons: [...buttons, ['Cancel', null]],
    });
    if (!method) return;
    dek = await openDek(backup, method);
  }
  const opened = await pqc.openBackup(backup, dek);

  if (!meta.vault) {
    const { passkeys, recovery, hybridPublic, hybridSecret, exportedAt } = backup;
    if (!(await confirmAsk('Restore backup', `Entries: ${opened.entries.length}.`, 'Restore'))) return;
    await commit({
      meta: {
        vault: { vaultId: backup.vaultId, schemaVersion: 1, createdAt: Date.now() },
        passkeys, ...(recovery && { recovery }), hybridPublic, hybridSecret, lastBackupAt: exportedAt,
      },
      put: opened.entries,
    });
    startSession(dek, opened.secret, method);
    return toast('Backup restored.');
  }

  // Safari wants a new tap before a second passkey prompt.
  if (!session && !(await confirmAsk('Unlock your vault', 'The backup is open. Now unlock this vault to import it.', 'Continue'))) return;
  await requireSession();
  const { added, updated, unchanged } = mergeEntries(entries, opened.entries);
  if (!(await confirmAsk('Import these changes?',
    `New: ${added.length}. Replaced by a newer version: ${updated.length}. Unchanged: ${unchanged}.`, 'Import'))) return;
  let put = [...added, ...updated];
  if (!sameVault) {
    // Another vault has another DEK, so its values are encrypted again under ours.
    put = await Promise.all(put.map(async (entry) => {
      const { id, name, createdAt, updatedAt } = entry;
      const own = { id, name, format: c.FORMAT_DEK, createdAt, updatedAt };
      return Object.assign(own, await c.encryptValue(session.dek, own, await readValue(entry, { dek, secret: opened.secret })));
    }));
  }
  opened.secret.fill(0);
  await commit({ put });
  toast('Import finished.');
}

// --- Startup ---

function fatal(text) {
  $('fatal-text').textContent = text;
  $('fatal').hidden = false;
}

function wireEvents() {
  onClick('create-vault', createVault);
  onClick('restore-vault', () => $('import-file').click());
  onClick('unlock', () => unlock());
  onClick('unlock-recovery', () => unlock('recovery'));
  onClick('lock', lock);
  onClick('add', () => openEditor());
  onClick('migrate', migrateQuickEntries);
  onClick('open-settings', openSettings);
  onClick('detail-show', toggleValue);
  onClick('detail-copy', copyValue);
  onClick('detail-delete', deleteEntry);
  onClick('detail-edit', async () => {
    const entry = current;
    const value = await readValue(entry);
    if (!session) return;
    $('detail').close();
    openEditor(entry, value);
  });
  onClick('generate', () => {
    const length = Math.min(64, Math.max(8, Number($('generator-length').value) || 20));
    $('editor-value').value = c.generatePassword(length, { symbols: $('generator-symbols').checked });
  });
  onClick('add-passkey', addPasskey);
  onClick('create-recovery', createRecoveryCode);
  onClick('export', exportBackup);
  onClick('import', () => $('import-file').click());

  $('search').addEventListener('input', renderList);
  $('editor-form').addEventListener('submit', (event) => {
    event.preventDefault();
    submitEditor().catch((error) => toast(errorText(error)));
  });
  $('import-file').addEventListener('change', (event) => {
    const [file] = event.target.files;
    event.target.value = '';
    if (file) importBackup(file).catch((error) => toast(errorText(error)));
  });
  for (const button of document.querySelectorAll('[data-close]')) {
    button.addEventListener('click', () => button.closest('dialog').close());
  }
  $('detail').addEventListener('close', clearDetail);
  $('editor').addEventListener('close', clearEditor);
  // 'close' fires late: by then the next question may already be open, and must stay.
  $('ask').addEventListener('close', () => { if (!$('ask').open) finishAsk(null); });

  for (const type of ['pointerdown', 'keydown', 'input']) document.addEventListener(type, touch, { passive: true });
  document.addEventListener('visibilitychange', () => { if (document.hidden && !inCeremony) lock(); });
  window.addEventListener('pagehide', lock);
}

// Not used in test mode, where cached files would hide local changes.
function startServiceWorker() {
  const workers = navigator.serviceWorker;
  if (!workers) return;
  const updating = Boolean(workers.controller);
  workers.addEventListener('controllerchange', () => {
    // Load the new version now, unless that would interrupt something.
    const busy = session || inCeremony || document.querySelector('dialog[open]');
    if (updating && !busy) location.reload();
  });
  workers.register('sw.js').catch(() => {}); // offline use is optional
}

function wireDevTools() {
  $('dev-banner').hidden = $('dev-tools').hidden = false;
  onClick('dev-samples', async () => {
    const put = await Promise.all(auth.devTools.samples.map(([name, value]) => makeEntry(name, value)));
    await commit({ put });
    toast('Sample entries loaded.');
  });
  onClick('dev-reset', async () => {
    if (!(await confirmAsk('Delete the test database?', 'The test vault and its entries will be deleted.', 'Delete', 'danger'))) return;
    db.close();
    await auth.devTools.reset();
    location.reload();
  });
}

async function start() {
  if (!globalThis.crypto?.subtle) return fatal('This browser cannot encrypt data here. Open the app over HTTPS.');
  if (!globalThis.indexedDB) return fatal('This browser cannot store data (IndexedDB is not available).');
  if (!auth.isSupported()) return fatal('This browser does not support passkeys (WebAuthn). Use Safari on iOS 18.4 or later.');
  try {
    db = await openDb(auth.DB_NAME);
    ({ meta, entries } = await loadAll(db));
  } catch {
    return fatal('Could not open the database. If you are browsing privately, try a normal window.');
  }
  navigator.storage?.persist?.().catch(() => {});
  $('unlock').textContent = `Unlock with ${auth.METHOD_NAME}`;
  $('install-hint').hidden = auth.DEV || matchMedia('(display-mode: standalone)').matches;
  wireEvents();
  if (auth.DEV) wireDevTools();
  else startServiceWorker();
  render();
}

start();
