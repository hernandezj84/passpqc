// UI and session handling. User-facing text is Spanish. User data only ever goes in via textContent.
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
let prepared = null; // value waiting for a second "Copiar" tap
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
    return 'Este dispositivo no admite la extensión PRF de las llaves de acceso. Hace falta iOS 18.4 o posterior.';
  }
  if (['NotAllowedError', 'AbortError'].includes(error?.name)) return 'Operación cancelada.';
  if (error?.name === 'OperationError') return 'No se pudo descifrar: la clave no es correcta o los datos están dañados.';
  if (error?.name === 'QuotaExceededError') return 'No queda espacio para guardar los datos.';
  const known = {
    'Invalid recovery code': 'El código de recuperación no es válido.',
    'Not a vault backup': 'El archivo no es una copia de seguridad de Vault.',
    'Unsupported backup version': 'La copia es de una versión no compatible.',
    'Damaged backup': 'La copia de seguridad está dañada.',
    'Public keys do not match the vault': 'Las claves públicas guardadas han sido alteradas. No se ha desbloqueado.',
  };
  if (error instanceof SyntaxError) return known['Not a vault backup'];
  return known[error?.message] ?? 'Algo ha fallado. Inténtalo de nuevo.';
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
  ask({ title, text, buttons: [[label, true, className], ['Cancelar', null]] });

const cancelled = () => new DOMException('Cancelled', 'NotAllowedError');

async function askRecoveryCode() {
  const code = await ask({
    title: 'Código de recuperación', text: 'Escribe los 7 grupos de 4 caracteres.', input: true,
    buttons: [['Continuar', 'input', 'primary'], ['Cancelar', null]],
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
  $('add').textContent = unlocked ? 'Añadir' : 'Añadir sin desbloquear';

  const pending = entries.filter((entry) => entry.format === c.FORMAT_HYBRID).length;
  $('migrate-banner').hidden = !unlocked || !pending;
  $('migrate-text').textContent = pending === 1
    ? 'Hay 1 entrada añadida sin desbloquear.' : `Hay ${pending} entradas añadidas sin desbloquear.`;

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
    .sort((a, b) => a.name.localeCompare(b.name, 'es'));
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
  $('empty').textContent = entries.length ? 'Sin resultados.' : 'Todavía no hay entradas.';
}

// --- Detail dialog ---

function hideValue() {
  clearTimeout(revealTimer);
  $('detail-value').textContent = HIDDEN_VALUE;
  $('detail-show').textContent = 'Mostrar';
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
  $('detail-show').textContent = 'Ocultar';
  revealTimer = setTimeout(hideValue, REVEAL_MS);
}

async function copyValue() {
  const entry = current;
  const value = prepared ?? await readValue(entry);
  if (!session || current !== entry) return;
  try {
    await navigator.clipboard.writeText(value);
    prepared = null;
    toast('Copiado. Otras apps pueden leer el portapapeles.');
  } catch {
    // Safari may reject the copy if decrypting outlived the tap. The next tap copies at once.
    prepared = value;
    toast('Toca «Copiar» otra vez.');
  }
}

async function deleteEntry() {
  const { id, name } = current;
  if (!(await confirmAsk('¿Eliminar esta entrada?', `«${name}» se borrará de este dispositivo.`, 'Eliminar', 'danger'))) return;
  await commit({ remove: [id] });
  $('detail').close();
  toast('Entrada eliminada.');
}

// --- Editor dialog ---

function clearEditor() {
  $('editor-form').reset();
  editing = null;
}

function openEditor(entry = null, value = '') {
  clearEditor();
  editing = entry;
  $('editor-title').textContent = entry ? 'Editar entrada' : 'Nueva entrada';
  $('editor-hint').hidden = Boolean(session);
  $('editor-name').value = entry?.name ?? '';
  $('editor-value').value = value;
  $('editor').showModal();
}

async function submitEditor() {
  const name = $('editor-name').value.trim();
  if (!name) return toast('Escribe un nombre.');
  await commit({ put: [await makeEntry(name, $('editor-value').value, editing)] });
  $('editor').close();
  toast('Guardado.');
}

async function migrateQuickEntries() {
  const put = [];
  for (const entry of entries.filter(({ format }) => format === c.FORMAT_HYBRID)) {
    const { id, name, createdAt, updatedAt } = entry;
    const migrated = { id, name, format: c.FORMAT_DEK, createdAt, updatedAt };
    put.push(Object.assign(migrated, await c.encryptValue(session.dek, migrated, await readValue(entry))));
  }
  await commit({ put });
  toast('Entradas convertidas.');
}

// --- Setup, passkeys and recovery code ---

const askContinue = () => confirmAsk('Llave creada', 'Confirma una vez más para terminar.', 'Continuar');

async function newPasskeyRecord(dek, label) {
  const passkey = await ceremony(() => auth.register(label, askContinue));
  const record = await c.createPasskeyRecord(dek, { ...passkey, label });
  passkey.prfOutput.fill(0);
  return record;
}

async function createVault() {
  const setupDek = await c.generateDek();
  const { secret, publicKeys } = await pqc.generateHybridKeys();
  const passkey = await ceremony(() => auth.register('Principal', askContinue));
  const record = await c.createPasskeyRecord(setupDek, { ...passkey, label: 'Principal' });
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
    title: 'Crea un código de recuperación',
    text: 'Es la única forma de abrir tus datos o tus copias si pierdes la llave de acceso. Muy recomendable.',
    buttons: [['Crear código', true, 'primary'], ['Ahora no', null]],
  });
  if (wanted) await showNewRecoveryCode(setupDek);
}

async function showNewRecoveryCode(dek) {
  const { code, record } = await c.createRecovery(dek);
  const confirmed = await ask({
    title: 'Escribe este código en papel',
    text: 'No se volverá a mostrar. Guárdalo separado de tus copias de seguridad: quien tenga las dos cosas puede leerlo todo.',
    code, buttons: [['Ya lo he escrito', true, 'primary'], ['Cancelar', null]],
  });
  // Saved only after confirmation, so a cancelled replacement keeps the old code working.
  if (!confirmed) return toast('Código descartado.');
  await commit({ meta: { recovery: record } });
  renderSettings();
  toast('Código de recuperación activado.');
}

async function createRecoveryCode() {
  if (meta.recovery && !(await confirmAsk('¿Cambiar el código?',
    'El anterior dejará de abrir esta bóveda, pero seguirá abriendo las copias antiguas. Exporta una copia nueva después.', 'Cambiar'))) return;
  await showNewRecoveryCode(await extractableDek());
}

async function addPasskey() {
  const label = (await ask({
    title: 'Nombre de la llave', input: `Llave ${meta.passkeys.length + 1}`,
    buttons: [['Continuar', 'input', 'primary'], ['Cancelar', null]],
  }))?.trim();
  if (!label) return;
  const dek = await extractableDek();
  const record = await newPasskeyRecord(dek, label);
  await commit({ meta: { passkeys: [...meta.passkeys, record] } });
  renderSettings();
  toast('Llave añadida.');
}

async function removePasskey(record) {
  if (meta.passkeys.length === 1 && !meta.recovery) {
    return toast('Es tu único modo de desbloqueo. Añade otra llave o un código de recuperación antes.');
  }
  if (!(await confirmAsk('¿Quitar esta llave?', `«${record.label}» ya no abrirá esta bóveda, pero sí las copias antiguas.`, 'Quitar', 'danger'))) return;
  await commit({
    meta: { passkeys: meta.passkeys.filter((other) => !c.equalBytes(other.credentialId, record.credentialId)) },
  });
  renderSettings();
}

function renderSettings() {
  $('passkeys').replaceChildren(...meta.passkeys.map((record) => {
    const label = document.createElement('span');
    label.textContent = `${record.label} · ${new Date(record.createdAt).toLocaleDateString('es')}`;
    const button = document.createElement('button');
    button.textContent = 'Quitar';
    button.className = 'danger';
    button.addEventListener('click', () => removePasskey(record).catch((error) => toast(errorText(error))));
    const item = document.createElement('li');
    item.append(label, button);
    return item;
  }));
  $('recovery-status').textContent = meta.recovery
    ? `Activo desde el ${new Date(meta.recovery.createdAt).toLocaleDateString('es')}.` : 'No hay código de recuperación.';
  $('create-recovery').textContent = meta.recovery ? 'Cambiar el código' : 'Crear código';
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
  toast('Copia exportada.');
}

async function importBackup(file) {
  const backup = pqc.parseBackup(await file.text());
  const sameVault = meta.vault?.vaultId === backup.vaultId;
  const when = new Date(backup.exportedAt).toLocaleString('es');

  let dek;
  let method = 'passkey';
  if (sameVault) {
    if (!(await confirmAsk('Importar copia', `Copia de esta bóveda, del ${when}.`, 'Continuar'))) return;
    await requireSession();
    dek = session.dek;
  } else {
    const buttons = [];
    if (backup.passkeys.length) buttons.push([`Abrir con ${auth.METHOD_NAME}`, 'passkey', 'primary']);
    if (backup.recovery) buttons.push(['Usar su código de recuperación', 'recovery']);
    method = await ask({
      title: meta.vault ? 'Copia de otra bóveda' : 'Restaurar copia',
      text: `Copia del ${when}. ¿Cómo quieres abrirla?`, buttons: [...buttons, ['Cancelar', null]],
    });
    if (!method) return;
    dek = await openDek(backup, method);
  }
  const opened = await pqc.openBackup(backup, dek);

  if (!meta.vault) {
    const { passkeys, recovery, hybridPublic, hybridSecret, exportedAt } = backup;
    if (!(await confirmAsk('Restaurar copia', `Entradas: ${opened.entries.length}.`, 'Restaurar'))) return;
    await commit({
      meta: {
        vault: { vaultId: backup.vaultId, schemaVersion: 1, createdAt: Date.now() },
        passkeys, ...(recovery && { recovery }), hybridPublic, hybridSecret, lastBackupAt: exportedAt,
      },
      put: opened.entries,
    });
    startSession(dek, opened.secret, method);
    return toast('Copia restaurada.');
  }

  // Safari wants a new tap before a second passkey prompt.
  if (!session && !(await confirmAsk('Desbloquea tu bóveda', 'La copia está abierta. Ahora desbloquea esta bóveda para importarla.', 'Continuar'))) return;
  await requireSession();
  const { added, updated, unchanged } = mergeEntries(entries, opened.entries);
  if (!(await confirmAsk('¿Importar estos cambios?',
    `Nuevas: ${added.length}. Reemplazadas por una versión más reciente: ${updated.length}. Sin cambios: ${unchanged}.`, 'Importar'))) return;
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
  toast('Importación terminada.');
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
    toast('Entradas de ejemplo cargadas.');
  });
  onClick('dev-reset', async () => {
    if (!(await confirmAsk('¿Borrar la base de pruebas?', 'Se eliminarán la bóveda y sus entradas de prueba.', 'Borrar', 'danger'))) return;
    db.close();
    await auth.devTools.reset();
    location.reload();
  });
}

async function start() {
  if (!globalThis.crypto?.subtle) return fatal('Este navegador no permite cifrar datos aquí. Abre la app con HTTPS.');
  if (!globalThis.indexedDB) return fatal('Este navegador no permite guardar datos (IndexedDB no está disponible).');
  if (!auth.isSupported()) return fatal('Este navegador no admite llaves de acceso (WebAuthn). Usa Safari en iOS 18.4 o posterior.');
  try {
    db = await openDb(auth.DB_NAME);
    ({ meta, entries } = await loadAll(db));
  } catch {
    return fatal('No se pudo abrir la base de datos. Si usas navegación privada, prueba en una ventana normal.');
  }
  navigator.storage?.persist?.().catch(() => {});
  $('unlock').textContent = `Desbloquear con ${auth.METHOD_NAME}`;
  $('install-hint').hidden = auth.DEV || matchMedia('(display-mode: standalone)').matches;
  wireEvents();
  if (auth.DEV) wireDevTools();
  else startServiceWorker();
  render();
}

start();
