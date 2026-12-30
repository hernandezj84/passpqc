// LOCAL TESTING ONLY. Same interface as ../authenticator.js, but a PIN stands in for Face ID.
// A PIN is far weaker than a passkey: never store real secrets in the test vault.
// Only tools/dev-server.mjs serves this in place of authenticator.js; the published app never
// loads it. The server maps it to /authenticator.js, so imports are relative to the root.
import { concatBytes, randomBytes, utf8 } from './crypto.js';

if (!['localhost', '127.0.0.1'].includes(location.hostname)) {
  throw new Error('The PIN authenticator only runs on localhost');
}

export const DEV = true;
export const DB_NAME = 'vault-test';
export const METHOD_NAME = 'PIN';

export class PrfUnavailableError extends Error {}
export const isSupported = () => true;

function askPin(title, labels = []) {
  return new Promise((resolve, reject) => {
    const dialog = document.createElement('dialog');
    const form = document.createElement('form');
    const heading = document.createElement('h2');
    heading.textContent = title;
    const select = document.createElement('select');
    select.ariaLabel = 'Llave';
    select.append(...labels.map((label, i) => new Option(label, i)));
    select.hidden = labels.length < 2;
    const input = Object.assign(document.createElement('input'), {
      id: 'dev-pin', type: 'password', inputMode: 'numeric', autocomplete: 'off',
      required: true, minLength: 4, placeholder: 'PIN (mínimo 4 dígitos)', ariaLabel: 'PIN',
    });
    const ok = Object.assign(document.createElement('button'), { textContent: 'Aceptar', className: 'primary' });
    const cancel = Object.assign(document.createElement('button'), { type: 'button', textContent: 'Cancelar' });
    let answer = null;
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      answer = { pin: input.value, index: Number(select.value || 0) };
      dialog.close();
    });
    cancel.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => {
      input.value = '';
      dialog.remove();
      if (answer) resolve(answer);
      else reject(new DOMException('Cancelled', 'NotAllowedError'));
    });
    form.append(heading, select, input, ok, cancel);
    dialog.append(form);
    document.body.append(dialog);
    dialog.showModal();
    input.focus();
  });
}

async function fakePrf(pin, { credentialId, salt }) {
  const key = await crypto.subtle.importKey('raw', utf8(pin), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', iterations: 200_000, salt: concatBytes(credentialId, salt) }, key, 256,
  ));
}

export async function register(label) {
  const { pin } = await askPin(`Elige un PIN de prueba para «${label}»`);
  const passkey = { credentialId: randomBytes(16), salt: randomBytes(32) };
  return { ...passkey, prfOutput: await fakePrf(pin, passkey) };
}

export async function unlock(passkeys) {
  const { pin, index } = await askPin('PIN de prueba', passkeys.map((passkey) => passkey.label));
  return { record: passkeys[index], prfOutput: await fakePrf(pin, passkeys[index]) };
}

// Extra settings shown only in test mode.
export const devTools = {
  samples: [
    ['Wi-Fi de casa', 'patata-caliente-42'],
    ['GitHub', 'ghp_ejemplo_no_real'],
    ['PIN del banco (falso)', '4821'],
    ['Nota larga', 'Primera línea\nSegunda línea con ñ, á y 🔑'],
  ],
  reset: () => new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(DB_NAME);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  }),
};
