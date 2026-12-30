// Layer 1: pure symmetric crypto built only on WebCrypto. No DOM, no storage, no logging.

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export const FORMAT_DEK = 'dek-v1';
export const FORMAT_HYBRID = 'hybrid-v1';
export const INFO_PASSKEY_KEK = 'vault-kek-v1';
export const INFO_RECOVERY_KEK = 'vault-recovery-kek-v1';
export const RECOVERY_METHOD_ID = 'recovery';

// --- Bytes ---

export const utf8 = (text) => encoder.encode(text);
export const fromUtf8 = (bytes) => decoder.decode(bytes);
export const randomBytes = (length) => crypto.getRandomValues(new Uint8Array(length));

export function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function toBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

export function fromBase64Url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('Invalid base64url');
  const binary = atob(text.replaceAll('-', '+').replaceAll('_', '/'));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

// Every part is preceded by its 32-bit length, so ("ab", "c") and ("a", "bc") differ.
export function encodeAad(...parts) {
  const chunks = [];
  for (const part of parts) {
    const bytes = typeof part === 'string' ? utf8(part) : part;
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, bytes.length);
    chunks.push(length, bytes);
  }
  return concatBytes(...chunks);
}

// --- AES-GCM ---

export async function aeadEncrypt(key, plaintext, aad) {
  const iv = randomBytes(12);
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext);
  return { iv, ciphertext: new Uint8Array(ciphertext) };
}

export async function aeadDecrypt(key, { iv, ciphertext }, aad) {
  return new Uint8Array(
    await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ciphertext),
  );
}

// --- KEK and DEK ---

// secret: a WebAuthn PRF output (32 bytes) or the recovery code bytes (16 bytes).
export async function deriveKek(secret, info) {
  const ikm = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(info) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey'],
  );
}

// Extractable only so that it can be wrapped. Use unwrapDek() to get the working key.
export const generateDek = () =>
  subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

const wrapAad = (methodId) => encodeAad('vault-dek-wrap-v1', methodId);

// methodId: the credential id bytes of a passkey, or RECOVERY_METHOD_ID.
export async function wrapDek(extractableDek, kek, methodId) {
  const iv = randomBytes(12);
  const wrapped = await subtle.wrapKey('raw', extractableDek, kek, {
    name: 'AES-GCM', iv, additionalData: wrapAad(methodId),
  });
  return { wrappedDEK: new Uint8Array(wrapped), iv };
}

export function unwrapDek({ wrappedDEK, iv }, kek, methodId, { extractable = false } = {}) {
  return subtle.unwrapKey(
    'raw', wrappedDEK, kek,
    { name: 'AES-GCM', iv, additionalData: wrapAad(methodId) },
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt'],
  );
}

// --- Entry values ---

export const entryAad = (id, name, format) => encodeAad(id, name, format);

export const encryptValue = (dek, { id, name }, value) =>
  aeadEncrypt(dek, utf8(value), entryAad(id, name, FORMAT_DEK));

export const decryptValue = async (dek, entry) =>
  fromUtf8(await aeadDecrypt(dek, entry, entryAad(entry.id, entry.name, FORMAT_DEK)));

// --- Recovery code: 128 random bits + 12-bit checksum = 28 Crockford base32 characters ---

const BASE32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

async function recoveryChecksum(secret) {
  const digest = new Uint8Array(
    await subtle.digest('SHA-256', concatBytes(utf8('vault-recovery-checksum-v1'), secret)),
  );
  return (BigInt(digest[0]) << 4n) | BigInt(digest[1] >> 4);
}

export async function formatRecoveryCode(secret) {
  let bits = 0n;
  for (const byte of secret) bits = (bits << 8n) | BigInt(byte);
  bits = (bits << 12n) | (await recoveryChecksum(secret));
  let text = '';
  for (let i = 27; i >= 0; i--) text += BASE32[Number((bits >> BigInt(i * 5)) & 31n)];
  return text.match(/.{4}/g).join('-');
}

// Throws on typos, before any key is derived.
export async function parseRecoveryCode(text) {
  const clean = text.toUpperCase().replace(/[\s-]/g, '').replaceAll('O', '0').replace(/[IL]/g, '1');
  if (clean.length !== 28) throw new Error('Invalid recovery code');
  let bits = 0n;
  for (const char of clean) {
    const digit = BASE32.indexOf(char);
    if (digit < 0) throw new Error('Invalid recovery code');
    bits = (bits << 5n) | BigInt(digit);
  }
  const secret = new Uint8Array(16);
  let value = bits >> 12n;
  for (let i = 15; i >= 0; i--) {
    secret[i] = Number(value & 255n);
    value >>= 8n;
  }
  if ((bits & 0xfffn) !== (await recoveryChecksum(secret))) throw new Error('Invalid recovery code');
  return secret;
}

// --- Unlock-method records ---

export async function createPasskeyRecord(extractableDek, { credentialId, salt, prfOutput, label }) {
  const kek = await deriveKek(prfOutput, INFO_PASSKEY_KEK);
  const wrapped = await wrapDek(extractableDek, kek, credentialId);
  return { credentialId, salt, ...wrapped, label, createdAt: Date.now() };
}

export async function openPasskeyRecord(record, prfOutput, options) {
  const kek = await deriveKek(prfOutput, INFO_PASSKEY_KEK);
  return unwrapDek(record, kek, record.credentialId, options);
}

export async function createRecovery(extractableDek) {
  const secret = randomBytes(16);
  const kek = await deriveKek(secret, INFO_RECOVERY_KEK);
  const wrapped = await wrapDek(extractableDek, kek, RECOVERY_METHOD_ID);
  const code = await formatRecoveryCode(secret);
  secret.fill(0);
  return { code, record: { ...wrapped, createdAt: Date.now() } };
}

export async function openRecovery(record, code, options) {
  const secret = await parseRecoveryCode(code);
  const kek = await deriveKek(secret, INFO_RECOVERY_KEK);
  secret.fill(0);
  return unwrapDek(record, kek, RECOVERY_METHOD_ID, options);
}

// --- Password generator (rejection sampling, so there is no modulo bias) ---

export function generatePassword(length = 20, { symbols = true } = {}) {
  const alphabet =
    'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789' + (symbols ? '!#$%&*+-=?@_' : '');
  const limit = 256 - (256 % alphabet.length);
  let out = '';
  while (out.length < length) {
    for (const byte of randomBytes(length)) {
      if (byte < limit && out.length < length) out += alphabet[byte % alphabet.length];
    }
  }
  return out;
}
