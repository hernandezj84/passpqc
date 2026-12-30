// Layer 2: hybrid X25519 + ML-KEM-768 public-key encryption, and the backup format on top of it.
import { ml_kem768 } from './vendor/post-quantum-0.8.1/ml-kem.js';
import { x25519 as nobleX25519 } from './vendor/curves-2.5.2/ed25519.js';
import {
  FORMAT_HYBRID, aeadDecrypt, aeadEncrypt, concatBytes, encodeAad, entryAad, equalBytes,
  fromBase64Url, fromUtf8, randomBytes, toBase64Url, utf8,
} from './crypto.js';

const subtle = globalThis.crypto.subtle;

export const KEM_VERSION = 'x25519-mlkem768-v1';
const HYBRID_INFO = utf8('vault-hybrid-v1');
const SECRET_AAD = utf8('vault-hybrid-sk-v1');

// --- X25519: WebCrypto when available, otherwise noble. Both work on raw 32-byte keys. ---

const PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);
const BASE_POINT = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 9 : 0));

export async function x25519WebCrypto(secretKey, publicKey) {
  const [priv, pub] = await Promise.all([
    subtle.importKey('pkcs8', concatBytes(PKCS8_PREFIX, secretKey), { name: 'X25519' }, false, ['deriveBits']),
    subtle.importKey('raw', publicKey, { name: 'X25519' }, false, []),
  ]);
  return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
}

export const x25519Noble = async (secretKey, publicKey) =>
  nobleX25519.getSharedSecret(secretKey, publicKey);

let x25519Promise;
function x25519(secretKey, publicKey) {
  x25519Promise ??= x25519WebCrypto(randomBytes(32), BASE_POINT)
    .then(() => x25519WebCrypto, () => x25519Noble);
  return x25519Promise.then((implementation) => implementation(secretKey, publicKey));
}

async function agree(secretKey, publicKey) {
  const shared = await x25519(secretKey, publicKey);
  if (shared.every((byte) => byte === 0)) throw new Error('Invalid X25519 public key');
  return shared;
}

// --- Key pair. The secret is X25519 private key (32 bytes) || ML-KEM seed d||z (64 bytes). ---

async function publicFromSecret(secret) {
  return {
    kemVersion: KEM_VERSION,
    x_pk: await x25519(secret.subarray(0, 32), BASE_POINT),
    mlkem_pk: ml_kem768.keygen(secret.slice(32)).publicKey,
  };
}

export async function generateHybridKeys() {
  const secret = randomBytes(96);
  return { secret, publicKeys: await publicFromSecret(secret) };
}

export const sealHybridSecret = (dek, secret) => aeadEncrypt(dek, secret, SECRET_AAD);

// Also checks the plaintext public keys, so swapped keys are noticed at unlock.
export async function openHybridSecret(dek, sealed, publicKeys) {
  const secret = await aeadDecrypt(dek, sealed, SECRET_AAD);
  const expected = await publicFromSecret(secret);
  if (publicKeys.kemVersion !== KEM_VERSION ||
      !equalBytes(expected.x_pk, publicKeys.x_pk) ||
      !equalBytes(expected.mlkem_pk, publicKeys.mlkem_pk)) {
    throw new Error('Public keys do not match the vault');
  }
  return secret;
}

export async function publicKeyFingerprint({ kemVersion, x_pk, mlkem_pk }) {
  const digest = await subtle.digest('SHA-256', encodeAad(kemVersion, x_pk, mlkem_pk));
  return Array.from(new Uint8Array(digest).subarray(0, 16), (b) => b.toString(16).padStart(2, '0'))
    .join('').toUpperCase().match(/.{4}/g).join(' ');
}

// --- Hybrid KEM + AES-GCM ---

async function hmac(key, data) {
  const hmacKey = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', hmacKey, data));
}

// HKDF-SHA-256 (RFC 5869) with an empty salt and 32 bytes of output, i.e. a single expand block.
// Built on HMAC because our info is 1167 bytes and some WebCrypto HKDFs cap info at 1024.
export async function hkdf32(ikm, info) {
  const prk = await hmac(new Uint8Array(32), ikm);
  const okm = await hmac(prk, concatBytes(info, Uint8Array.of(1)));
  prk.fill(0);
  return okm;
}

async function hybridKey(ssMlkem, ssX, ctMlkem, ephPk, vaultPk) {
  const ikm = concatBytes(ssMlkem, ssX);
  const raw = await hkdf32(ikm, concatBytes(HYBRID_INFO, ctMlkem, ephPk, vaultPk));
  const key = await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  ikm.fill(0);
  raw.fill(0);
  return key;
}

export async function hybridSeal({ kemVersion, x_pk, mlkem_pk }, plaintext, aad) {
  if (kemVersion !== KEM_VERSION) throw new Error('Unsupported KEM version');
  const ephSecret = randomBytes(32);
  const eph_x_pk = await x25519(ephSecret, BASE_POINT);
  const ssX = await agree(ephSecret, x_pk);
  const { cipherText: ct_mlkem, sharedSecret } = ml_kem768.encapsulate(mlkem_pk);
  const key = await hybridKey(sharedSecret, ssX, ct_mlkem, eph_x_pk, x_pk);
  for (const buffer of [ephSecret, ssX, sharedSecret]) buffer.fill(0);
  return { kemFields: { kemVersion, eph_x_pk, ct_mlkem }, ...(await aeadEncrypt(key, plaintext, aad)) };
}

export async function hybridOpen(secret, { kemFields, iv, ciphertext }, aad) {
  if (kemFields?.kemVersion !== KEM_VERSION) throw new Error('Unsupported KEM version');
  const { eph_x_pk, ct_mlkem } = kemFields;
  const xSecret = secret.slice(0, 32);
  const { secretKey } = ml_kem768.keygen(secret.slice(32));
  const ssX = await agree(xSecret, eph_x_pk);
  const ssMlkem = ml_kem768.decapsulate(ct_mlkem, secretKey);
  const key = await hybridKey(ssMlkem, ssX, ct_mlkem, eph_x_pk, await x25519(xSecret, BASE_POINT));
  for (const buffer of [xSecret, secretKey, ssX, ssMlkem]) buffer.fill(0);
  return aeadDecrypt(key, { iv, ciphertext }, aad);
}

// --- Quick-add entries ---

export const encryptQuickValue = (publicKeys, { id, name }, value) =>
  hybridSeal(publicKeys, utf8(value), entryAad(id, name, FORMAT_HYBRID));

export const decryptQuickValue = async (secret, entry) =>
  fromUtf8(await hybridOpen(secret, entry, entryAad(entry.id, entry.name, FORMAT_HYBRID)));

// --- Backups: unlock methods stay outside, entries (names included) go in a hybrid envelope ---

const BACKUP_TYPE = 'vault-backup';
const BACKUP_VERSION = 1;

const packBytes = (_, value) =>
  value instanceof Uint8Array ? { $bytes: toBase64Url(value) } : value;
const unpackBytes = (_, value) =>
  value && typeof value === 'object' && typeof value.$bytes === 'string'
    ? fromBase64Url(value.$bytes) : value;

const backupAad = ({ vaultId, exportedAt }) =>
  encodeAad(BACKUP_TYPE, String(BACKUP_VERSION), vaultId, String(exportedAt));

export async function buildBackup({ vaultId, passkeys, recovery, hybridPublic, hybridSecret }, entries) {
  const header = { vaultId, exportedAt: Date.now() };
  const envelope = await hybridSeal(
    hybridPublic, utf8(JSON.stringify(entries, packBytes)), backupAad(header),
  );
  return JSON.stringify({
    type: BACKUP_TYPE, version: BACKUP_VERSION, ...header,
    passkeys, recovery: recovery ?? null, hybridPublic, hybridSecret, envelope,
  }, packBytes, 1);
}

export function parseBackup(text) {
  const backup = JSON.parse(text, unpackBytes);
  if (backup?.type !== BACKUP_TYPE) throw new Error('Not a vault backup');
  if (backup.version !== BACKUP_VERSION) throw new Error('Unsupported backup version');
  if (typeof backup.vaultId !== 'string' || !Number.isFinite(backup.exportedAt) ||
      !Array.isArray(backup.passkeys) || !backup.hybridPublic || !backup.hybridSecret || !backup.envelope) {
    throw new Error('Damaged backup');
  }
  return backup;
}

// dek: the backup's own DEK, from one of its unlock methods. Returns its entries and private keys.
export async function openBackup(backup, dek) {
  const secret = await openHybridSecret(dek, backup.hybridSecret, backup.hybridPublic);
  const payload = await hybridOpen(secret, backup.envelope, backupAad(backup));
  const entries = JSON.parse(fromUtf8(payload), unpackBytes);
  const valid = Array.isArray(entries) && entries.every((entry) =>
    typeof entry?.id === 'string' && typeof entry.name === 'string' &&
    Number.isFinite(entry.updatedAt) && entry.iv instanceof Uint8Array &&
    entry.ciphertext instanceof Uint8Array);
  if (!valid) throw new Error('Damaged backup');
  return { entries, secret };
}
