import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test from 'node:test';
import * as c from '../crypto.js';
import * as p from '../pqc.js';
import { ml_kem768 } from '../vendor/post-quantum-0.8.1/ml-kem.js';

const hex = (text) => Uint8Array.from(Buffer.from(text, 'hex'));
const flip = (bytes) => { const copy = bytes.slice(); copy[0] ^= 1; return copy; };

async function makeVault() {
  const dek = await c.generateDek();
  const { secret, publicKeys } = await p.generateHybridKeys();
  const recovery = await c.createRecovery(dek);
  const vault = {
    vaultId: 'test', passkeys: [], recovery: recovery.record,
    hybridPublic: publicKeys, hybridSecret: await p.sealHybridSecret(dek, secret),
  };
  return { dek, secret, vault, code: recovery.code };
}

test('X25519: RFC 7748 vectors (5.2 and 6.1) on WebCrypto and noble', async () => {
  for (const [sk, pk, shared] of [
    ['a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4',
      'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c',
      'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552'],
    ['5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
      '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
      '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'],
  ]) {
    assert.deepEqual(await p.x25519WebCrypto(hex(sk), hex(pk)), hex(shared));
    assert.deepEqual(await p.x25519Noble(hex(sk), hex(pk)), hex(shared));
  }
});

test('hkdf32 equals WebCrypto HKDF', async () => {
  for (const infoLength of [0, 15, 1024]) {
    const [ikm, info] = [c.randomBytes(64), c.randomBytes(infoLength)];
    const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const expected = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info }, key, 256);
    assert.deepEqual(await p.hkdf32(ikm, info), new Uint8Array(expected));
  }
});

test('quick add: round-trip, tampering, wrong vault, migration', async () => {
  const { dek, secret, vault } = await makeVault();
  const entry = { id: '1', name: 'Wi-Fi', format: c.FORMAT_HYBRID };
  Object.assign(entry, await p.encryptQuickValue(vault.hybridPublic, entry, 'clave'));
  assert.equal(await p.decryptQuickValue(secret, entry), 'clave');

  const { kemFields } = entry;
  for (const change of [
    { name: 'WiFi' }, { iv: flip(entry.iv) }, { ciphertext: flip(entry.ciphertext) },
    { kemFields: { ...kemFields, ct_mlkem: flip(kemFields.ct_mlkem) } },
    { kemFields: { ...kemFields, eph_x_pk: flip(kemFields.eph_x_pk) } },
    { kemFields: { ...kemFields, kemVersion: 'other' } },
  ]) await assert.rejects(p.decryptQuickValue(secret, { ...entry, ...change }));
  await assert.rejects(p.decryptQuickValue((await makeVault()).secret, entry));

  const migrated = { id: entry.id, name: entry.name, format: c.FORMAT_DEK };
  Object.assign(migrated, await c.encryptValue(dek, migrated, await p.decryptQuickValue(secret, entry)));
  assert.equal(await c.decryptValue(dek, migrated), 'clave');
});

test('swapped public keys are detected at unlock', async () => {
  const [a, b] = [await makeVault(), await makeVault()];
  await assert.rejects(p.openHybridSecret(a.dek, a.vault.hybridSecret, b.vault.hybridPublic));
});

test('backup hides names and opens with the recovery code', async () => {
  const { dek, vault, code } = await makeVault();
  const entry = { id: '1', name: 'Banco Secreto', format: c.FORMAT_DEK, createdAt: 1, updatedAt: 1 };
  Object.assign(entry, await c.encryptValue(dek, entry, '1234'));
  const text = await p.buildBackup(vault, [entry]);
  assert.ok(!text.includes('Banco Secreto'));

  const backup = p.parseBackup(text);
  const backupDek = await c.openRecovery(backup.recovery, code);
  const { entries } = await p.openBackup(backup, backupDek);
  assert.deepEqual(entries, [entry]);
  assert.equal(await c.decryptValue(backupDek, entries[0]), '1234');
  await assert.rejects(p.openBackup({ ...backup, vaultId: 'other' }, backupDek));
  assert.throws(() => p.parseBackup('{}'));
});

const vectorFile = new URL('./vectors/ml-kem-768.json', import.meta.url);
test('ML-KEM-768 NIST ACVP known answers',
  { skip: existsSync(vectorFile) ? false : 'NIST vectors have not been added yet' }, () => {
    const { keyGen, encapsulation, decapsulation } = JSON.parse(readFileSync(vectorFile, 'utf8'));
    assert.ok(keyGen.length && encapsulation.length && decapsulation.length);
    for (const v of keyGen) {
      const keys = ml_kem768.keygen(hex(v.d + v.z));
      assert.deepEqual(keys.publicKey, hex(v.ek));
      assert.deepEqual(keys.secretKey, hex(v.dk));
    }
    for (const v of encapsulation) {
      const out = ml_kem768.encapsulate(hex(v.ek), hex(v.m));
      assert.deepEqual(out.cipherText, hex(v.c));
      assert.deepEqual(out.sharedSecret, hex(v.k));
    }
    for (const v of decapsulation) assert.deepEqual(ml_kem768.decapsulate(hex(v.c), hex(v.dk)), hex(v.k));
  });
