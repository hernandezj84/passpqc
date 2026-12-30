import assert from 'node:assert/strict';
import test from 'node:test';
import * as c from '../crypto.js';

const flip = (bytes) => { const copy = bytes.slice(); copy[0] ^= 1; return copy; };
const mockPasskey = (label) => ({
  credentialId: c.randomBytes(16), salt: c.randomBytes(32), prfOutput: c.randomBytes(32), label,
});

test('several passkeys and the recovery code open the same DEK', async () => {
  const dek = await c.generateDek();
  const [a, b] = [mockPasskey('a'), mockPasskey('b')];
  const recA = await c.createPasskeyRecord(dek, a);
  const recB = await c.createPasskeyRecord(dek, b);
  const { code, record } = await c.createRecovery(dek);
  const entry = { id: '1', name: 'GitHub' };
  Object.assign(entry, await c.encryptValue(dek, entry, 'sécret 🔑'));
  for (const key of [
    await c.openPasskeyRecord(recA, a.prfOutput),
    await c.openPasskeyRecord(recB, b.prfOutput),
    await c.openRecovery(record, code),
  ]) {
    assert.equal(key.extractable, false);
    assert.equal(await c.decryptValue(key, entry), 'sécret 🔑');
  }
  await assert.rejects(c.openPasskeyRecord(recA, b.prfOutput));
  await assert.rejects(c.openPasskeyRecord({ ...recA, credentialId: b.credentialId }, a.prfOutput));
});

test('a changed name, id, ciphertext or IV is rejected', async () => {
  const dek = await c.generateDek();
  const entry = { id: '1', name: 'Bank' };
  Object.assign(entry, await c.encryptValue(dek, entry, 'pin'));
  for (const change of [
    { name: 'Bonk' }, { id: '2' }, { ciphertext: flip(entry.ciphertext) }, { iv: flip(entry.iv) },
  ]) await assert.rejects(c.decryptValue(dek, { ...entry, ...change }));
});

test('each write uses a fresh IV, and AAD parts cannot be shifted', async () => {
  const dek = await c.generateDek();
  const entry = { id: '1', name: 'x' };
  const [a, b] = [await c.encryptValue(dek, entry, 'v'), await c.encryptValue(dek, entry, 'v')];
  assert.notDeepEqual(a.iv, b.iv);
  assert.notDeepEqual(c.encodeAad('ab', 'c'), c.encodeAad('a', 'bc'));
});

test('recovery code round-trips, tolerates formatting and catches typos', async () => {
  const secret = c.randomBytes(16);
  const code = await c.formatRecoveryCode(secret);
  assert.match(code, /^([0-9A-Z]{4}-){6}[0-9A-Z]{4}$/);
  assert.deepEqual(await c.parseRecoveryCode(code.toLowerCase().replaceAll('-', ' ')), secret);
  await assert.rejects(c.parseRecoveryCode((code[0] === '0' ? '1' : '0') + code.slice(1)));
  await assert.rejects(c.parseRecoveryCode('nope'));
});

test('base64url and the password generator', () => {
  const bytes = c.randomBytes(50);
  assert.deepEqual(c.fromBase64Url(c.toBase64Url(bytes)), bytes);
  assert.match(c.generatePassword(32, { symbols: false }), /^[a-zA-Z0-9]{32}$/);
});
