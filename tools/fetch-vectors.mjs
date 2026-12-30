// Downloads NIST's ML-KEM test vectors and keeps the ML-KEM-768 fields that the tests use.
import { mkdir, writeFile } from 'node:fs/promises';

const BASE = 'https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files';
const target = new URL('../tests/vectors/ml-kem-768.json', import.meta.url);

async function groups(name) {
  const response = await fetch(`${BASE}/ML-KEM-${name}-FIPS203/internalProjection.json`);
  if (!response.ok) throw new Error(`${name}: HTTP ${response.status}`);
  return (await response.json()).testGroups.filter((group) => group.parameterSet === 'ML-KEM-768');
}
const pick = (list, fields) => list.flatMap((group) => group.tests)
  .map((item) => `  ${JSON.stringify(Object.fromEntries(fields.map((field) => [field, item[field]])))}`).join(',\n');

const keyGen = await groups('keyGen');
const kem = await groups('encapDecap');
const byFunction = (name) => kem.filter((group) => group.function === name);
await mkdir(new URL('.', target), { recursive: true });
await writeFile(target, `{
"source": "NIST ACVP-Server, ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203, internalProjection.json",
"keyGen": [\n${pick(keyGen, ['d', 'z', 'ek', 'dk'])}\n],
"encapsulation": [\n${pick(byFunction('encapsulation'), ['ek', 'm', 'c', 'k'])}\n],
"decapsulation": [\n${pick(byFunction('decapsulation'), ['dk', 'c', 'k'])}\n]
}\n`);
console.log('Wrote tests/vectors/ml-kem-768.json');
