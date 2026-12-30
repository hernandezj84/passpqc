// Writes the list of published files and a VERSION derived from their contents into sw.js.
// The app is cache-first, so without a new VERSION an installed phone would never see a change.
// tests/sw.test.js fails when sw.js is out of date.
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFile(path.join(root, file));

// Follows every reference, starting at index.html.
async function findAssets() {
  const files = ['index.html'];
  for (const file of files) {
    if (!/\.(html|js|webmanifest)$/.test(file)) continue;
    const text = await read(file).then(String);
    const references = file.endsWith('.js')
      ? [...text.matchAll(/^(?:import|export)\s[^;]*?\sfrom\s+'([^']+)'/gm)].map((match) => match[1])
      : [...text.matchAll(/(?:href|src)="([^"#]+)"|"src":\s*"([^"]+)"/g)].map((match) => match[1] ?? match[2]);
    for (const reference of references) {
      const found = path.posix.join(path.posix.dirname(file), reference);
      if (!files.includes(found)) files.push(found);
    }
  }
  return files.sort();
}

export async function buildServiceWorker() {
  const assets = await findAssets();
  const hash = createHash('sha256');
  for (const file of assets) hash.update(`${file}\0`).update(createHash('sha256').update(await read(file)).digest());
  const list = assets.map((file) => `  '${file}',\n`).join('');
  const current = String(await read('sw.js'));
  const next = current
    .replace(/^const VERSION = .*$/m, `const VERSION = '${hash.digest('hex').slice(0, 12)}';`)
    .replace(/^const ASSETS = \[[^\]]*\];$/m, `const ASSETS = [\n${list}];`);
  return { assets, current, next };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { assets, current, next } = await buildServiceWorker();
  if (next !== current) await writeFile(path.join(root, 'sw.js'), next);
  console.log(`sw.js ${next === current ? 'is up to date' : 'updated'} (${assets.length} files)`);
}
