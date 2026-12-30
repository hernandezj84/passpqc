import assert from 'node:assert/strict';
import test from 'node:test';
import { buildServiceWorker } from '../tools/build-sw.mjs';

test('sw.js lists every published file and its VERSION is current (fix: make build)', async () => {
  const { assets, current, next } = await buildServiceWorker();
  for (const file of ['app.js', 'authenticator.js', 'styles.css', 'manifest.webmanifest', 'icons/icon-192.png']) {
    assert.ok(assets.includes(file), file);
  }
  assert.ok(!assets.some((file) => file.startsWith('dev/')));
  assert.equal(current, next);
});
