import assert from 'node:assert/strict';
import test from 'node:test';
import { mergeEntries } from '../db.js';

test('import merges by id and keeps the newest', () => {
  const current = [{ id: 'a', updatedAt: 5 }, { id: 'b', updatedAt: 5 }, { id: 'c', updatedAt: 5 }];
  const incoming = [{ id: 'a', updatedAt: 9 }, { id: 'b', updatedAt: 1 }, { id: 'c', updatedAt: 5 }, { id: 'd', updatedAt: 1 }];
  const { added, updated, unchanged } = mergeEntries(current, incoming);
  assert.deepEqual(added.map((e) => e.id), ['d']);
  assert.deepEqual(updated.map((e) => e.id), ['a']);
  assert.equal(unchanged, 2);
});
