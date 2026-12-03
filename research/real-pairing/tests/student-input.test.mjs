import assert from 'node:assert/strict';
import test from 'node:test';

import { messagePoint } from '../core.mjs';

test('statement input reports the single-line constraint', () => {
  assert.doesNotThrow(() => messagePoint('Café catalog'));
  for (const text of ['two\nlines', 'two\rlines', 'two\twords']) {
    assert.throws(() => messagePoint(text), /Use one line without line breaks, tabs or other control characters/);
  }
});
