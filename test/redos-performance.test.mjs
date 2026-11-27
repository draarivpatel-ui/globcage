import test from 'node:test';
import assert from 'node:assert/strict';
import { compileGlob, matchGlob } from '../src/index.mjs';
import { assertThrowsCode, matchOptions } from './helpers.mjs';

function timed(pattern, candidate, extra = {}) {
  const options = matchOptions({ maxComponentLength: 8192, maxPathLength: 8192, maxSteps: 5000000, ...extra });
  const compiled = compileGlob(pattern, options);
  compiled.match(candidate);
  const started = process.hrtime.bigint();
  const result = compiled.match(candidate);
  const elapsed = Number(process.hrtime.bigint() - started) / 1000000;
  return { result, elapsed };
}

for (const stars of [4, 8, 12, 16]) {
  for (const length of [100, 500, 1500, 3000]) {
    test('linear star bomb stars=' + stars + ' length=' + length, () => {
      const pattern = 'a' + '*a'.repeat(stars) + '*b';
      const candidate = 'a'.repeat(length);
      const { result, elapsed } = timed(pattern, candidate);
      assert.equal(result, false);
      assert.ok(elapsed < 50, 'elapsed ' + elapsed + 'ms');
    });
  }
}

for (const globstars of [2, 4, 6, 8]) {
  for (const depth of [8, 32, 96]) {
    test('globstar matrix depth=' + depth + ' globstars=' + globstars, () => {
      const pattern = 'root/' + '**/'.repeat(globstars) + 'leaf';
      const candidate = 'root/' + Array.from({ length: depth }, (_, index) => 'd' + index).join('/') + '/leaf';
      const { result, elapsed } = timed(pattern, candidate, { maxSegments: 256 });
      assert.equal(result, true);
      assert.ok(elapsed < 50, 'elapsed ' + elapsed + 'ms');
    });
  }
}

for (const length of [100, 500, 1500, 3000]) {
  test('dense character class workload length=' + length, () => {
    const pattern = '[a-z][0-9]' + '*'.repeat(8) + '[a-z]';
    const candidate = 'z9' + 'x'.repeat(length) + 'q';
    const { result, elapsed } = timed(pattern, candidate);
    assert.equal(result, true);
    assert.ok(elapsed < 50, 'elapsed ' + elapsed + 'ms');
  });
}

for (const length of [20, 80, 160, 320]) {
  test('bounded complement extglob length=' + length, () => {
    const pattern = 'x!(aaa|bbb)y';
    const candidate = 'x' + 'c'.repeat(length) + 'y';
    const { result, elapsed } = timed(pattern, candidate, { maxComponentLength: 1024 });
    assert.equal(result, true);
    assert.ok(elapsed < 50, 'elapsed ' + elapsed + 'ms');
  });
}

for (const alternation of [2, 4, 8, 12]) {
  test('positive extglob closure alternation=' + alternation, () => {
    const body = Array.from({ length: alternation }, (_, index) => 'a' + index).join('|');
    const pattern = 'x*(' + body + ')y';
    const candidate = 'x' + 'a0'.repeat(24) + 'y';
    const { result, elapsed } = timed(pattern, candidate);
    assert.equal(result, true);
    assert.ok(elapsed < 50, 'elapsed ' + elapsed + 'ms');
  });
}

test('step budget fails closed for an oversized evaluation', () => {
  assertThrowsCode(() => matchGlob('a*a*a*a*b', 'a'.repeat(1000), matchOptions({ maxSteps: 100 })), 'GLOBCAGE_STEP_LIMIT');
});

test('state budget rejects an oversized compiled pattern', () => {
  assertThrowsCode(() => compileGlob('a' + '*a'.repeat(100) + 'b', matchOptions({ maxStates: 20 })), 'GLOBCAGE_STATE_LIMIT');
});

test('globstar budget rejects excessive globstars', () => {
  assertThrowsCode(() => compileGlob('**/**/**/x', matchOptions({ maxGlobstars: 2 })), 'GLOBCAGE_GLOBSTAR_LIMIT');
});
