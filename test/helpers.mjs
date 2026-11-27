import assert from 'node:assert/strict';

export function matchOptions(extra = {}) {
  return {
    policy: 'search',
    protectSecrets: false,
    maxSteps: 500000,
    maxPathLength: 8192,
    maxComponentLength: 4096,
    maxCandidates: 8192,
    ...extra
  };
}

export function workspaceOptions(extra = {}) {
  return { policy: 'workspace', protectSecrets: false, ...extra };
}

export function assertThrowsCode(fn, code) {
  assert.throws(fn, (error) => error && error.code === code);
}

export function deterministicRandom(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state * 1103515245 + 12345) >>> 0;
    return state / 0x100000000;
  };
}
