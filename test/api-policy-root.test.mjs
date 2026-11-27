import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  GLOBCAGE_POLICY_PRESETS,
  compileGlob,
  createPolicy,
  escapeGlob,
  filterPaths,
  getPolicy,
  isCompiledGlob,
  isPathWithinRoot,
  matchGlob,
  matchWithinRoot
} from '../src/index.mjs';
import { assertThrowsCode, matchOptions, workspaceOptions } from './helpers.mjs';

for (const name of ['strict','upload','workspace','gitignore','search']) {
  test('preset exists and is frozen ' + name, () => {
    const policy = getPolicy(name);
    assert.equal(policy.name, name);
    assert.equal(Object.isFrozen(policy), true);
    assert.equal(GLOBCAGE_POLICY_PRESETS[name], policy);
  });
}

test('createPolicy applies bounded overrides', () => {
  const policy = createPolicy('workspace', { maxSteps: 1234, dot: true });
  assert.equal(policy.maxSteps, 1234);
  assert.equal(policy.dot, true);
  assert.equal(Object.isFrozen(policy), true);
});

for (const overrides of [
  { unknownOption: true }, { maxSteps: 0 }, { maxSteps: -1 }, { maxSteps: 1.5 }, { dot: 1 }, { name: '' }
]) {
  test('invalid policy override ' + Object.keys(overrides)[0], () => assert.throws(() => createPolicy('workspace', overrides), (error) => error.code === 'GLOBCAGE_POLICY_INVALID'));
}

for (const key of ['__proto__','constructor','prototype','toString','valueOf']) {
  test('prototype pollution key rejected ' + key, () => {
    const input = Object.create(null);
    input[key] = key === '__proto__' ? {} : 'x';
    assert.throws(() => createPolicy('workspace', input), (error) => error.code === 'GLOBCAGE_POLICY_INVALID');
  });
}

const metachars = ['*','?','[',']','{','}','(',')','!','@','+','\\','#'];
for (const char of metachars) {
  test('escapeGlob round trip metacharacter ' + JSON.stringify(char), () => {
    const literal = 'pre' + char + 'post';
    const escaped = escapeGlob(literal, workspaceOptions());
    assert.equal(matchGlob(escaped, literal, workspaceOptions()), true);
    assert.equal(matchGlob(escaped, 'preXpost', workspaceOptions()), false);
  });
}

for (let index = 0; index < 20; index += 1) {
  test('escapeGlob combined round trip ' + index, () => {
    const literal = 'f' + metachars.slice(0, 1 + index % metachars.length).join('x') + index;
    assert.equal(matchGlob(escapeGlob(literal, workspaceOptions()), literal, workspaceOptions()), true);
  });
}

test('escapeGlob rejects a separated path', () => assert.throws(() => escapeGlob('a/b', workspaceOptions())));
test('escapeGlob rejects control characters', () => assert.throws(() => escapeGlob('a\x01b', workspaceOptions())));

test('compiled matcher is recognized and immutable', () => {
  const compiled = compileGlob('src/*.js', workspaceOptions());
  assert.equal(isCompiledGlob(compiled), true);
  assert.equal(Object.isFrozen(compiled), true);
  assert.equal(isCompiledGlob({ kind: 'globcage-compiled-glob' }), false);
});

test('matchGlob accepts a compiled object', () => {
  const compiled = compileGlob('src/*.js', workspaceOptions());
  assert.equal(matchGlob(compiled, 'src/a.js'), true);
});

test('filterPaths rejects non-array input', () => assertThrowsCode(() => filterPaths('x', 'x', workspaceOptions()), 'GLOBCAGE_INPUT_TYPE'));
test('filterPaths enforces candidate count cap', () => assertThrowsCode(() => filterPaths('x', ['a','b'], workspaceOptions({ maxCandidates: 1 })), 'GLOBCAGE_TOO_MANY_CANDIDATES'));
test('matchGlob rejects overlong candidate components', () => assertThrowsCode(() => matchGlob('x', 'x'.repeat(50), workspaceOptions({ maxComponentLength: 10 })), 'GLOBCAGE_COMPONENT_TOO_LONG'));
test('compileGlob rejects overlong patterns', () => assertThrowsCode(() => compileGlob('x'.repeat(50), workspaceOptions({ maxPatternLength: 10 })), 'GLOBCAGE_INPUT_TOO_LONG'));

const rootCases = [
  ['/srv/root','assets/a.js',true], ['/srv/root','/srv/root/assets/a.js',true],
  ['/srv/root','../x',false], ['/srv/root','a/../x',false], ['/srv/root','/srv/root/../x',false],
  ['/srv/root','/srv/rootx/a',false], ['/srv/root','%2e%2e/x',false],
  ['C:/root','C:/root/a.js',true], ['C:/root','C:\\root\\a.js',true], ['C:/root','C:/other/a.js',false],
  ['//server/share/root','//server/share/root/a',true], ['//server/share/root','//server/share/other/a',false]
];
for (const [root,candidate,expected] of rootCases) {
  test('lexical containment ' + root + ' ' + candidate, () => {
    assert.equal(isPathWithinRoot(root, candidate, { policy: 'workspace', realpath: false }), expected);
  });
}

test('matchWithinRoot matches root-relative form for absolute and relative candidates', () => {
  const matches = matchWithinRoot('/srv/root', 'assets/**/*.js', [
    'assets/a.js', '/srv/root/assets/nested/b.js', '/srv/root/assets/a.css', '../outside/a.js', '/srv/rootx/assets/a.js'
  ], { policy: 'workspace', realpath: false });
  assert.deepEqual([...matches], ['assets/a.js', '/srv/root/assets/nested/b.js']);
  assert.equal(Object.isFrozen(matches), true);
});

test('matchWithinRoot detects symlink escape when filesystem paths exist', () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'globcage-root-'));
  try {
    fs.mkdirSync(path.join(scratch, 'root', 'real'), { recursive: true });
    fs.mkdirSync(path.join(scratch, 'outside'), { recursive: true });
    fs.writeFileSync(path.join(scratch, 'outside', 'evil.txt'), 'x');
    fs.symlinkSync(path.join(scratch, 'outside'), path.join(scratch, 'root', 'link'));
    const root = path.join(scratch, 'root');
    assert.equal(isPathWithinRoot(root, 'link/evil.txt', workspaceOptions()), false);
    assert.equal(isPathWithinRoot(root, 'real/missing.txt', workspaceOptions()), true);
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});

for (const root of ['', 'relative/path', 'a\0b']) {
  test('invalid root rejected ' + JSON.stringify(root), () => assertThrowsCode(() => isPathWithinRoot(root, 'x', workspaceOptions()), 'GLOBCAGE_ROOT_INVALID'));
}

test('custom compiled policy is retained by compiled matcher', () => {
  const compiled = compileGlob('*', matchOptions({ dot: true }));
  assert.equal(compiled.match('.hidden'), true);
  assert.equal(matchGlob(compiled, '.hidden'), true);
});

test('path candidate backslash remains a literal filename character in matchGlob', () => {
  assert.equal(matchGlob('a\\\\b', 'a\\b', matchOptions()), true);
  assert.equal(matchGlob('a/b', 'a\\b', matchOptions()), false);
});
