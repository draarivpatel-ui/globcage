import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditGlob,
  compileGlob,
  escapeGlob,
  isPathWithinRoot,
  matchGlob
} from '../src/index.mjs';
import { assertThrowsCode, matchOptions, workspaceOptions } from './helpers.mjs';

const postBraceSmuggling = [
  '{.,..}/secret',
  '{a,..}/../etc/passwd',
  '{.env,safe.txt}',
  '{/etc,src}/passwd',
  '{C:,src}/Windows',
  '{~,src}/secret',
  '{..\\safe,src}/x',
  '{%2e%2e,safe}/x'
];

for (const pattern of postBraceSmuggling) {
  test('post-expansion smuggling is audited and rejected ' + JSON.stringify(pattern), () => {
    const report = auditGlob(pattern, { policy: 'workspace' });
    assert.equal(report.safe, false, pattern);
    assert.equal(report.findings.length > 0, true, pattern);
    assert.throws(() => compileGlob(pattern, { policy: 'workspace' }), (error) => error && typeof error.code === 'string' && error.code.startsWith('GLOBCAGE_'));
  });
}

const obfuscatedSecretPatterns = [
  'x/*.p[e]m',
  'x/*.k[e]y',
  'x/*.p1[2]',
  'x/*.p[f]x',
  's[e]crets/prod.txt',
  'x/*.e[n]v.local',
  'x/id_rs[a]'
];

for (const pattern of obfuscatedSecretPatterns) {
  test('obfuscated secret wildcard rejected ' + pattern, () => {
    const report = auditGlob(pattern, { policy: 'workspace' });
    assert.equal(report.findings.some((finding) => finding.code === 'GLOBCAGE_SECRET_FILE'), true, pattern);
    assertThrowsCode(() => compileGlob(pattern, { policy: 'workspace' }), 'GLOBCAGE_SECRET_FILE');
  });
}

test('ordinary wildcard suffixes remain usable', () => {
  assert.equal(matchGlob('*.js', 'src.js', workspaceOptions()), true);
  assert.equal(matchGlob('src/*.js', 'src/index.js', workspaceOptions()), true);
  assert.equal(matchGlob('*.*', 'a.b', matchOptions()), true);
});

const semanticTraversalPatterns = ['\\.\\./x', '.?/x', '@(..|aa)/x', '[.][.]/x'];
for (const pattern of semanticTraversalPatterns) {
  test('semantic traversal pattern rejected ' + JSON.stringify(pattern), () => {
    assertThrowsCode(() => compileGlob(pattern, workspaceOptions()), 'GLOBCAGE_TRAVERSAL');
  });
}

test('leading dot is not matched by wildcards when dot is false', () => {
  for (const [pattern, candidate] of [
    ['?secret', '.secret'],
    ['?idden', '.hidden'],
    ['??????', '.secret'],
    ['[.]env', '.env'],
    ['*.env', '.env']
  ]) {
    assert.equal(matchGlob(pattern, candidate, matchOptions()), false, pattern + ' vs ' + candidate);
  }
});

test('dot wildcard matching is explicit when dot is true', () => {
  assert.equal(matchGlob('?secret', '.secret', matchOptions({ dot: true })), true);
});

test('UTF-8 bytes count against pattern path and component budgets', () => {
  assertThrowsCode(() => compileGlob('é'.repeat(257), { policy: 'strict', protectSecrets: false }), 'GLOBCAGE_INPUT_TOO_LONG');
  assertThrowsCode(() => matchGlob('*', 'é'.repeat(6), matchOptions({ maxPathLength: 10 })), 'GLOBCAGE_PATH_TOO_LONG');
  assertThrowsCode(() => escapeGlob('é'.repeat(6), workspaceOptions({ maxComponentLength: 10 })), 'GLOBCAGE_COMPONENT_TOO_LONG');
});

test('multi-round encoded traversal is decoded to a fixpoint', () => {
  const report = auditGlob('%25252e%25252e/x', { policy: 'workspace' });
  assert.equal(report.findings.some((finding) => finding.code === 'GLOBCAGE_ENCODED_TRAVERSAL' || finding.code === 'GLOBCAGE_TRAVERSAL'), true);
});

test('encoded controls are rejected after repeated decoding', () => {
  const report = auditGlob('a%252507b', { policy: 'workspace' });
  assert.equal(report.findings.some((finding) => finding.code === 'GLOBCAGE_CONTROL_CHARACTER'), true);
});

test('Windows trailing parent forms and drive-relative paths are not contained', () => {
  for (const candidate of ['sub/.. /outside', 'sub/.../outside', 'C:relative', 'C:../outside']) {
    assert.equal(isPathWithinRoot('/srv/root', candidate, { policy: 'workspace', realpath: false }), false, candidate);
  }
});

test('encoded separators cannot smuggle absolute or deeper path structure into containment', () => {
  for (const candidate of ['%2foutside%a', 'a%2fb', 'a%5cb']) {
    assert.equal(isPathWithinRoot('/srv/root', candidate, { policy: 'workspace', realpath: false }), false, candidate);
  }
});

test('crafted or cloned compiled matcher objects are rejected fail closed', () => {
  const compiled = compileGlob('x', workspaceOptions());
  const clone = JSON.parse(JSON.stringify(compiled));
  assertThrowsCode(() => matchGlob(clone, 'x', workspaceOptions()), 'GLOBCAGE_INPUT_TYPE');
  assertThrowsCode(() => matchGlob({ kind: 'globcage-compiled-glob', alternatives: [] }, 'x', workspaceOptions()), 'GLOBCAGE_INPUT_TYPE');
});

test('candidate traversal is rejected before matching', () => {
  for (const candidate of ['..', 'a/../x', '%2e%2e/x', 'sub/.. /x']) {
    assertThrowsCode(() => matchGlob('*', candidate, matchOptions({ dot: true })), 'GLOBCAGE_TRAVERSAL');
  }
});

test('escapeGlob escapes tilde and rejects bidi controls', () => {
  const literal = '~root*';
  const escaped = escapeGlob(literal, workspaceOptions());
  assert.equal(matchGlob(escaped, literal, workspaceOptions()), true);
  assert.equal(matchGlob(escaped, 'xroot*', workspaceOptions()), false);
  assertThrowsCode(() => escapeGlob('a\u202eb', workspaceOptions()), 'GLOBCAGE_BIDI_CONTROL');
});
