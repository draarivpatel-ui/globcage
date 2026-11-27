import test from 'node:test';
import assert from 'node:assert/strict';
import { auditGlob, isSafeGlob, validateGlob } from '../src/index.mjs';
import { assertThrowsCode, workspaceOptions } from './helpers.mjs';

function codes(pattern, options = { policy: 'strict' }) {
  return auditGlob(pattern, options).findings.map((finding) => finding.code);
}

const traversalCases = [
  '../x', '..\\x', 'a/../b', 'a\\..\\b', './../x', 'x/../..', '%2e%2e/x', '%252e%252e/x', 'a/%2e%2e/b', '..%2fx', '..%5cx'
];
for (const pattern of traversalCases) {
  test('traversal audit ' + JSON.stringify(pattern), () => {
    const result = codes(pattern, { policy: 'workspace' });
    assert.equal(result.includes('GLOBCAGE_TRAVERSAL') || result.includes('GLOBCAGE_ENCODED_TRAVERSAL'), true, result.join(','));
  });
}

const absoluteCases = [
  ['/etc/**', 'GLOBCAGE_ABSOLUTE_PATH'], ['/tmp/x', 'GLOBCAGE_ABSOLUTE_PATH'],
  ['C:/x', 'GLOBCAGE_WINDOWS_DRIVE_PATH'], ['c:\\x', 'GLOBCAGE_WINDOWS_DRIVE_PATH'], ['D:relative', 'GLOBCAGE_WINDOWS_DRIVE_PATH'],
  ['//server/share/x', 'GLOBCAGE_UNC_PATH'], ['\\\\server\\share\\x', 'GLOBCAGE_UNC_PATH'],
  ['\\\\?\\c\\x', 'GLOBCAGE_DEVICE_PATH'], ['\\\\.\\pipe\\x', 'GLOBCAGE_DEVICE_PATH'],
  ['~/x', 'GLOBCAGE_TILDE_EXPANSION'], ['~root/x', 'GLOBCAGE_TILDE_EXPANSION']
];
for (const [pattern, code] of absoluteCases) {
  test('scope escape audit ' + JSON.stringify(pattern), () => assert.equal(codes(pattern, { policy: 'workspace' }).includes(code), true));
}

const secretCases = [
  '.env', '.env.local', '.git/config', '.git/**', '.ssh/id_rsa', '.ssh/**', '.aws/credentials',
  'id_rsa', 'id_ed25519', 'cert.pem', 'server.key', 'bundle.p12', 'store.pfx', 'secrets/prod.txt', '**/secrets/**', '**/*.pem', '**/*.key'
];
for (const pattern of secretCases) {
  test('secret pattern audit ' + pattern, () => assert.equal(codes(pattern, { policy: 'workspace' }).includes('GLOBCAGE_SECRET_FILE'), true, pattern));
}

test('workspace wildcard secret canary is fail closed', () => {
  const report = auditGlob('*', { policy: 'workspace' });
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.code === 'GLOBCAGE_SECRET_FILE'), true);
});

test('workspace wildcard can be used only with explicit secret relaxation', () => {
  assert.equal(auditGlob('*', { policy: 'workspace', protectSecrets: false }).safe, true);
});

for (const pattern of ['*', '**', '**/*']) {
  test('strict broad wildcard rejected ' + pattern, () => assert.equal(codes(pattern, { policy: 'strict', protectSecrets: false }).includes('GLOBCAGE_BROAD_WILDCARD'), true));
}

for (const pattern of ['.hidden', '.config/settings.json', 'x/.cache/file']) {
  test('strict dotfile rejected ' + pattern, () => assert.equal(codes(pattern, { policy: 'strict', protectSecrets: false }).includes('GLOBCAGE_DOTFILE_DENIED'), true));
  test('workspace ordinary dotfile allowed when not secret ' + pattern, () => assert.equal(auditGlob(pattern, { policy: 'workspace', protectSecrets: false }).safe, true));
}

const malformed = ['[abc', '[z-a]', '[[:nosuch:]]', 'abc\\', '@(a|b', '!(a|b'];
for (const pattern of malformed) {
  test('syntax malformed audit ' + JSON.stringify(pattern), () => {
    const report = auditGlob(pattern, workspaceOptions());
    assert.equal(report.valid, false);
    assert.equal(report.safe, false);
  });
}

test('strict extglob is policy unsafe but grammatically valid', () => {
  const report = auditGlob('@(a|b)', { policy: 'strict' });
  assert.equal(report.valid, true);
  assert.equal(report.safe, false);
  assert.equal(report.findings[0].code, 'GLOBCAGE_EXTGLOB_DISABLED');
});

for (const [name,char] of [
  ['nul','\0'], ['control','\x07'], ['escape','\x1b'], ['c1','\u0085'], ['arabic letter mark','\u061c'],
  ['left to right mark','\u200e'], ['right to left mark','\u200f'], ['line separator','\u2028'], ['paragraph separator','\u2029'], ['rlo','\u202e']
]) {
  test('hostile character rejected ' + name, () => {
    const report = auditGlob('a' + char + 'b', { policy: 'workspace' });
    assert.equal(report.safe, false);
    assert.equal(report.findings.length > 0, true);
  });
}

test('unpaired surrogate rejected', () => {
  const report = auditGlob('a\ud800b', { policy: 'workspace' });
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.code === 'GLOBCAGE_UNPAIRED_SURROGATE'), true);
});

test('paired non-BMP character is accepted', () => {
  assert.equal(auditGlob('😀.txt', { policy: 'workspace' }).safe, true);
});

test('audit report is deeply frozen and exposes metrics', () => {
  const report = auditGlob('src/**/*.{js,ts}', { policy: 'workspace' });
  assert.equal(report.safe, true);
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.metrics), true);
  assert.equal(report.metrics.globstars, 2);
  assert.equal(report.metrics.expansions, 2);
});

test('maxFindings caps findings and marks truncation', () => {
  const report = auditGlob('../.env', { policy: 'strict', maxFindings: 1 });
  assert.equal(report.findings.length, 1);
  assert.equal(report.truncated, true);
  assert.equal(report.safe, false);
});

test('maxFindings zero is fail closed rather than unlimited', () => {
  const report = auditGlob('../x', { policy: 'workspace', maxFindings: 0 });
  assert.equal(report.findings.length, 0);
  assert.equal(report.truncated, true);
  assert.equal(report.safe, false);
  assert.equal(report.stats.failClosed, true);
});

test('safe pattern with maxFindings zero remains safe because no finding was suppressed', () => {
  assert.equal(auditGlob('src/*.js', { policy: 'workspace', maxFindings: 0 }).safe, true);
});

for (const value of [null, undefined, 1, {}, []]) {
  test('non-string audit input type ' + String(value), () => {
    const report = auditGlob(value, { policy: 'workspace' });
    assert.equal(report.valid, false);
    assert.equal(report.safe, false);
  });
}

test('validateGlob returns true for a safe pattern', () => assert.equal(validateGlob('src/**/*.js', { policy: 'workspace' }), true));
test('validateGlob throws a specific traversal code', () => assertThrowsCode(() => validateGlob('../x', { policy: 'workspace' }), 'GLOBCAGE_TRAVERSAL'));
test('validateGlob throws a specific secret code', () => assertThrowsCode(() => validateGlob('.env', { policy: 'workspace' }), 'GLOBCAGE_SECRET_FILE'));
test('isSafeGlob is false for invalid options rather than throwing', () => assert.equal(isSafeGlob('x', { policy: 'missing' }), false));

for (const pattern of ['src/*.js', 'assets/images/**/*.{png,svg}', 'README.md', 'x?/[ab].txt']) {
  test('ordinary safe workspace glob ' + pattern, () => assert.equal(auditGlob(pattern, { policy: 'workspace' }).safe, true, pattern));
}
