import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'globcage.mjs');
function run(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, input, encoding: 'utf8', timeout: 10000 });
}

test('CLI version exits zero', () => {
  const result = run(['--version']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), 'globcage 1.0.0');
});
test('CLI help exits zero', () => assert.equal(run(['--help']).status, 0));
test('CLI usage failure exits two', () => assert.equal(run([]).status, 2));
test('CLI unknown option exits two', () => assert.equal(run(['--wat']).status, 2));
test('CLI safe audit exits zero', () => assert.equal(run(['audit','src/**/*.js','--policy','workspace']).status, 0));
test('CLI unsafe audit exits one', () => assert.equal(run(['audit','../x','--policy','workspace']).status, 1));
test('CLI audit JSON is parseable', () => {
  const result = run(['audit','src/**/*.js','--policy','workspace','--json']);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).safe, true);
});
test('CLI match success exits zero', () => assert.equal(run(['match','src/*.js','src/a.js','--policy','workspace']).status, 0));
test('CLI match miss exits one', () => assert.equal(run(['match','src/*.js','src/a.css','--policy','workspace']).status, 1));
test('CLI match JSON is parseable', () => assert.equal(JSON.parse(run(['match','src/*.js','src/a.js','--policy','workspace','--json']).stdout).match, true));
test('CLI expand emits bounded lines', () => {
  const result = run(['expand','x{a,b}{1..2}','--policy','workspace']);
  assert.equal(result.status, 0);
  assert.deepEqual(result.stdout.trim().split('\n'), ['xa1','xa2','xb1','xb2']);
});
test('CLI expand bomb exits one', () => assert.equal(run(['expand','{1..100000000}','--policy','strict']).status, 1));
test('CLI escape emits escaped segment', () => assert.equal(run(['escape','a*[x]']).stdout.trim(), 'a\\*\\[x\\]'));
test('CLI filter selects exact lines', () => {
  const result = run(['filter','src/*.js','--policy','workspace'], 'src/a.js\nsrc/a.txt\nnested/a.js\n');
  assert.equal(result.status, 0);
  assert.equal(result.stdout, 'src/a.js\n');
});
test('CLI filter preserves hostile whitespace as data', () => {
  const result = run(['filter','src/*.js','--policy','workspace'], ' src/a.js \nsrc/a.js\n');
  assert.equal(result.stdout, 'src/a.js\n');
});
test('CLI audit reads pattern from bounded stdin without trimming', () => {
  const result = run(['audit','-','--policy','workspace','--json'], 'src/*.js\n');
  assert.equal(JSON.parse(result.stdout).input, 'src/*.js\n');
});
test('CLI neutralizes terminal control characters in JSON output', () => {
  const result = run(['audit','-','--policy','workspace','--json'], 'a\x1bb');
  assert.equal(result.stdout.includes('\x1b'), false);
  assert.equal(result.stdout.includes('\\u001b'), true);
});
test('CLI stderr is neutralized for hostile error text', () => {
  const result = run(['audit','-','--policy','missing'], 'a\x1bb');
  assert.equal(result.stderr.includes('\x1b'), false);
});
test('CLI invalid policy fails closed', () => assert.equal(run(['audit','x','--policy','missing']).status, 1));
test('CLI filter with no matches exits one', () => assert.equal(run(['filter','src/*.js','--policy','workspace'], 'x.txt\n').status, 1));
