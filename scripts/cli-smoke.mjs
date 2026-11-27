import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'globcage.mjs');

function run(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, input, encoding: 'utf8', timeout: 10000 });
}

assert.equal(run(['--version']).stdout.trim(), 'globcage 1.0.0');
assert.equal(run(['audit', 'src/**/*.js', '--policy', 'workspace', '--json']).status, 0);
assert.equal(run(['audit', '../secret.pem', '--policy', 'strict']).status, 1);
assert.equal(run(['match', 'src/**/*.js', 'src/index.js', '--policy', 'workspace']).status, 0);
assert.equal(run(['match', 'src/**/*.js', 'assets/logo.svg', '--policy', 'workspace']).status, 1);
assert.equal(run(['expand', 'x{a,b}{1..2}', '--policy', 'workspace']).stdout.trim().split('\n').length, 4);
assert.equal(run(['escape', 'a*[x]']).stdout.trim(), 'a\\*\\[x\\]');
const filtered = run(['filter', 'src/*.js', '--policy', 'workspace'], 'src/a.js\nsrc/b.txt\nnested/c.js\n');
assert.equal(filtered.status, 0);
assert.equal(filtered.stdout.trim(), 'src/a.js');
assert.equal(run([]).status, 2);
const hostile = run(['escape', 'x'], `a${String.fromCharCode(27)}b`);
assert.equal(hostile.stdout.includes(String.fromCharCode(27)), false);
process.stdout.write('globcage CLI smoke passed\n');
