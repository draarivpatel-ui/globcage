import test from 'node:test';
import assert from 'node:assert/strict';
import { compileGlob, filterPaths, matchGlob } from '../src/index.mjs';
import { deterministicRandom, matchOptions, workspaceOptions } from './helpers.mjs';

const options = matchOptions();

function expectMatch(pattern, candidate, expected, extra = {}) {
  assert.equal(matchGlob(pattern, candidate, matchOptions(extra)), expected, pattern + ' vs ' + candidate);
}

const literalCases = [
  ['abc', 'abc', true], ['abc', 'abd', false], ['abc', 'ab', false], ['abc', 'abcd', false],
  ['a/b/c', 'a/b/c', true], ['a/b/c', 'a/c', false], ['', '', true], ['', 'a', false],
  ['file name.txt', 'file name.txt', true], ['file+name.txt', 'file+name.txt', true],
  ['😀.txt', '😀.txt', true], ['😀.txt', 'x.txt', false], ['é/ü', 'é/ü', true], ['é/ü', 'e/u', false]
];
for (const [pattern, candidate, expected] of literalCases) {
  test('literal ' + JSON.stringify(pattern) + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

const starCases = [
  ['*', '', true], ['*', 'a', true], ['*', 'abc', true], ['*', 'a/b', false],
  ['a*', 'a', true], ['a*', 'abc', true], ['a*', 'b', false],
  ['*b', 'b', true], ['*b', 'ab', true], ['*b', 'ba', false],
  ['a*b', 'ab', true], ['a*b', 'axxb', true], ['a*b', 'a/b', false],
  ['a**b', 'ab', true], ['a**b', 'axxb', true], ['***', 'abc', true],
  ['src/*', 'src/a', true], ['src/*', 'src/', true], ['src/*', 'src/a/b', false],
  ['*/x', 'a/x', true], ['*/x', 'a/b/x', false], ['*.*', 'a.b', true], ['*.*', 'ab', false],
  ['a*b*c', 'abc', true], ['a*b*c', 'axxbyyc', true], ['a*b*c', 'acb', false],
  ['*a*a*a', 'aaaa', true], ['*a*a*a', 'aaa', true], ['*a*a*a', 'aa', false]
];
for (const [pattern, candidate, expected] of starCases) {
  test('star ' + JSON.stringify(pattern) + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

const questionCases = [
  ['?', '', false], ['?', 'a', true], ['?', 'ab', false], ['?', '😀', true],
  ['a?c', 'abc', true], ['a?c', 'ac', false], ['a?c', 'abbc', false],
  ['??', 'ab', true], ['??', 'a', false], ['??', 'abc', false],
  ['?/x', 'a/x', true], ['?/x', 'ab/x', false], ['a?/b?', 'ax/by', true], ['a?/b?', 'a/b', false]
];
for (const [pattern, candidate, expected] of questionCases) {
  test('question ' + JSON.stringify(pattern) + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

const classCases = [
  ['[abc]', 'a', true], ['[abc]', 'b', true], ['[abc]', 'd', false], ['[abc]', '', false],
  ['[a-c]', 'a', true], ['[a-c]', 'b', true], ['[a-c]', 'c', true], ['[a-c]', 'd', false],
  ['[!a-c]', 'd', true], ['[!a-c]', 'b', false], ['[^a-c]', 'x', true], ['[^a-c]', 'a', false],
  ['[]a]', ']', true], ['[]a]', 'a', true], ['[]a]', 'b', false],
  ['[a-]', '-', true], ['[a-]', 'a', true], ['[a-]', 'b', false],
  ['[0-9][0-9]', '42', true], ['[0-9][0-9]', '4', false], ['[0-9][0-9]', 'a4', false],
  ['[[:alpha:]]', 'x', true], ['[[:alpha:]]', '9', false], ['[[:digit:]]', '9', true],
  ['[[:upper:]]', 'A', true], ['[[:upper:]]', 'a', false], ['[[:lower:]]', 'a', true],
  ['[[:alnum:]]', 'z', true], ['[[:alnum:]]', '7', true], ['[[:alnum:]]', '-', false],
  ['[[:xdigit:]]', 'f', true], ['[[:xdigit:]]', 'G', false], ['[[:space:]]', ' ', true],
  ['[[:blank:]]', ' ', true], ['[[:punct:]]', '!', true], ['[[:graph:]]', ' ', false],
  ['[![:digit:]]', 'x', true], ['[![:digit:]]', '7', false], ['[😀]', '😀', true], ['[😀]', 'x', false]
];
for (const [pattern, candidate, expected] of classCases) {
  test('class ' + JSON.stringify(pattern) + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

const globstarCases = [
  ['**', '', true], ['**', 'a', true], ['**', 'a/b/c', true],
  ['**/x', 'x', true], ['**/x', 'a/x', true], ['**/x', 'a/b/x', true], ['**/x', 'a/b/y', false],
  ['x/**', 'x', true], ['x/**', 'x/a', true], ['x/**', 'x/a/b', true], ['x/**', 'y/a', false],
  ['a/**/z', 'a/z', true], ['a/**/z', 'a/b/z', true], ['a/**/z', 'a/b/c/z', true], ['a/**/z', 'a/b/c', false],
  ['**/*.js', 'x.js', true], ['**/*.js', 'a/x.js', true], ['**/*.js', 'a/b/x.js', true], ['**/*.js', 'a/b/x.css', false],
  ['src/**/test/*.js', 'src/test/x.js', true], ['src/**/test/*.js', 'src/a/test/x.js', true], ['src/**/test/*.js', 'src/a/x.js', false],
  ['**/**/x', 'x', true], ['**/**/x', 'a/b/x', true], ['a/**/**/z', 'a/z', true], ['a/**/**/z', 'a/b/c/z', true],
  ['**/a/**/z', 'a/z', true], ['**/a/**/z', 'x/a/y/z', true], ['**/a/**/z', 'x/a/y', false]
];
for (const [pattern, candidate, expected] of globstarCases) {
  test('globstar ' + JSON.stringify(pattern) + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

const dotAndCaseCases = [
  ['*', '.hidden', false, {}], ['*', '.hidden', true, { dot: true }],
  ['?file', '.file', false, {}], ['?file', '.file', true, { dot: true }],
  ['[.]file', '.file', false, {}], ['[.]file', '.file', true, { dot: true }],
  ['.*', '.hidden', true, {}], ['**/*', '.hidden', false, {}], ['**/*', '.hidden', true, { dot: true }],
  ['**/.hidden', '.hidden', true, {}], ['**/.hidden', 'x/.hidden', true, {}],
  ['*.JS', 'x.js', false, {}], ['*.JS', 'x.js', true, { caseSensitive: false }],
  ['[A-Z]x', 'ax', false, {}], ['[A-Z]x', 'ax', true, { caseSensitive: false }],
  ['SRC/*.js', 'src/x.js', false, {}], ['SRC/*.js', 'src/x.js', true, { caseSensitive: false }]
];
for (const [pattern, candidate, expected, extra] of dotAndCaseCases) {
  test('dot case ' + JSON.stringify(pattern) + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected, extra));
}

const extglobCases = [
  ['@(a|b)', 'a', true], ['@(a|b)', 'b', true], ['@(a|b)', 'c', false], ['@(a|b)', '', false],
  ['?(a|b)', '', true], ['?(a|b)', 'a', true], ['?(a|b)', 'b', true], ['?(a|b)', 'ab', false],
  ['+(a|b)', 'a', true], ['+(a|b)', 'ab', true], ['+(a|b)', 'abab', true], ['+(a|b)', '', false],
  ['*(a|b)', '', true], ['*(a|b)', 'a', true], ['*(a|b)', 'abab', true], ['*(a|b)', 'c', false],
  ['!(a|b)', '', true], ['!(a|b)', 'c', true], ['!(a|b)', 'ab', true], ['!(a|b)', 'a', false], ['!(a|b)', 'b', false],
  ['x@(a|b)y', 'xay', true], ['x@(a|b)y', 'xcy', false],
  ['x+(a|b)y', 'xay', true], ['x+(a|b)y', 'xababy', true], ['x+(a|b)y', 'xy', false],
  ['x*(a|b)y', 'xy', true], ['x*(a|b)y', 'xay', true], ['x*(a|b)y', 'xababy', true],
  ['x!(a|b)y', 'xy', true], ['x!(a|b)y', 'xcy', true], ['x!(a|b)y', 'xay', false],
  ['@(ab|a)b', 'ab', true], ['@(ab|a)b', 'abb', true], ['+(a|ab)b', 'abab', true], ['*(a|ab)b', 'b', true]
];
for (const [pattern, candidate, expected] of extglobCases) {
  test('extglob ' + pattern + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

const braceCases = [
  ['x{a,b}y', 'xay', true], ['x{a,b}y', 'xby', true], ['x{a,b}y', 'xcy', false],
  ['{a,b}{1,2}', 'a1', true], ['{a,b}{1,2}', 'b2', true], ['{a,b}{1,2}', 'a3', false],
  ['x{1..3}', 'x1', true], ['x{1..3}', 'x2', true], ['x{1..3}', 'x4', false],
  ['x{a,{b,c}}', 'xa', true], ['x{a,{b,c}}', 'xb', true], ['x{a,{b,c}}', 'xc', true], ['x{a,{b,c}}', 'xd', false]
];
for (const [pattern, candidate, expected] of braceCases) {
  test('brace match ' + pattern + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

const escapeCases = [
  ['a\\*b', 'a*b', true], ['a\\*b', 'axb', false], ['a\\?b', 'a?b', true], ['a\\[b', 'a[b', true],
  ['a\\]b', 'a]b', true], ['a\\{b', 'a{b', true], ['a\\}b', 'a}b', true], ['a\\(b', 'a(b', true],
  ['a\\)b', 'a)b', true], ['a\\!b', 'a!b', true], ['a\\@b', 'a@b', true], ['a\\+b', 'a+b', true],
  ['a\\\\b', 'a\\b', true], ['\\#x', '#x', true], ['\\😀', '😀', true]
];
for (const [pattern, candidate, expected] of escapeCases) {
  test('escape match ' + JSON.stringify(pattern) + ' against ' + JSON.stringify(candidate), () => expectMatch(pattern, candidate, expected));
}

test('compiled object exposes reusable matcher and immutable metadata', () => {
  const compiled = compileGlob('src/**/*.js', workspaceOptions());
  assert.equal(compiled.match('src/a.js'), true);
  assert.equal(compiled.match('src/a.css'), false);
  assert.equal(Object.isFrozen(compiled), true);
  assert.equal(Object.isFrozen(compiled.expandedPatterns), true);
  assert.equal(compiled.stats.globstars, 1);
});

test('filterPaths returns matching input order without duplicates removed', () => {
  const result = filterPaths('src/**/*.js', ['src/b.js', 'x.js', 'src/a.js', 'src/a.js'], workspaceOptions());
  assert.deepEqual([...result], ['src/b.js', 'src/a.js', 'src/a.js']);
  assert.equal(Object.isFrozen(result), true);
});

test('filterPaths propagates step-budget exhaustion instead of returning a partial result', () => {
  const compiled = compileGlob('a*a*a*a*b', workspaceOptions({ maxSteps: 1 }));
  assert.throws(
    () => filterPaths(compiled, ['a'.repeat(1000)], workspaceOptions({ maxSteps: 1 })),
    (error) => error && error.code === 'GLOBCAGE_STEP_LIMIT'
  );
});

test('filterPaths still skips invalid candidate strings without hiding evaluation errors', () => {
  const result = filterPaths('src/*.js', ['src/a.js', '../outside.js', 'src/b.js'], workspaceOptions());
  assert.deepEqual([...result], ['src/a.js', 'src/b.js']);
});

test('filterPaths rejects a shape-only invalid compiled matcher before candidate filtering', () => {
  const invalid = { kind: 'globcage-compiled-glob', alternatives: [] };
  assert.throws(() => filterPaths(invalid, ['x.js'], workspaceOptions()), (error) => error && error.code === 'GLOBCAGE_INPUT_TYPE');
  assert.throws(() => filterPaths(invalid, [], workspaceOptions()), (error) => error && error.code === 'GLOBCAGE_INPUT_TYPE');
});

test('filterPaths rejects an unregistered clone of a valid compiled matcher', () => {
  const compiled = compileGlob('src/*.js', workspaceOptions());
  const clone = { ...compiled };
  assert.throws(() => filterPaths(clone, ['src/a.js'], workspaceOptions()), (error) => error && error.code === 'GLOBCAGE_INPUT_TYPE');
});

test('gitignore basename rule matches at depth and exposes negation metadata', () => {
  const positive = compileGlob('generated.txt', { policy: 'gitignore', protectSecrets: false });
  assert.equal(positive.match('a/b/generated.txt'), true);
  assert.equal(positive.anchored, false);
  const negative = compileGlob('!generated.txt', { policy: 'gitignore', protectSecrets: false });
  assert.equal(negative.negated, true);
  assert.equal(negative.match('generated.txt'), true);
});

test('gitignore comment never matches', () => {
  const comment = compileGlob('# comment', { policy: 'gitignore', protectSecrets: false });
  assert.equal(comment.comment, true);
  assert.equal(comment.match('# comment'), false);
});

function tokenizeReference(pattern) {
  const output = [];
  for (let index = 0; index < pattern.length; index += 1) {
    if (pattern[index] === '[') {
      output.push(pattern.slice(index, index + 4));
      index += 3;
    } else output.push(pattern[index]);
  }
  return output;
}

function referenceMatch(nodes, text, patternIndex = 0, textIndex = 0, memo = new Map()) {
  const key = patternIndex + ',' + textIndex;
  if (memo.has(key)) return memo.get(key);
  let result = false;
  if (patternIndex === nodes.length) {
    result = textIndex === text.length;
  } else {
    const token = nodes[patternIndex];
    if (token === '*') {
      for (let end = textIndex; end <= text.length; end += 1) {
        if (referenceMatch(nodes, text, patternIndex + 1, end, memo)) {
          result = true;
          break;
        }
      }
    } else if (textIndex < text.length) {
      let consumes = false;
      if (token === '?') consumes = true;
      else if (token.startsWith('[')) consumes = token.slice(1, -1).includes(text[textIndex]);
      else consumes = token === text[textIndex];
      if (consumes) result = referenceMatch(nodes, text, patternIndex + 1, textIndex + 1, memo);
    }
  }
  memo.set(key, result);
  return result;
}

const rng = deterministicRandom(20261127);
const fuzzAtoms = ['a', 'b', '*', '*', '?', '[ab]'];
for (let caseIndex = 0; caseIndex < 120; caseIndex += 1) {
  const length = 1 + Math.floor(rng() * 6);
  let pattern = '';
  for (let index = 0; index < length; index += 1) pattern += fuzzAtoms[Math.floor(rng() * fuzzAtoms.length)];
  const textLength = Math.floor(rng() * 7);
  let text = '';
  for (let index = 0; index < textLength; index += 1) text += rng() < 0.5 ? 'a' : 'b';
  test('deterministic wildcard fuzz case ' + caseIndex, () => {
    const expected = referenceMatch(tokenizeReference(pattern), text);
    assert.equal(matchGlob(pattern, text, matchOptions({ dot: true })), expected, pattern + ' vs ' + text);
  });
}
