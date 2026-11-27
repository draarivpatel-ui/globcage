import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeBraceExpansion, expandBraces } from '../src/index.mjs';
import { assertThrowsCode, workspaceOptions } from './helpers.mjs';

function expanded(pattern, extra = {}) {
  return [...expandBraces(pattern, workspaceOptions(extra))];
}

const commaCases = [
  ['{a,b}', ['a','b']], ['x{a,b}y', ['xay','xby']], ['{a,b}{1,2}', ['a1','a2','b1','b2']],
  ['{a,b,}', ['a','b','']], ['{,x}', ['','x']], ['a{b,c}d{e,f}', ['abde','abdf','acde','acdf']],
  ['{red,green,blue}', ['red','green','blue']], ['pre{aa,bb}post', ['preaapost','prebbpost']],
  ['{a,{b,c}}', ['a','b','c']], ['{{a,b},c}', ['a','b','c']], ['{a,{b,{c,d}}}', ['a','b','c','d']],
  ['x{{a,b}{1,2},z}', ['xa1','xa2','xb1','xb2','xz']],
  ['plain', ['plain']], ['{}-safe'.replace('{}-safe','plain'), ['plain']]
];
for (const [pattern, expected] of commaCases) {
  test('comma brace expansion ' + pattern, () => assert.deepEqual(expanded(pattern), expected));
}

for (const [start,end,step,expected] of [
  [1,3,null,['1','2','3']], [3,1,null,['3','2','1']], [1,8,2,['1','3','5','7']], [8,1,2,['8','6','4','2']],
  [-2,2,null,['-2','-1','0','1','2']], [2,-2,null,['2','1','0','-1','-2']], [0,0,null,['0']],
  [1,6,4,['1','5']], [6,1,4,['6','2']], [10,16,null,['10','11','12','13','14','15','16']]
]) {
  test('numeric range ' + start + ' to ' + end + ' step ' + step, () => {
    const pattern = '{' + start + '..' + end + (step === null ? '' : '..' + step) + '}';
    assert.deepEqual(expanded(pattern), expected);
  });
}

for (const [pattern, expected] of [
  ['{01..05}', ['01','02','03','04','05']], ['{001..003}', ['001','002','003']],
  ['{09..11}', ['09','10','11']], ['{-01..02}', ['-01','000','001','002']],
  ['{a..e}', ['a','b','c','d','e']], ['{e..a}', ['e','d','c','b','a']], ['{a..e..2}', ['a','c','e']],
  ['{z..u..2}', ['z','x','v']], ['{A..E}', ['A','B','C','D','E']], ['{E..A..2}', ['E','C','A']]
]) {
  test('padded or alpha range ' + pattern, () => assert.deepEqual(expanded(pattern), expected));
}

for (let index = 0; index < 30; index += 1) {
  test('generated small numeric range case ' + index, () => {
    const start = index % 7;
    const end = start + (index % 5);
    const values = expanded('{' + start + '..' + end + '}');
    assert.equal(values.length, end - start + 1);
    assert.equal(values[0], String(start));
    assert.equal(values.at(-1), String(end));
  });
}

const malformed = [
  '{a,b', 'a,b}', '{{a,b}', '{a,b}}', '{a}', '{}', '{1..x}', '{x..1}', '{1..2..0}', '{a..Z}', '{aa..zz}', '{1....3}', '{..}'
];
for (const pattern of malformed) {
  test('malformed brace rejected ' + JSON.stringify(pattern), () => {
    assert.throws(() => expandBraces(pattern, workspaceOptions()), (error) => typeof error.code === 'string' && error.code.startsWith('GLOBCAGE_'));
  });
}

test('half-escaped brace text is rejected as malformed', () => assert.throws(() => expandBraces('\\{a,b}', workspaceOptions())));

for (const [count,cap] of [[2,1],[4,3],[8,7],[16,10],[32,20]]) {
  test('cartesian bomb count=' + count + ' cap=' + cap, () => {
    const groups = Math.round(Math.log2(count));
    const pattern = '{a,b}'.repeat(groups);
    assertThrowsCode(() => expandBraces(pattern, workspaceOptions({ maxExpansions: cap })), 'GLOBCAGE_BRACE_EXPANSION_LIMIT');
  });
}

for (const [cap,pattern] of [[256,'{1..100000000}'],[999,'{0..999999..1}'],[25,'{a..z}']]) {
  test('range span firewall cap ' + cap, () => {
    assertThrowsCode(() => expandBraces(pattern, workspaceOptions({ maxRangeSpan: cap })), 'GLOBCAGE_BRACE_RANGE_SPAN');
  });
}

for (const depth of [4,6,8]) {
  test('nested brace depth cap ' + depth, () => {
    let pattern = 'x';
    for (let index = 0; index < depth + 1; index += 1) pattern = '{' + pattern + ',y}';
    assertThrowsCode(() => expandBraces(pattern, workspaceOptions({ maxBraceDepth: depth })), 'GLOBCAGE_BRACE_DEPTH');
  });
}

test('analyzeBraceExpansion reports exact Cartesian count and depth', () => {
  const analysis = analyzeBraceExpansion('{a,b}{1,2}{x,y}', workspaceOptions());
  assert.equal(analysis.expansionCount, 8);
  assert.equal(analysis.depth, 1);
  assert.equal(Object.isFrozen(analysis), true);
});

test('brace expansion output is immutable', () => {
  const output = expandBraces('{a,b}{1,2}', workspaceOptions());
  assert.equal(Object.isFrozen(output), true);
  assert.throws(() => { output.push('bad'); }, TypeError);
});

test('brace expansion disabled fails closed for explicit expansion API', () => {
  assertThrowsCode(() => expandBraces('{a,b}', { policy: 'gitignore' }), 'GLOBCAGE_BRACE_DISABLED');
});
