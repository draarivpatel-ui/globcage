import { expandBraces } from './braces.mjs';
import { GLOBCAGE_ERROR_CODES, GLOBCAGE_SEVERITY, GlobCageError } from './errors.mjs';
import { resolvePolicy } from './policy.mjs';
import { percentDecodeRepeated, scanPatternLexical } from './security.mjs';
import {
  bidiOrLineControlOffset,
  canonicalChar,
  charsEqual,
  codePoints,
  controlCharacterOffset,
  deepFreeze,
  firstUnpairedSurrogateOffset,
  makeFinding,
  utf8ByteLength
} from './utils.mjs';

const EXTGLOB_OPENERS = new Set(['?', '*', '+', '@', '!']);
const POSIX_CLASS_NAMES = new Set(['alpha', 'digit', 'alnum', 'upper', 'lower', 'space', 'blank', 'punct', 'xdigit', 'cntrl', 'graph', 'print']);

function syntaxError(code, message, offset, detail) {
  return new GlobCageError(code, message, { offset, detail });
}

function validatePatternInput(pattern, policy) {
  if (typeof pattern !== 'string') {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TYPE, 'glob pattern must be a string', { detail: { type: typeof pattern } });
  }
  const patternBytes = utf8ByteLength(pattern);
  if (patternBytes > policy.maxPatternLength) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TOO_LONG, 'glob pattern UTF-8 byte length exceeds policy budget', { detail: { bytes: patternBytes, maximum: policy.maxPatternLength } });
  }
  const nul = pattern.indexOf('\0');
  if (nul !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.NUL_BYTE, 'glob pattern contains a NUL byte', { offset: nul });
  const control = controlCharacterOffset(pattern);
  if (control !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER, 'glob pattern contains a control character', { offset: control });
  const bidi = bidiOrLineControlOffset(pattern);
  if (bidi !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.BIDI_CONTROL, 'glob pattern contains a bidirectional or line-separator control character', { offset: bidi });
  const surrogate = firstUnpairedSurrogateOffset(pattern);
  if (surrogate !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.UNPAIRED_SURROGATE, 'glob pattern contains an unpaired Unicode surrogate', { offset: surrogate });
}

function pathWindowsTrailingParentSegment(segment) {
  return segment === '..' || /^\.{2}[. ]+$/.test(segment);
}

function pathHasTraversalForm(path) {
  const forms = new Set();
  for (const value of [path, percentDecodeRepeated(path)]) {
    forms.add(value);
    forms.add(value.replaceAll('\\', '/'));
  }
  for (const form of forms) {
    if (form.split('/').some((segment) => pathWindowsTrailingParentSegment(segment))) return true;
  }
  return false;
}

function validatePathScope(path, policy) {
  if (!policy.allowTraversal && pathHasTraversalForm(path)) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.TRAVERSAL, 'candidate path contains a parent directory traversal segment');
  }
}

function validatePathInput(path, policy) {
  if (typeof path !== 'string') {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TYPE, 'candidate path must be a string', { detail: { type: typeof path } });
  }
  const pathBytes = utf8ByteLength(path);
  if (pathBytes > policy.maxPathLength) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.PATH_TOO_LONG, 'candidate path UTF-8 byte length exceeds policy budget', { detail: { bytes: pathBytes, maximum: policy.maxPathLength } });
  }
  const nul = path.indexOf('\0');
  if (nul !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.NUL_BYTE, 'candidate path contains a NUL byte', { offset: nul });
  const control = controlCharacterOffset(path);
  if (control !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER, 'candidate path contains a control character', { offset: control });
  const bidi = bidiOrLineControlOffset(path);
  if (bidi !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.BIDI_CONTROL, 'candidate path contains a bidirectional or line-separator control character', { offset: bidi });
  const surrogate = firstUnpairedSurrogateOffset(path);
  if (surrogate !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.UNPAIRED_SURROGATE, 'candidate path contains an unpaired Unicode surrogate', { offset: surrogate });
  validatePathScope(path, policy);
  const segments = path.split('/');
  if (segments.length > policy.maxSegments) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.TOO_MANY_SEGMENTS, 'candidate path segment count exceeds policy budget', { detail: { count: segments.length, maximum: policy.maxSegments } });
  }
  for (const segment of segments) {
    if (segment.length > policy.maxComponentLength) {
      throw new GlobCageError(GLOBCAGE_ERROR_CODES.COMPONENT_TOO_LONG, 'candidate path component length exceeds policy budget', { detail: { length: segment.length, maximum: policy.maxComponentLength } });
    }
  }
  return segments;
}

function splitGlobSegments(pattern) {
  const segments = [];
  let current = '';
  let start = 0;
  let inClass = false;
  let classStart = -1;
  let parenDepth = 0;
  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index];
    if (char === '\\') {
      current += char;
      if (index + 1 < pattern.length) {
        current += pattern[index + 1];
        index += 1;
      }
      continue;
    }
    if (inClass) {
      current += char;
      if (char === ']' && index > classStart + 1) inClass = false;
      continue;
    }
    if (char === '[') {
      inClass = true;
      classStart = index;
      current += char;
      continue;
    }
    if (char === '(') {
      parenDepth += 1;
      current += char;
      continue;
    }
    if (char === ')' && parenDepth > 0) {
      parenDepth -= 1;
      current += char;
      continue;
    }
    if (char === '/' && parenDepth === 0) {
      segments.push({ text: current, offset: start });
      current = '';
      start = index + 1;
      continue;
    }
    current += char;
  }
  segments.push({ text: current, offset: start });
  return segments;
}

function isExtglobOpen(text, index) {
  return EXTGLOB_OPENERS.has(text[index]) && text[index + 1] === '(';
}

function codePointChar(text, index) {
  return String.fromCodePoint(text.codePointAt(index));
}

function parseEscapedChar(text, state, baseOffset) {
  if (state.index + 1 >= text.length) {
    throw syntaxError(GLOBCAGE_ERROR_CODES.ESCAPE_SYNTAX, 'backslash escape reaches the end of the pattern', baseOffset + state.index);
  }
  state.index += 1;
  return codePointChar(text, state.index);
}

function parseClassAtom(text, state, baseOffset) {
  if (state.index >= text.length) {
    throw syntaxError(GLOBCAGE_ERROR_CODES.CLASS_SYNTAX, 'character class reaches the end of the pattern', baseOffset + state.index);
  }
  if (text[state.index] === '\\') return { type: 'char', char: parseEscapedChar(text, state, baseOffset) };
  return { type: 'char', char: codePointChar(text, state.index) };
}

function posixClassMatches(name, char) {
  const cp = char.codePointAt(0);
  const ascii = cp <= 0x7f ? cp : -1;
  switch (name) {
    case 'alpha': return (ascii >= 65 && ascii <= 90) || (ascii >= 97 && ascii <= 122);
    case 'digit': return ascii >= 48 && ascii <= 57;
    case 'alnum': return (ascii >= 65 && ascii <= 90) || (ascii >= 97 && ascii <= 122) || (ascii >= 48 && ascii <= 57);
    case 'upper': return ascii >= 65 && ascii <= 90;
    case 'lower': return ascii >= 97 && ascii <= 122;
    case 'space': return ascii === 32 || (ascii >= 9 && ascii <= 13);
    case 'blank': return ascii === 32 || ascii === 9;
    case 'punct': return (ascii >= 33 && ascii <= 47) || (ascii >= 58 && ascii <= 64) || (ascii >= 91 && ascii <= 96) || (ascii >= 123 && ascii <= 126);
    case 'xdigit': return (ascii >= 48 && ascii <= 57) || (ascii >= 65 && ascii <= 70) || (ascii >= 97 && ascii <= 102);
    case 'cntrl': return (ascii >= 0 && ascii <= 31) || ascii === 127;
    case 'graph': return ascii >= 33 && ascii <= 126;
    case 'print': return ascii >= 32 && ascii <= 126;
    default: return false;
  }
}

function parseCharacterClass(text, state, baseOffset, stats) {
  const start = state.index;
  state.index += 1;
  let negated = false;
  if (text[state.index] === '!' || text[state.index] === '^') {
    negated = true;
    state.index += 1;
  }
  const items = [];
  let first = true;
  while (state.index < text.length) {
    if (text[state.index] === ']' && !first) {
      state.index += 1;
      if (items.length === 0) {
        throw syntaxError(GLOBCAGE_ERROR_CODES.CLASS_SYNTAX, 'character class contains no matchable atoms', baseOffset + start);
      }
      stats.classes += 1;
      return { type: 'class', negated, items, offset: baseOffset + start };
    }
    first = false;
    if (text[state.index] === '[' && text[state.index + 1] === ':') {
      const close = text.indexOf(':]', state.index + 2);
      if (close === -1) {
        throw syntaxError(GLOBCAGE_ERROR_CODES.CLASS_SYNTAX, 'POSIX character class is not closed', baseOffset + state.index);
      }
      const name = text.slice(state.index + 2, close);
      if (!POSIX_CLASS_NAMES.has(name)) {
        throw syntaxError(GLOBCAGE_ERROR_CODES.CLASS_SYNTAX, 'unsupported POSIX character class', baseOffset + state.index, { name });
      }
      items.push({ type: 'posix', name });
      state.index = close + 2;
      continue;
    }
    const atom = parseClassAtom(text, state, baseOffset);
    state.index += atom.char.length;
    if (state.index < text.length && text[state.index] === '-' && state.index + 1 < text.length && text[state.index + 1] !== ']') {
      state.index += 1;
      const endAtom = parseClassAtom(text, state, baseOffset);
      state.index += endAtom.char.length;
      if (atom.char.codePointAt(0) > endAtom.char.codePointAt(0)) {
        throw syntaxError(GLOBCAGE_ERROR_CODES.CLASS_SYNTAX, 'character class range endpoint is before its start', baseOffset + start);
      }
      items.push({ type: 'range', start: atom.char, end: endAtom.char });
      continue;
    }
    items.push(atom);
  }
  throw syntaxError(GLOBCAGE_ERROR_CODES.CLASS_SYNTAX, 'character class has no closing bracket', baseOffset + start);
}

function parseAtom(text, state, baseOffset, policy, stats, depth) {
  const char = text[state.index];
  if (isExtglobOpen(text, state.index)) return parseExtglob(text, state, baseOffset, policy, stats, depth);
  if (char === '\\') {
    const slashOffset = state.index;
    const value = parseEscapedChar(text, state, baseOffset);
    state.index += value.length;
    stats.atoms += 1;
    return { type: 'literal', char: value, escaped: true, offset: baseOffset + slashOffset };
  }
  if (char === '?') {
    state.index += 1;
    stats.atoms += 1;
    return { type: 'any', offset: baseOffset + state.index - 1 };
  }
  if (char === '*') {
    const start = state.index;
    while (text[state.index] === '*') state.index += 1;
    stats.atoms += 1;
    stats.stars += 1;
    return { type: 'star', offset: baseOffset + start };
  }
  if (char === '[') return parseCharacterClass(text, state, baseOffset, stats);
  if (char === ']') {
    throw syntaxError(GLOBCAGE_ERROR_CODES.CLASS_SYNTAX, 'unmatched closing bracket in glob segment', baseOffset + state.index);
  }
  const literal = codePointChar(text, state.index);
  state.index += literal.length;
  stats.atoms += 1;
  return { type: 'literal', char: literal, escaped: false, offset: baseOffset + state.index - literal.length };
}

function parseExtglob(text, state, baseOffset, policy, stats, depth) {
  const kind = text[state.index];
  const open = state.index;
  if (!policy.extglob) {
    throw syntaxError(GLOBCAGE_ERROR_CODES.EXTGLOB_DISABLED, 'extglob syntax is disabled by policy', baseOffset + open);
  }
  if (depth > policy.maxExtglobDepth) {
    throw syntaxError(GLOBCAGE_ERROR_CODES.EXTGLOB_DEPTH, 'extglob nesting depth exceeds policy budget', baseOffset + open, { depth, maximum: policy.maxExtglobDepth });
  }
  stats.extglobs += 1;
  state.index += 2;
  const alternatives = [];
  let current = [];
  while (state.index < text.length) {
    if (text[state.index] === ')') {
      alternatives.push(current);
      state.index += 1;
      if (alternatives.length > policy.maxExtglobAlternatives) {
        throw syntaxError(GLOBCAGE_ERROR_CODES.EXTGLOB_ALTERNATION_LIMIT, 'extglob alternation count exceeds policy budget', baseOffset + open, { count: alternatives.length, maximum: policy.maxExtglobAlternatives });
      }
      return { type: 'extglob', kind, alternatives, offset: baseOffset + open, depth };
    }
    if (text[state.index] === '|') {
      alternatives.push(current);
      current = [];
      if (alternatives.length > policy.maxExtglobAlternatives) {
        throw syntaxError(GLOBCAGE_ERROR_CODES.EXTGLOB_ALTERNATION_LIMIT, 'extglob alternation count exceeds policy budget', baseOffset + open, { count: alternatives.length, maximum: policy.maxExtglobAlternatives });
      }
      state.index += 1;
      continue;
    }
    current.push(parseAtom(text, state, baseOffset, policy, stats, depth + 1));
  }
  throw syntaxError(GLOBCAGE_ERROR_CODES.EXTGLOB_SYNTAX, 'extglob group has no closing parenthesis', baseOffset + open);
}

function parseSegmentNodes(segment, policy, stats) {
  const state = { index: 0 };
  const nodes = [];
  while (state.index < segment.text.length) nodes.push(parseAtom(segment.text, state, segment.offset, policy, stats, 1));
  return nodes;
}

function countNodeStates(node) {
  if (node.type !== 'extglob') return 2;
  let total = 3;
  for (const alternative of node.alternatives) {
    for (const child of alternative) total += countNodeStates(child);
  }
  return total + (node.kind === '*' || node.kind === '+' ? 2 : 0) + (node.kind === '!' ? 4 : 0);
}

function sequenceStates(nodes) {
  let total = 1;
  for (const node of nodes) total += countNodeStates(node);
  return total;
}

function containsComplementExtglob(nodes) {
  for (const node of nodes) {
    if (node.type !== 'extglob') continue;
    if (node.kind === '!') return true;
    for (const alternative of node.alternatives) {
      if (containsComplementExtglob(alternative)) return true;
    }
  }
  return false;
}

function containsExtglob(nodes) {
  return nodes.some((node) => node.type === 'extglob');
}


function newNfaState(states) {
  states.push({ eps: [], trans: [] });
  return states.length - 1;
}

function compileNfaSequence(nodes, states) {
  const start = newNfaState(states);
  let current = start;
  for (const node of nodes) {
    const fragment = compileNfaNode(node, states);
    states[current].eps.push(fragment.start);
    current = fragment.end;
  }
  const end = newNfaState(states);
  states[current].eps.push(end);
  return { start, end, states };
}

function compileNfaNode(node, states) {
  if (node.type === 'literal' || node.type === 'any' || node.type === 'class') {
    const start = newNfaState(states);
    const end = newNfaState(states);
    const kind = node.type === 'literal' ? 'literal' : (node.type === 'any' ? 'any' : 'class');
    states[start].trans.push({ kind, char: node.char, classNode: node.type === 'class' ? node : null, target: end });
    return { start, end };
  }
  if (node.type === 'star') {
    const start = newNfaState(states);
    const end = newNfaState(states);
    states[start].eps.push(end);
    states[start].trans.push({ kind: 'star', char: null, classNode: null, target: start });
    return { start, end };
  }
  if (node.type !== 'extglob' || node.kind === '!') {
    throw syntaxError(GLOBCAGE_ERROR_CODES.EXTGLOB_SYNTAX, 'complement extglob requires the polynomial matcher', node.offset || 0);
  }
  const start = newNfaState(states);
  const end = newNfaState(states);
  if (node.kind === '?' || node.kind === '*') states[start].eps.push(end);
  for (const alternative of node.alternatives) {
    const fragment = compileNfaSequence(alternative, states);
    states[start].eps.push(fragment.start);
    if (node.kind === '+' || node.kind === '*') {
      states[fragment.end].eps.push(start);
      states[fragment.end].eps.push(end);
    } else {
      states[fragment.end].eps.push(end);
    }
  }
  return { start, end };
}

function preprocessGitignore(pattern, policy) {
  let body = pattern;
  let negated = false;
  if (!policy.gitignore) {
    if (body.startsWith('!') && policy.negation) {
      negated = true;
      body = body.slice(1);
    }
    return { body, negated, anchored: true, directoryOnly: false, comment: false };
  }
  if (body.startsWith('#')) return { body, negated: false, anchored: true, directoryOnly: false, comment: true };
  if (body.startsWith('\\!') || body.startsWith('\\#')) {
    body = body.slice(1);
  } else if (body.startsWith('!')) {
    if (!policy.negation) throw syntaxError(GLOBCAGE_ERROR_CODES.NEGATION_UNSUPPORTED, 'leading negation is disabled by policy', 0);
    negated = true;
    body = body.slice(1);
  }
  let directoryOnly = false;
  while (body.endsWith('/')) {
    directoryOnly = true;
    body = body.slice(0, -1);
  }
  let anchored = body.includes('/');
  if (body.startsWith('/')) body = body.replace(/^\/+/, '');
  if (body.length === 0) throw syntaxError(GLOBCAGE_ERROR_CODES.GITIGNORE_SYNTAX, 'gitignore pattern is empty after syntax prefixes', 0);
  if (!anchored) body = '**/' + body;
  return { body, negated, anchored, directoryOnly, comment: false };
}

const COMPILE_SECRET_CANARIES = Object.freeze([
  '.env',
  '.env.local',
  '.git/config',
  '.ssh/id_rsa',
  '.aws/credentials',
  'id_rsa',
  'secrets/prod.pem',
  'certs/server.key',
  'server.pem',
  'server.key',
  'bundle.p12',
  'store.pfx',
  'prod.pem',
  '.env.production',
  'project/.env',
  'project/secrets/prod.pem'
]);

const COMPILE_DOTFILE_CANARIES = Object.freeze([
  '.hidden',
  '.config/settings.json'
]);

function enforceLexicalPolicy(pattern, policy) {
  const findings = [];
  const state = { capped: false, blocking: false, failClosed: false, total: 0 };
  scanPatternLexical(pattern, policy, findings, state);
  const blocking = findings.find((finding) => finding.severity === 'critical' || finding.severity === 'high');
  if (blocking || state.blocking) {
    const selected = blocking || makeFinding(GLOBCAGE_ERROR_CODES.FINDINGS_CAP, GLOBCAGE_SEVERITY.HIGH, 'glob audit findings exceeded the zero-size findings budget');
    throw new GlobCageError(selected.code, selected.message, { offset: selected.offset, detail: selected.detail === undefined ? selected : selected.detail });
  }
}

const COMPILED_OBJECTS = new WeakSet();

const SECRET_EXACT_SEGMENTS = Object.freeze([
  '.env',
  '.git',
  '.ssh',
  '.aws',
  'secrets',
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519'
]);
const SECRET_SUFFIXES = Object.freeze(['.pem', '.key', '.p12', '.pfx']);
const TRAVERSAL_SEGMENTS = Object.freeze(['..', '.. ', '...']);

function exactSequenceMatches(nodes, text, policy) {
  try {
    const chars = codePoints(text);
    const ctx = { policy, steps: 0, sequenceCache: new WeakMap(), nodeCache: new WeakMap() };
    return sequenceEndpoints(nodes, 0, chars, ctx).has(chars.length);
  } catch {
    return true;
  }
}

function nodeNullable(node) {
  if (node.type === 'star') return true;
  if (node.type === 'literal' || node.type === 'any' || node.type === 'class') return false;
  if (node.type !== 'extglob') return false;
  if (node.kind === '?' || node.kind === '*') return true;
  if (node.kind === '@' || node.kind === '+') return node.alternatives.some((alternative) => sequenceNullable(alternative));
  if (node.kind === '!') return !node.alternatives.some((alternative) => sequenceNullable(alternative));
  return false;
}

function sequenceNullable(nodes) {
  return nodes.every((node) => nodeNullable(node));
}

function nodeMayStartWithDot(node, policy) {
  if (node.type === 'literal') return node.char === '.';
  if (node.type === 'any' || node.type === 'star') return policy.dot;
  if (node.type === 'class') return policy.dot && classMatches(node, '.', policy);
  if (node.type !== 'extglob') return false;
  if (!policy.dot) return false;
  if (node.kind === '!') return true;
  return node.alternatives.some((alternative) => sequenceMayStartWithDot(alternative, policy));
}

function sequenceMayStartWithDot(nodes, policy) {
  if (!policy.dot) {
    const first = nodes[0];
    return first !== undefined && first.type === 'literal' && first.char === '.';
  }
  for (const node of nodes) {
    if (nodeMayStartWithDot(node, policy)) return true;
    if (!nodeNullable(node)) return false;
  }
  return false;
}

function nodeMayEndWith(node, piece, policy) {
  if (piece.length === 0) return true;
  if (node.type === 'literal') return piece.length === 1 && charsEqual(piece, node.char, policy.caseSensitive);
  if (node.type === 'any') return piece.length === 1;
  if (node.type === 'class') return piece.length === 1 && classMatches(node, piece, policy);
  if (node.type === 'star') return true;
  if (node.type !== 'extglob') return false;
  if (node.kind === '@' || node.kind === '?') {
    return node.alternatives.some((alternative) => sequenceMayEndWith(alternative, piece, policy));
  }
  if (node.kind === '*' || node.kind === '+') {
    for (let start = 0; start < piece.length; start += 1) {
      if (node.alternatives.some((alternative) => sequenceMayEndWith(alternative, piece.slice(start), policy))) return true;
    }
    return false;
  }
  if (node.kind === '!') return true;
  return false;
}

function sequenceMayEndWith(nodes, piece, policy) {
  if (piece.length === 0) return true;
  for (let index = 0; index < nodes.length; index += 1) {
    for (let split = 0; split <= piece.length; split += 1) {
      if (nodeMayEndWith(nodes[index], piece.slice(0, split), policy) && exactSequenceMatches(nodes.slice(index + 1), piece.slice(split), policy)) return true;
    }
  }
  return false;
}

function nodeMayStartWithText(node, prefix, policy) {
  if (prefix.length === 0) return true;
  if (node.type === 'literal') return prefix.length === 1 && charsEqual(prefix, node.char, policy.caseSensitive);
  if (node.type === 'any') return prefix.length === 1;
  if (node.type === 'class') return prefix.length === 1 && classMatches(node, prefix, policy);
  if (node.type === 'star') return true;
  if (node.type !== 'extglob') return false;
  if (node.kind === '@' || node.kind === '?') {
    return node.alternatives.some((alternative) => sequenceMayStartWithText(alternative, prefix, policy));
  }
  if (node.kind === '*' || node.kind === '+') {
    for (let start = 0; start < prefix.length; start += 1) {
      if (node.alternatives.some((alternative) => sequenceMayStartWithText(alternative, prefix.slice(start), policy))) return true;
    }
    return false;
  }
  if (node.kind === '!') return true;
  return false;
}

function sequenceMayStartWithText(nodes, prefix, policy) {
  const memo = new Map();
  const visit = (index, position) => {
    if (position >= prefix.length) return true;
    if (index >= nodes.length) return false;
    const key = index + ':' + position;
    if (memo.has(key)) return memo.get(key);
    const node = nodes[index];
    let result = false;
    if (nodeNullable(node) && visit(index + 1, position)) result = true;
    if (!result && nodeMayStartWithText(node, prefix.slice(position), policy)) result = true;
    for (let end = position + 1; !result && end <= prefix.length; end += 1) {
      if (exactSequenceMatches([node], prefix.slice(position, end), policy) && visit(index + 1, end)) result = true;
    }
    memo.set(key, result);
    return result;
  };
  return visit(0, 0);
}

function nodeHasExplicitDot(node) {
  if (node.type === 'literal') return node.char === '.';
  if (node.type === 'class') return classMatches(node, '.', { caseSensitive: true });
  if (node.type === 'extglob') return node.alternatives.some((alternative) => alternative.some((part) => nodeHasExplicitDot(part)));
  return false;
}

function sequenceWidth(nodes) {
  let minimum = 0;
  let maximum = 0;
  for (const node of nodes) {
    let nodeMinimum = 0;
    let nodeMaximum = 0;
    if (node.type === 'literal' || node.type === 'any' || node.type === 'class') {
      nodeMinimum = 1;
      nodeMaximum = 1;
    } else if (node.type === 'star') {
      nodeMinimum = 0;
      nodeMaximum = Infinity;
    } else if (node.type === 'extglob') {
      const widths = node.alternatives.map((alternative) => sequenceWidth(alternative));
      const alternativeMinimum = Math.min(...widths.map((width) => width.minimum));
      const alternativeMaximum = Math.max(...widths.map((width) => width.maximum));
      if (node.kind === '@') {
        nodeMinimum = alternativeMinimum;
        nodeMaximum = alternativeMaximum;
      } else if (node.kind === '?') {
        nodeMinimum = 0;
        nodeMaximum = alternativeMaximum;
      } else {
        nodeMinimum = node.kind === '+' ? alternativeMinimum : 0;
        nodeMaximum = Infinity;
      }
    }
    minimum += nodeMinimum;
    maximum += nodeMaximum;
  }
  return { minimum, maximum };
}

function nodeOnlyDotLanguage(node) {
  if (node.type === 'literal') return node.char === '.';
  if (node.type !== 'extglob') return false;
  return node.alternatives.every((alternative) => alternative.length > 0 && alternative.every((part) => nodeOnlyDotLanguage(part)));
}

function nodesOnlyDotLanguage(nodes) {
  return nodes.length > 0 && nodes.every((node) => nodeOnlyDotLanguage(node));
}

function variableWidthNode(node) {
  return node.type === 'star' || (node.type === 'extglob' && (node.kind === '*' || node.kind === '+' || node.kind === '!'));
}

function nodesMayMatchSecret(nodes, policy) {
  for (const secret of SECRET_EXACT_SEGMENTS) {
    if (exactSequenceMatches(nodes, secret, policy)) return true;
  }
  let prefixStart = 0;
  while (prefixStart < nodes.length && variableWidthNode(nodes[prefixStart])) prefixStart += 1;
  if (sequenceMayStartWithText(nodes.slice(prefixStart), '.env.', policy)) return true;
  let tailStart = 0;
  for (let index = 0; index < nodes.length; index += 1) {
    if (variableWidthNode(nodes[index])) tailStart = index + 1;
  }
  const tail = nodes.slice(tailStart);
  if (tail.length === 0) return true;
  for (const suffix of SECRET_SUFFIXES) {
    if (sequenceMayEndWith(tail, suffix, policy)) return true;
  }
  return false;
}

function nodesMayMatchTraversal(nodes, policy) {
  if (!nodes.some((node) => nodeHasExplicitDot(node))) return false;
  const width = sequenceWidth(nodes);
  const dotOnly = nodesOnlyDotLanguage(nodes);
  for (const traversal of TRAVERSAL_SEGMENTS) {
    if ((width.maximum <= traversal.length || dotOnly) && exactSequenceMatches(nodes, traversal, { ...policy, dot: true })) return true;
  }
  return false;
}

function trailingGlobstar(segments, index) {
  for (let position = index + 1; position < segments.length; position += 1) {
    if (segments[position].type !== 'globstar') return false;
  }
  return true;
}

export function compiledSecurityFindings(compiled, policy) {
  const output = [];
  for (const alternative of compiled.alternatives) {
    for (let index = 0; index < alternative.segments.length; index += 1) {
      const piece = alternative.segments[index];
      if (piece.type === 'globstar') {
        if (trailingGlobstar(alternative.segments, index)) {
          if (policy.protectSecrets) {
            output.push({ code: GLOBCAGE_ERROR_CODES.SECRET_FILE, severity: GLOBCAGE_SEVERITY.CRITICAL, message: 'trailing globstar can match credential, key, or secret-file names' });
          }
          if (!policy.allowDotfiles && policy.dot) {
            output.push({ code: GLOBCAGE_ERROR_CODES.DOTFILE_DENIED, severity: GLOBCAGE_SEVERITY.HIGH, message: 'trailing globstar can match hidden dotfile paths' });
          }
        }
        continue;
      }
      if (policy.protectSecrets && nodesMayMatchSecret(piece.nodes, policy)) {
        output.push({ code: GLOBCAGE_ERROR_CODES.SECRET_FILE, severity: GLOBCAGE_SEVERITY.CRITICAL, message: 'glob segment can match credential, key, or secret-file names' });
      }
      if (!policy.allowTraversal && nodesMayMatchTraversal(piece.nodes, policy)) {
        output.push({ code: GLOBCAGE_ERROR_CODES.TRAVERSAL, severity: GLOBCAGE_SEVERITY.HIGH, message: 'glob segment can exactly match a parent directory traversal segment' });
      }
      if (!policy.allowDotfiles && sequenceMayStartWithDot(piece.nodes, policy)) {
        output.push({ code: GLOBCAGE_ERROR_CODES.DOTFILE_DENIED, severity: GLOBCAGE_SEVERITY.HIGH, message: 'glob segment can match hidden dotfile paths' });
      }
    }
  }
  return output;
}

function enforceSemanticPolicy(compiled, policy) {
  const finding = compiledSecurityFindings(compiled, policy)[0];
  if (finding !== undefined) throw new GlobCageError(finding.code, finding.message);
}

function enforceCanaryPolicy(compiled, policy) {
  if (compiled.comment) return;
  if (policy.protectSecrets) {
    for (const canary of COMPILE_SECRET_CANARIES) {
      if (matchCompiled(compiled, canary, policy)) {
        throw new GlobCageError(GLOBCAGE_ERROR_CODES.SECRET_FILE, 'glob pattern can match credential, key, or secret-file canaries', { detail: { canary } });
      }
    }
  }
  if (!policy.allowDotfiles) {
    for (const canary of COMPILE_DOTFILE_CANARIES) {
      if (matchCompiled(compiled, canary, policy)) {
        throw new GlobCageError(GLOBCAGE_ERROR_CODES.DOTFILE_DENIED, 'glob pattern can match hidden dotfile paths', { detail: { canary } });
      }
    }
  }
}

export function compileGlobInternal(pattern, policy, enforceSecurity = true, auditCollect = null) {
  validatePatternInput(pattern, policy);
  if (enforceSecurity) enforceLexicalPolicy(pattern, policy);
  const prepared = preprocessGitignore(pattern, policy);
  const stats = { atoms: 0, stars: 0, classes: 0, extglobs: 0 };
  if (prepared.comment) {
    const commentCompiled = {
      kind: 'globcage-compiled-glob',
      source: pattern,
      pattern: prepared.body,
      expandedPatterns: Object.freeze([prepared.body]),
      alternatives: Object.freeze([]),
      negated: false,
      anchored: prepared.anchored,
      directoryOnly: prepared.directoryOnly,
      comment: true,
      policy: policy.name,
      policyConfig: policy,
      dot: policy.dot,
      caseSensitive: policy.caseSensitive,
      stats: deepFreeze({ atoms: 0, stars: 0, classes: 0, extglobs: 0, globstars: 0, states: 0, expansions: 1, segments: 0 })
    };
    commentCompiled.match = () => false;
    const frozenComment = deepFreeze(commentCompiled);
    COMPILED_OBJECTS.add(frozenComment);
    return frozenComment;
  }
  const expanded = policy.braceExpansion ? expandBraces(prepared.body, policy) : Object.freeze([prepared.body]);
  if (expanded.length > policy.maxExpansions) {
    throw syntaxError(GLOBCAGE_ERROR_CODES.BRACE_EXPANSION_LIMIT, 'brace expansion count exceeds policy budget', 0, { count: expanded.length, maximum: policy.maxExpansions });
  }
  if (enforceSecurity) {
    for (const expansion of expanded) enforceLexicalPolicy(expansion, policy);
  } else if (auditCollect !== null) {
    for (const expansion of expanded) {
      if (expansion !== prepared.body) scanPatternLexical(expansion, policy, auditCollect.findings, auditCollect.state);
    }
  }
  const alternatives = [];
  let globstars = 0;
  let states = 0;
  let maxSegments = 0;
  for (const expansion of expanded) {
    const pieces = splitGlobSegments(expansion);
    if (pieces.length > policy.maxSegments) {
      throw syntaxError(GLOBCAGE_ERROR_CODES.TOO_MANY_SEGMENTS, 'glob pattern segment count exceeds policy budget', 0, { count: pieces.length, maximum: policy.maxSegments });
    }
    maxSegments = Math.max(maxSegments, pieces.length);
    const segments = [];
    for (const piece of pieces) {
      if (piece.text.length > policy.maxComponentLength) {
        throw syntaxError(GLOBCAGE_ERROR_CODES.COMPONENT_TOO_LONG, 'glob pattern component length exceeds policy budget', piece.offset, { length: piece.text.length, maximum: policy.maxComponentLength });
      }
      if (piece.text === '**') {
        globstars += 1;
        if (globstars > policy.maxGlobstars) {
          throw syntaxError(GLOBCAGE_ERROR_CODES.GLOBSTAR_LIMIT, 'globstar count exceeds policy budget', piece.offset, { count: globstars, maximum: policy.maxGlobstars });
        }
        segments.push({ type: 'globstar', offset: piece.offset });
      } else {
        const nodes = parseSegmentNodes(piece, policy, stats);
        const complement = containsComplementExtglob(nodes);
        const simple = !containsExtglob(nodes);
        const nfaStates = [];
        const nfa = simple || complement ? null : compileNfaSequence(nodes, nfaStates);
        states += simple || complement ? sequenceStates(nodes) : nfaStates.length;
        segments.push({ type: 'segment', nodes, simple, nfa, offset: piece.offset });
      }
    }
    alternatives.push({ raw: expansion, segments });
  }
  if (states > policy.maxStates) {
    throw syntaxError(GLOBCAGE_ERROR_CODES.STATE_LIMIT, 'compiled glob state estimate exceeds policy budget', 0, { states, maximum: policy.maxStates });
  }
  const compiled = {
    kind: 'globcage-compiled-glob',
    source: pattern,
    pattern: prepared.body,
    expandedPatterns: Object.freeze([...expanded]),
    alternatives: Object.freeze(alternatives),
    negated: prepared.negated,
    anchored: prepared.anchored,
    directoryOnly: prepared.directoryOnly,
    comment: false,
    policy: policy.name,
    policyConfig: policy,
    dot: policy.dot,
    caseSensitive: policy.caseSensitive,
    stats: deepFreeze({ ...stats, globstars, states, expansions: expanded.length, segments: maxSegments })
  };
  compiled.match = (candidate) => matchCompiled(compiled, candidate, policy);
  const frozen = deepFreeze(compiled);
  COMPILED_OBJECTS.add(frozen);
  if (enforceSecurity) {
    enforceSemanticPolicy(frozen, policy);
    enforceCanaryPolicy(frozen, policy);
  }
  return frozen;
}

export function compileGlob(pattern, options) {
  const policy = resolvePolicy(options);
  return compileGlobInternal(pattern, policy, true);
}

function charge(ctx, amount = 1) {
  ctx.steps += amount;
  if (ctx.steps > ctx.policy.maxSteps) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.STEP_LIMIT, 'glob matching step budget was exceeded', { detail: { steps: ctx.steps, maximum: ctx.policy.maxSteps } });
  }
}

function cacheGet(cache, key, position) {
  const inner = cache.get(key);
  return inner === undefined ? undefined : inner.get(position);
}

function cacheSet(cache, key, position, value) {
  let inner = cache.get(key);
  if (inner === undefined) {
    inner = new Map();
    cache.set(key, inner);
  }
  inner.set(position, value);
  return value;
}

function wildcardCharAllowed(chars, position, policy) {
  if (position >= chars.length) return false;
  if (!policy.dot && position === 0 && chars[position] === '.') return false;
  return chars[position] !== '/';
}

function literalAllowed(chars, position, char, policy) {
  return position < chars.length && charsEqual(chars[position], char, policy.caseSensitive);
}

function classMatches(node, char, policy) {
  const testChar = canonicalChar(char, policy.caseSensitive);
  let matched = false;
  for (const item of node.items) {
    if (item.type === 'posix') {
      if (posixClassMatches(item.name, char) || (!policy.caseSensitive && posixClassMatches(item.name, testChar))) {
        matched = true;
        break;
      }
      continue;
    }
    if (item.type === 'char') {
      if (charsEqual(char, item.char, policy.caseSensitive)) {
        matched = true;
        break;
      }
      continue;
    }
    const start = canonicalChar(item.start, policy.caseSensitive).codePointAt(0);
    const end = canonicalChar(item.end, policy.caseSensitive).codePointAt(0);
    const cp = testChar.codePointAt(0);
    if (cp >= start && cp <= end) {
      matched = true;
      break;
    }
  }
  return node.negated ? !matched : matched;
}

function sequenceEndpoints(nodes, position, chars, ctx) {
  const cached = cacheGet(ctx.sequenceCache, nodes, position);
  if (cached !== undefined) return cached;
  charge(ctx);
  let current = new Set([position]);
  for (const node of nodes) {
    const next = new Set();
    for (const at of current) {
      const endpoints = nodeEndpoints(node, at, chars, ctx);
      for (const end of endpoints) next.add(end);
      charge(ctx);
    }
    current = next;
    if (current.size === 0) break;
  }
  return cacheSet(ctx.sequenceCache, nodes, position, current);
}

function repetitionEndpoints(node, position, chars, ctx, includeZero) {
  const positions = includeZero ? new Set([position]) : new Set();
  const seeds = new Set(includeZero ? [position] : []);
  if (!includeZero) {
    for (const alternative of node.alternatives) {
      for (const end of sequenceEndpoints(alternative, position, chars, ctx)) {
        seeds.add(end);
        positions.add(end);
      }
    }
  }
  const queue = [...seeds];
  const seen = new Set(queue);
  if (includeZero) seen.add(position);
  while (queue.length > 0) {
    const at = queue.shift();
    for (const alternative of node.alternatives) {
      const endpoints = sequenceEndpoints(alternative, at, chars, ctx);
      for (const end of endpoints) {
        charge(ctx);
        if (!seen.has(end)) {
          seen.add(end);
          positions.add(end);
          queue.push(end);
        }
      }
    }
  }
  if (includeZero) positions.add(position);
  return positions;
}

function nodeEndpoints(node, position, chars, ctx) {
  const cached = cacheGet(ctx.nodeCache, node, position);
  if (cached !== undefined) return cached;
  charge(ctx);
  const policy = ctx.policy;
  let result = new Set();
  if (node.type === 'literal') {
    if (literalAllowed(chars, position, node.char, policy)) result.add(position + 1);
  } else if (node.type === 'any') {
    if (wildcardCharAllowed(chars, position, policy)) result.add(position + 1);
  } else if (node.type === 'star') {
    result.add(position);
    for (let end = position; end < chars.length; end += 1) {
      if (!wildcardCharAllowed(chars, end, policy)) break;
      result.add(end + 1);
      charge(ctx);
    }
  } else if (node.type === 'class') {
    if (wildcardCharAllowed(chars, position, policy) && classMatches(node, chars[position], policy)) result.add(position + 1);
  } else if (node.type === 'extglob') {
    if (node.kind === '@') {
      for (const alternative of node.alternatives) for (const end of sequenceEndpoints(alternative, position, chars, ctx)) result.add(end);
    } else if (node.kind === '?') {
      result.add(position);
      for (const alternative of node.alternatives) for (const end of sequenceEndpoints(alternative, position, chars, ctx)) result.add(end);
    } else if (node.kind === '*' || node.kind === '+') {
      result = repetitionEndpoints(node, position, chars, ctx, node.kind === '*');
    } else if (node.kind === '!') {
      const positive = new Set();
      for (const alternative of node.alternatives) for (const end of sequenceEndpoints(alternative, position, chars, ctx)) positive.add(end);
      for (let end = position; end <= chars.length; end += 1) {
        charge(ctx);
        if (end > position && !policy.dot && position === 0 && chars[position] === '.') break;
        if (!positive.has(end)) result.add(end);
      }
    }
  }
  return cacheSet(ctx.nodeCache, node, position, result);
}

function epsilonClosureFill(bits, seeds, states, ctx) {
  const stack = [...seeds];
  while (stack.length > 0) {
    const index = stack.pop();
    if (bits[index] === 1) continue;
    bits[index] = 1;
    charge(ctx);
    for (const next of states[index].eps) {
      if (bits[next] !== 1) stack.push(next);
    }
  }
}

function transitionAllowed(transition, chars, position, policy) {
  if (transition.kind === 'literal') return literalAllowed(chars, position, transition.char, policy);
  if (!wildcardCharAllowed(chars, position, policy)) return false;
  if (transition.kind === 'any' || transition.kind === 'star') return true;
  if (transition.kind === 'class') return classMatches(transition.classNode, chars[position], policy);
  return false;
}

function simulateNfa(nfa, chars, policy, steps) {
  const ctx = { policy, steps: steps.count, sequenceCache: new WeakMap(), nodeCache: new WeakMap() };
  const count = nfa.states.length;
  let current = new Uint8Array(count);
  epsilonClosureFill(current, [nfa.start], nfa.states, ctx);
  for (let position = 0; position < chars.length; position += 1) {
    const seeds = [];
    for (let stateIndex = 0; stateIndex < count; stateIndex += 1) {
      if (current[stateIndex] !== 1) continue;
      for (const transition of nfa.states[stateIndex].trans) {
        charge(ctx);
        if (transitionAllowed(transition, chars, position, policy)) seeds.push(transition.target);
      }
    }
    if (seeds.length === 0) {
      steps.count = ctx.steps;
      return false;
    }
    const next = new Uint8Array(count);
    epsilonClosureFill(next, seeds, nfa.states, ctx);
    current = next;
  }
  steps.count = ctx.steps;
  return current[nfa.end] === 1;
}

function simpleNodeConsumes(node, chars, position, policy) {
  if (node.type === 'literal') return literalAllowed(chars, position, node.char, policy);
  if (!wildcardCharAllowed(chars, position, policy)) return false;
  if (node.type === 'any' || node.type === 'star') return true;
  if (node.type === 'class') return classMatches(node, chars[position], policy);
  return false;
}

function simpleSegmentMatch(nodes, chars, policy, steps) {
  const length = chars.length;
  let next = new Uint8Array(length + 1);
  let current = new Uint8Array(length + 1);
  next[length] = 1;
  for (let nodeIndex = nodes.length - 1; nodeIndex >= 0; nodeIndex -= 1) {
    const node = nodes[nodeIndex];
    current.fill(0);
    if (node.type === 'star') {
      for (let position = length; position >= 0; position -= 1) {
        steps.count += 1;
        if (steps.count > policy.maxSteps) {
          throw new GlobCageError(GLOBCAGE_ERROR_CODES.STEP_LIMIT, 'glob matching step budget was exceeded', { detail: { steps: steps.count, maximum: policy.maxSteps } });
        }
        let value = next[position] === 1;
        if (!value && position < length && simpleNodeConsumes(node, chars, position, policy) && current[position + 1] === 1) value = true;
        current[position] = value ? 1 : 0;
      }
    } else {
      for (let position = 0; position < length; position += 1) {
        steps.count += 1;
        if (steps.count > policy.maxSteps) {
          throw new GlobCageError(GLOBCAGE_ERROR_CODES.STEP_LIMIT, 'glob matching step budget was exceeded', { detail: { steps: steps.count, maximum: policy.maxSteps } });
        }
        current[position] = simpleNodeConsumes(node, chars, position, policy) && next[position + 1] === 1 ? 1 : 0;
      }
    }
    const swap = next;
    next = current;
    current = swap;
  }
  return next[0] === 1;
}

function segmentMatches(piece, segment, policy, steps) {
  const chars = codePoints(segment);
  const firstNode = piece.nodes[0];
  if (!policy.dot && segment.startsWith('.') && !(firstNode !== undefined && firstNode.type === 'literal' && firstNode.char === '.')) return false;
  if (piece.simple === true) return simpleSegmentMatch(piece.nodes, chars, policy, steps);
  if (piece.nfa !== null && piece.nfa !== undefined) return simulateNfa(piece.nfa, chars, policy, steps);
  const ctx = { policy, steps: steps.count, sequenceCache: new WeakMap(), nodeCache: new WeakMap() };
  const endpoints = sequenceEndpoints(piece.nodes, 0, chars, ctx);
  steps.count = ctx.steps;
  return endpoints.has(chars.length);
}

function globstarCanConsume(segment, policy) {
  return policy.dot || !segment.startsWith('.');
}

export function matchCompiledAlternative(alternative, pathSegments, policy, budget) {
  const patternCount = alternative.segments.length;
  const pathCount = pathSegments.length;
  const width = pathCount + 1;
  const dp = new Uint8Array((patternCount + 1) * width);
  const index = (p, s) => p * width + s;
  dp[index(patternCount, pathCount)] = 1;
  const segmentCache = new Map();
  for (let p = patternCount - 1; p >= 0; p -= 1) {
    const piece = alternative.segments[p];
    for (let s = pathCount; s >= 0; s -= 1) {
      budget.steps += 1;
      if (budget.steps > policy.maxSteps) {
        throw new GlobCageError(GLOBCAGE_ERROR_CODES.STEP_LIMIT, 'glob matching step budget was exceeded', { detail: { steps: budget.steps, maximum: policy.maxSteps } });
      }
      if (piece.type === 'globstar') {
        let value = dp[index(p + 1, s)] === 1;
        if (!value && s < pathCount && globstarCanConsume(pathSegments[s], policy) && dp[index(p, s + 1)] === 1) value = true;
        dp[index(p, s)] = value ? 1 : 0;
      } else {
        if (s >= pathCount) {
          dp[index(p, s)] = 0;
          continue;
        }
        const cacheKey = p * width + s;
        if (!segmentCache.has(cacheKey)) {
          const stepBox = { count: budget.steps };
          segmentCache.set(cacheKey, segmentMatches(piece, pathSegments[s], policy, stepBox));
          budget.steps = stepBox.count;
        }
        dp[index(p, s)] = segmentCache.get(cacheKey) && dp[index(p + 1, s + 1)] === 1 ? 1 : 0;
      }
    }
  }
  return dp[index(0, 0)] === 1;
}

export function isCompiledGlob(value) {
  return Boolean(value && typeof value === 'object' && value.kind === 'globcage-compiled-glob' && Array.isArray(value.alternatives));
}

function policyForCompiled(compiled, options) {
  if (options === undefined) return compiled.policyConfig || resolvePolicy(compiled.policy);
  return resolvePolicy(options);
}

function validateCompiledInput(compiled) {
  if (!COMPILED_OBJECTS.has(compiled)) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TYPE, 'compiled glob must be an unmodified object returned by compileGlob');
  }
}

export function matchCompiled(compiled, candidate, policyInput) {
  validateCompiledInput(compiled);
  const policy = policyInput === undefined ? (compiled.policyConfig || resolvePolicy(compiled.policy)) : resolvePolicy(policyInput);
  const pathSegments = validatePathInput(candidate, policy);
  if (compiled.comment || compiled.alternatives.length === 0) return false;
  const budget = { steps: 0 };
  for (const alternative of compiled.alternatives) {
    if (matchCompiledAlternative(alternative, pathSegments, policy, budget)) return true;
  }
  return false;
}

export function matchGlob(patternOrCompiled, candidate, options) {
  if (isCompiledGlob(patternOrCompiled)) {
    validateCompiledInput(patternOrCompiled);
    return matchCompiled(patternOrCompiled, candidate, policyForCompiled(patternOrCompiled, options));
  }
  const compiled = compileGlob(patternOrCompiled, options);
  return matchCompiled(compiled, candidate, resolvePolicy(options));
}

const CANDIDATE_VALIDATION_ERROR_CODES = new Set([
  GLOBCAGE_ERROR_CODES.INPUT_TYPE,
  GLOBCAGE_ERROR_CODES.PATH_TOO_LONG,
  GLOBCAGE_ERROR_CODES.TOO_MANY_SEGMENTS,
  GLOBCAGE_ERROR_CODES.COMPONENT_TOO_LONG,
  GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER,
  GLOBCAGE_ERROR_CODES.BIDI_CONTROL,
  GLOBCAGE_ERROR_CODES.NUL_BYTE,
  GLOBCAGE_ERROR_CODES.UNPAIRED_SURROGATE,
  GLOBCAGE_ERROR_CODES.TRAVERSAL
]);

export function filterPaths(patternOrCompiled, candidates, options) {
  if (!Array.isArray(candidates)) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TYPE, 'candidate paths must be an array of strings', { detail: { type: typeof candidates } });
  }
  const compiledInput = isCompiledGlob(patternOrCompiled);
  if (compiledInput) validateCompiledInput(patternOrCompiled);
  const policy = resolvePolicy(options || (compiledInput ? patternOrCompiled.policyConfig || patternOrCompiled.policy : undefined));
  if (candidates.length > policy.maxCandidates) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.TOO_MANY_CANDIDATES, 'candidate path count exceeds policy budget', { detail: { count: candidates.length, maximum: policy.maxCandidates } });
  }
  const compiled = compiledInput ? patternOrCompiled : compileGlob(patternOrCompiled, policy);
  validateCompiledInput(compiled);
  const output = [];
  for (const candidate of candidates) {
    try {
      if (matchCompiled(compiled, candidate, policy)) output.push(candidate);
    } catch (error) {
      if (error instanceof GlobCageError && CANDIDATE_VALIDATION_ERROR_CODES.has(error.code)) continue;
      throw error;
    }
  }
  return deepFreeze(output);
}
