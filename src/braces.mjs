import { GLOBCAGE_ERROR_CODES, GlobCageError } from './errors.mjs';
import { resolvePolicy } from './policy.mjs';
import { bidiOrLineControlOffset, controlCharacterOffset, deepFreeze, firstUnpairedSurrogateOffset, utf8ByteLength } from './utils.mjs';

function braceError(code, message, offset, detail) {
  return new GlobCageError(code, message, { offset, detail });
}

function appendLiteral(nodes, buffer) {
  if (buffer.value.length > 0) {
    nodes.push({ type: 'literal', text: buffer.value });
    buffer.value = '';
  }
}

function parseIntegerToken(text) {
  if (!/^[+-]?[0-9]+$/.test(text)) return null;
  const value = Number(text);
  if (!Number.isSafeInteger(value)) return null;
  return value;
}

function parseSequenceBody(body) {
  const parts = body.split('..');
  if (parts.length !== 2 && parts.length !== 3) return null;
  if (parts.some((part) => part.length === 0)) return null;
  const first = parts[0];
  const second = parts[1];
  const stepText = parts.length === 3 ? parts[2] : null;
  const numericFirst = parseIntegerToken(first);
  const numericSecond = parseIntegerToken(second);
  if (numericFirst !== null && numericSecond !== null) {
    const step = stepText === null ? null : parseIntegerToken(stepText);
    if (stepText !== null && step === null) return { error: 'numeric sequence step is not a safe integer' };
    return { kind: 'numeric', firstRaw: first, secondRaw: second, first: numericFirst, second: numericSecond, step };
  }
  if (first.length === 1 && second.length === 1 && /[A-Za-z]/.test(first) && /[A-Za-z]/.test(second)) {
    const step = stepText === null ? null : parseIntegerToken(stepText);
    if (stepText !== null && step === null) return { error: 'alpha sequence step is not a safe integer' };
    return { kind: 'alpha', firstRaw: first, secondRaw: second, first: first.charCodeAt(0), second: second.charCodeAt(0), step };
  }
  return null;
}

function sequenceInfo(body, offset, policy) {
  const parsed = parseSequenceBody(body);
  if (parsed === null) return null;
  if (parsed.error) {
    throw braceError(GLOBCAGE_ERROR_CODES.BRACE_RANGE_SYNTAX, parsed.error, offset, { body });
  }
  if (parsed.step === 0) {
    throw braceError(GLOBCAGE_ERROR_CODES.BRACE_RANGE_SYNTAX, 'brace sequence step must not be zero', offset, { body });
  }
  if (parsed.kind === 'alpha') {
    const firstLower = parsed.firstRaw >= 'a' && parsed.firstRaw <= 'z';
    const secondLower = parsed.secondRaw >= 'a' && parsed.secondRaw <= 'z';
    if (firstLower !== secondLower) {
      throw braceError(GLOBCAGE_ERROR_CODES.BRACE_RANGE_SYNTAX, 'alpha brace sequence endpoints must use the same case', offset, { body });
    }
  }
  const direction = parsed.second >= parsed.first ? 1 : -1;
  const step = Math.abs(parsed.step === null ? direction : parsed.step) * direction;
  const count = Math.floor((parsed.second - parsed.first) / step) + 1;
  if (!Number.isSafeInteger(count) || count < 1) {
    throw braceError(GLOBCAGE_ERROR_CODES.BRACE_RANGE_SYNTAX, 'brace sequence does not form a finite ordered range', offset, { body });
  }
  if (count > policy.maxRangeSpan) {
    throw braceError(GLOBCAGE_ERROR_CODES.BRACE_RANGE_SPAN, 'brace sequence span exceeds policy budget', offset, { count, maximum: policy.maxRangeSpan });
  }
  return { ...parsed, step, count };
}

function numericWidth(raw) {
  return raw.length;
}

function formatSequenceValue(info, value) {
  if (info.kind === 'alpha') return String.fromCharCode(value);
  const negative = value < 0;
  let digits = String(Math.abs(value));
  const firstWidth = numericWidth(info.firstRaw);
  const secondWidth = numericWidth(info.secondRaw);
  const firstPadded = info.firstRaw.replace(/^[+-]/, '').startsWith('0') && info.firstRaw.replace(/^[+-]/, '').length > 1;
  const secondPadded = info.secondRaw.replace(/^[+-]/, '').startsWith('0') && info.secondRaw.replace(/^[+-]/, '').length > 1;
  if (firstPadded || secondPadded) {
    const width = Math.max(firstWidth, secondWidth) - (negative ? 1 : 0);
    while (digits.length < width) digits = '0' + digits;
  }
  return (negative ? '-' : '') + digits;
}

function expandSequence(info) {
  const output = [];
  let value = info.first;
  for (let index = 0; index < info.count; index += 1) {
    output.push(formatSequenceValue(info, value));
    value += info.step;
  }
  return output;
}

function parseGroup(text, openIndex, policy, depth) {
  if (depth > policy.maxBraceDepth) {
    throw braceError(GLOBCAGE_ERROR_CODES.BRACE_DEPTH, 'nested brace depth exceeds policy budget', openIndex, { depth, maximum: policy.maxBraceDepth });
  }
  const alternatives = [];
  let current = [];
  const buffer = { value: '' };
  let sawComma = false;
  let index = openIndex + 1;
  while (index < text.length) {
    const char = text[index];
    if (char === '\\') {
      if (index + 1 >= text.length) {
        throw braceError(GLOBCAGE_ERROR_CODES.ESCAPE_SYNTAX, 'backslash escape reaches the end of the pattern', index);
      }
      buffer.value += char + text[index + 1];
      index += 2;
      continue;
    }
    if (char === '{') {
      appendLiteral(current, buffer);
      const nested = parseGroup(text, index, policy, depth + 1);
      current.push(nested.node);
      index = nested.end;
      continue;
    }
    if (char === ',') {
      appendLiteral(current, buffer);
      alternatives.push(current);
      current = [];
      sawComma = true;
      index += 1;
      continue;
    }
    if (char === '}') {
      appendLiteral(current, buffer);
      alternatives.push(current);
      const node = {
        type: 'group',
        alternatives,
        offset: openIndex,
        depth,
        hasComma: sawComma,
        sequence: null
      };
      if (!sawComma && alternatives.length === 1 && alternatives[0].length === 1 && alternatives[0][0].type === 'literal') {
        const body = alternatives[0][0].text;
        node.sequence = sequenceInfo(body, openIndex, policy);
      }
      if (!sawComma && node.sequence === null) {
        throw braceError(GLOBCAGE_ERROR_CODES.BRACE_SYNTAX, 'brace group has neither comma alternatives nor a valid sequence', openIndex);
      }
      return { node, end: index + 1 };
    }
    buffer.value += char;
    index += 1;
  }
  throw braceError(GLOBCAGE_ERROR_CODES.BRACE_SYNTAX, 'opening brace has no matching closing brace', openIndex);
}

export function parseBracePattern(text, policyInput) {
  const policy = resolvePolicy(policyInput);
  const nodes = [];
  const buffer = { value: '' };
  let index = 0;
  while (index < text.length) {
    const char = text[index];
    if (char === '\\') {
      if (index + 1 >= text.length) {
        throw braceError(GLOBCAGE_ERROR_CODES.ESCAPE_SYNTAX, 'backslash escape reaches the end of the pattern', index);
      }
      buffer.value += char + text[index + 1];
      index += 2;
      continue;
    }
    if (char === '{') {
      appendLiteral(nodes, buffer);
      const parsed = parseGroup(text, index, policy, 1);
      nodes.push(parsed.node);
      index = parsed.end;
      continue;
    }
    if (char === '}') {
      throw braceError(GLOBCAGE_ERROR_CODES.BRACE_SYNTAX, 'closing brace has no matching opening brace', index);
    }
    buffer.value += char;
    index += 1;
  }
  appendLiteral(nodes, buffer);
  return { nodes, policy };
}

function multiplyCount(left, right, offset, policy) {
  if (left !== 0 && right > Math.floor((policy.maxExpansions + 1) / left)) {
    throw braceError(GLOBCAGE_ERROR_CODES.BRACE_EXPANSION_LIMIT, 'brace expansion count exceeds policy budget before allocation', offset, { maximum: policy.maxExpansions });
  }
  const value = left * right;
  if (value > policy.maxExpansions) {
    throw braceError(GLOBCAGE_ERROR_CODES.BRACE_EXPANSION_LIMIT, 'brace expansion count exceeds policy budget before allocation', offset, { count: value, maximum: policy.maxExpansions });
  }
  return value;
}

function concatCount(nodes, policy) {
  let count = 1;
  for (const node of nodes) count = multiplyCount(count, nodeCount(node, policy), node.offset || 0, policy);
  return count;
}

function nodeCount(node, policy) {
  if (node.type === 'literal') return 1;
  if (node.sequence !== null) return node.sequence.count;
  let total = 0;
  for (const alternative of node.alternatives) {
    total += concatCount(alternative, policy);
    if (total > policy.maxExpansions) {
      throw braceError(GLOBCAGE_ERROR_CODES.BRACE_EXPANSION_LIMIT, 'brace expansion count exceeds policy budget before allocation', node.offset, { count: total, maximum: policy.maxExpansions });
    }
  }
  return Math.max(1, total);
}

function expandConcat(nodes, policy) {
  let output = [''];
  for (const node of nodes) {
    const pieces = expandNode(node, policy);
    if (output.length * pieces.length > policy.maxExpansions) {
      throw braceError(GLOBCAGE_ERROR_CODES.BRACE_EXPANSION_LIMIT, 'brace expansion count exceeds policy budget before allocation', node.offset || 0, { maximum: policy.maxExpansions });
    }
    const next = [];
    for (const prefix of output) {
      for (const piece of pieces) next.push(prefix + piece);
    }
    output = next;
  }
  return output;
}

function expandNode(node, policy) {
  if (node.type === 'literal') return [node.text];
  if (node.sequence !== null) return expandSequence(node.sequence);
  const output = [];
  for (const alternative of node.alternatives) {
    for (const value of expandConcat(alternative, policy)) {
      output.push(value);
      if (output.length > policy.maxExpansions) {
        throw braceError(GLOBCAGE_ERROR_CODES.BRACE_EXPANSION_LIMIT, 'brace expansion count exceeds policy budget before allocation', node.offset, { maximum: policy.maxExpansions });
      }
    }
  }
  return output;
}

function validateExpansionInput(pattern, policy) {
  if (typeof pattern !== 'string') {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TYPE, 'glob pattern must be a string', { detail: { type: typeof pattern } });
  }
  const bytes = utf8ByteLength(pattern);
  if (bytes > policy.maxPatternLength) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TOO_LONG, 'glob pattern UTF-8 byte length exceeds policy budget', { detail: { bytes, maximum: policy.maxPatternLength } });
  }
  const nul = pattern.indexOf('\0');
  if (nul !== -1) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.NUL_BYTE, 'glob pattern contains a NUL byte', { offset: nul });
  }
  const control = controlCharacterOffset(pattern);
  if (control !== -1) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER, 'glob pattern contains a control character', { offset: control });
  }
  const bidi = bidiOrLineControlOffset(pattern);
  if (bidi !== -1) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.BIDI_CONTROL, 'glob pattern contains a bidirectional or line-separator control character', { offset: bidi });
  }
  const surrogate = firstUnpairedSurrogateOffset(pattern);
  if (surrogate !== -1) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.UNPAIRED_SURROGATE, 'glob pattern contains an unpaired Unicode surrogate', { offset: surrogate });
  }
}

export function analyzeBraceExpansion(pattern, policyInput) {
  const policy = resolvePolicy(policyInput);
  validateExpansionInput(pattern, policy);
  const parsed = parseBracePattern(pattern, policy);
  const count = concatCount(parsed.nodes, policy);
  let depth = 0;
  const stack = [...parsed.nodes];
  while (stack.length > 0) {
    const node = stack.pop();
    if (node.type !== 'group') continue;
    depth = Math.max(depth, node.depth);
    for (const alternative of node.alternatives) stack.push(...alternative);
  }
  return deepFreeze({ input: pattern, expansionCount: count, depth, nodes: parsed.nodes, policy: policy.name });
}

export function expandBraces(pattern, policyInput) {
  const policy = resolvePolicy(policyInput);
  validateExpansionInput(pattern, policy);
  if (!policy.braceExpansion) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.BRACE_DISABLED, 'brace expansion is disabled by policy');
  }
  const parsed = parseBracePattern(pattern, policy);
  concatCount(parsed.nodes, policy);
  return deepFreeze(expandConcat(parsed.nodes, policy));
}
