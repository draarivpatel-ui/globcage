import { GLOBCAGE_ERROR_CODES, GlobCageError } from './errors.mjs';
import { resolvePolicy } from './policy.mjs';
import { bidiOrLineControlOffset, controlCharacterOffset, firstUnpairedSurrogateOffset, utf8ByteLength } from './utils.mjs';

const ESCAPED_CHARS = new Set(['*', '?', '[', ']', '{', '}', '(', ')', '!', '@', '+', '\\', '#', '~']);

export function escapeGlob(literal, options) {
  const policy = resolvePolicy(options);
  if (typeof literal !== 'string') {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TYPE, 'literal path segment must be a string', { detail: { type: typeof literal } });
  }
  const bytes = utf8ByteLength(literal);
  if (bytes > policy.maxComponentLength) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.COMPONENT_TOO_LONG, 'literal path segment UTF-8 byte length exceeds policy budget', { detail: { bytes, maximum: policy.maxComponentLength } });
  }
  if (literal.includes('/')) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INVALID_OPTIONS, 'escapeGlob accepts one path segment, not a separated path');
  }
  const nul = literal.indexOf('\0');
  if (nul !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.NUL_BYTE, 'literal path segment contains a NUL byte', { offset: nul });
  const control = controlCharacterOffset(literal);
  if (control !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER, 'literal path segment contains a control character', { offset: control });
  const bidi = bidiOrLineControlOffset(literal);
  if (bidi !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.BIDI_CONTROL, 'literal path segment contains a bidirectional or line-separator control character', { offset: bidi });
  const surrogate = firstUnpairedSurrogateOffset(literal);
  if (surrogate !== -1) throw new GlobCageError(GLOBCAGE_ERROR_CODES.UNPAIRED_SURROGATE, 'literal path segment contains an unpaired Unicode surrogate', { offset: surrogate });
  let output = '';
  for (const char of literal) {
    if (ESCAPED_CHARS.has(char)) output += '\\';
    output += char;
  }
  return output;
}
