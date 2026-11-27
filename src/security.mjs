import { GLOBCAGE_ERROR_CODES, GLOBCAGE_SEVERITY } from './errors.mjs';
import {
  bidiOrLineControlOffset,
  controlCharacterOffset,
  firstUnpairedSurrogateOffset,
  makeFinding,
  normalizeSeparators,
  pushFinding
} from './utils.mjs';

function driveLike(text) {
  return text.length >= 2 && ((text[0] >= 'a' && text[0] <= 'z') || (text[0] >= 'A' && text[0] <= 'Z')) && text[1] === ':';
}

function percentDecodeOnce(text) {
  let output = '';
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === '%' && index + 2 < text.length) {
      const hex = text.slice(index + 1, index + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        output += String.fromCharCode(Number.parseInt(hex, 16));
        index += 2;
        continue;
      }
    }
    output += text[index];
  }
  return output;
}

export function percentDecodeRepeated(text, rounds = 3) {
  let current = text;
  for (let round = 0; round < rounds; round += 1) {
    const next = percentDecodeOnce(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

function hasTraversalSegment(text) {
  const normalized = normalizeSeparators(text);
  return normalized.split('/').some((segment) => segment === '..');
}

function isBroadOnlyPattern(text) {
  const normalized = normalizeSeparators(text).replace(/^!/, '').replace(/^\/+/, '').replace(/\/+$/, '');
  return normalized === '*' || normalized === '**' || normalized === '**/*' || normalized === '**/**' || normalized === '**/**/**';
}

function firstDotfileSegment(text) {
  const normalized = normalizeSeparators(text);
  const segments = normalized.split('/');
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index];
    if (segment.length > 1 && segment[0] === '.' && segment !== '..') {
      let offset = 0;
      for (let part = 0; part < index; part += 1) offset += segments[part].length + 1;
      return { segment, offset };
    }
  }
  return null;
}

function secretSegmentFinding(text) {
  const normalized = normalizeSeparators(text).toLowerCase();
  const segments = normalized.split('/').filter((segment) => segment.length > 0);
  for (const segment of segments) {
    if (segment === '.git' || segment === '.ssh' || segment === '.aws' || segment === 'secrets') return segment;
    if (segment === '.env' || segment.startsWith('.env.')) return segment;
    if (segment === 'id_rsa' || segment === 'id_dsa' || segment === 'id_ecdsa' || segment === 'id_ed25519') return segment;
    if (segment.endsWith('.pem') || segment.endsWith('.key') || segment.endsWith('.p12') || segment.endsWith('.pfx')) return segment;
  }
  return null;
}

function looksLikeUncPath(pattern) {
  const slash = '\\';
  if (pattern[0] !== slash || pattern[1] !== slash) return false;
  if ((pattern[2] === '?' || pattern[2] === '.') && pattern[3] === slash) return true;
  let index = 2;
  while (index < pattern.length && pattern[index] !== slash && pattern[index] !== '/') index += 1;
  return index > 2 && index < pattern.length;
}

export function scanPatternLexical(pattern, policy, findings, state) {
  const push = (code, severity, message, extras = {}) => {
    pushFinding(findings, makeFinding(code, severity, message, extras), policy.maxFindings, state);
  };
  const severityFor = (allowed) => allowed ? GLOBCAGE_SEVERITY.MEDIUM : GLOBCAGE_SEVERITY.HIGH;

  if (typeof pattern !== 'string') {
    push(GLOBCAGE_ERROR_CODES.INPUT_TYPE, GLOBCAGE_SEVERITY.CRITICAL, 'glob pattern must be a string', { detail: { type: typeof pattern } });
    return;
  }
  if (pattern.length > policy.maxPatternLength) {
    push(GLOBCAGE_ERROR_CODES.INPUT_TOO_LONG, GLOBCAGE_SEVERITY.HIGH, 'glob pattern length exceeds policy budget', { detail: { length: pattern.length, maximum: policy.maxPatternLength } });
  }
  const nul = pattern.indexOf('\0');
  if (nul !== -1) {
    push(GLOBCAGE_ERROR_CODES.NUL_BYTE, GLOBCAGE_SEVERITY.CRITICAL, 'glob pattern contains a NUL byte', { offset: nul });
  }
  const control = controlCharacterOffset(pattern);
  if (control !== -1) {
    push(GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER, GLOBCAGE_SEVERITY.HIGH, 'glob pattern contains a control character', { offset: control });
  }
  const bidi = bidiOrLineControlOffset(pattern);
  if (bidi !== -1) {
    push(GLOBCAGE_ERROR_CODES.BIDI_CONTROL, GLOBCAGE_SEVERITY.HIGH, 'glob pattern contains a bidirectional or line-separator control character', { offset: bidi });
  }
  const surrogate = firstUnpairedSurrogateOffset(pattern);
  if (surrogate !== -1) {
    push(GLOBCAGE_ERROR_CODES.UNPAIRED_SURROGATE, GLOBCAGE_SEVERITY.HIGH, 'glob pattern contains an unpaired Unicode surrogate', { offset: surrogate });
  }

  const windowsNormalized = normalizeSeparators(pattern);
  const normalized = pattern;
  const decoded = normalizeSeparators(percentDecodeRepeated(pattern));
  if (hasTraversalSegment(pattern) || hasTraversalSegment(windowsNormalized) || hasTraversalSegment(decoded)) {
    const encoded = !hasTraversalSegment(pattern) && !hasTraversalSegment(windowsNormalized) && hasTraversalSegment(decoded);
    push(
      encoded ? GLOBCAGE_ERROR_CODES.ENCODED_TRAVERSAL : GLOBCAGE_ERROR_CODES.TRAVERSAL,
      severityFor(policy.allowTraversal),
      encoded ? 'percent-encoded glob segments decode to parent directory traversal' : 'glob pattern contains a parent directory traversal segment',
      { detail: { encoded } }
    );
  }

  if (windowsNormalized.startsWith('//?/') || windowsNormalized.startsWith('//./')) {
    push(GLOBCAGE_ERROR_CODES.DEVICE_PATH, severityFor(policy.allowUNC), 'glob pattern uses a Windows device path namespace');
  } else if (looksLikeUncPath(pattern) || pattern.startsWith('//')) {
    push(GLOBCAGE_ERROR_CODES.UNC_PATH, severityFor(policy.allowUNC), 'glob pattern uses a UNC or server-share path');
  } else if (driveLike(pattern) || driveLike(windowsNormalized)) {
    push(GLOBCAGE_ERROR_CODES.WINDOWS_DRIVE_PATH, severityFor(policy.allowWindowsDrive), 'glob pattern uses a Windows drive-letter path');
  } else if (pattern.startsWith('/')) {
    push(GLOBCAGE_ERROR_CODES.ABSOLUTE_PATH, severityFor(policy.allowAbsolute), 'glob pattern is an absolute path');
  }

  const firstSegment = normalized.split('/')[0] || '';
  if (firstSegment === '~' || firstSegment.startsWith('~')) {
    push(GLOBCAGE_ERROR_CODES.TILDE_EXPANSION, severityFor(policy.allowTilde), 'glob pattern can invoke home-directory tilde expansion');
  }

  if (!policy.allowBroadWildcard && isBroadOnlyPattern(pattern)) {
    push(GLOBCAGE_ERROR_CODES.BROAD_WILDCARD, GLOBCAGE_SEVERITY.HIGH, 'glob pattern is an unbounded broad wildcard');
  }

  const dotfile = firstDotfileSegment(pattern);
  if (!policy.allowDotfiles && dotfile !== null) {
    push(GLOBCAGE_ERROR_CODES.DOTFILE_DENIED, GLOBCAGE_SEVERITY.HIGH, 'glob pattern explicitly addresses a hidden dotfile path', { offset: dotfile.offset, detail: { segment: dotfile.segment } });
  }

  const secret = secretSegmentFinding(pattern);
  if (policy.protectSecrets && secret !== null) {
    push(GLOBCAGE_ERROR_CODES.SECRET_FILE, GLOBCAGE_SEVERITY.CRITICAL, 'glob pattern explicitly addresses a credential, key, or secret-file location', { detail: { segment: secret } });
  }
}
