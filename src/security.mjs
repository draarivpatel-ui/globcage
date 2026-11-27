import { GLOBCAGE_ERROR_CODES, GLOBCAGE_SEVERITY } from './errors.mjs';
import {
  bidiOrLineControlOffset,
  controlCharacterOffset,
  firstUnpairedSurrogateOffset,
  makeFinding,
  normalizeSeparators,
  pushFinding,
  utf8ByteLength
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

export function percentDecodeRepeated(text, rounds) {
  const maximum = rounds === undefined ? text.length : Math.max(0, Math.min(rounds, text.length));
  let current = text;
  for (let round = 0; round < maximum; round += 1) {
    const next = percentDecodeOnce(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

function windowsTrailingParentSegment(segment) {
  return segment === '..' || /^\.{2}[. ]+$/.test(segment);
}

function hasTraversalSegment(text) {
  const normalized = normalizeSeparators(text);
  return normalized.split('/').some((segment) => windowsTrailingParentSegment(segment));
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

function uniqueForms(values) {
  return Object.freeze(Array.from(new Set(values)));
}

function firstMapped(forms, mapper) {
  for (const form of forms) {
    const value = mapper(form);
    if (value !== null && value !== false) return value;
  }
  return null;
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
  const patternBytes = utf8ByteLength(pattern);
  if (patternBytes > policy.maxPatternLength) {
    push(GLOBCAGE_ERROR_CODES.INPUT_TOO_LONG, GLOBCAGE_SEVERITY.HIGH, 'glob pattern UTF-8 byte length exceeds policy budget', { detail: { bytes: patternBytes, maximum: policy.maxPatternLength } });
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
  const decodedRaw = percentDecodeRepeated(pattern);
  const decoded = normalizeSeparators(decodedRaw);
  const separatorForms = uniqueForms([pattern, windowsNormalized, decoded]);
  const directForms = uniqueForms([pattern, decodedRaw]);

  if (nul === -1 && decoded.includes('\0')) {
    push(GLOBCAGE_ERROR_CODES.NUL_BYTE, GLOBCAGE_SEVERITY.CRITICAL, 'percent-encoded glob input decodes to a NUL byte', { detail: { encoded: true } });
  }
  const decodedControl = controlCharacterOffset(decoded);
  if (control === -1 && decodedControl !== -1) {
    push(GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER, GLOBCAGE_SEVERITY.HIGH, 'percent-encoded glob input decodes to a control character', { detail: { encoded: true } });
  }

  const rawTraversal = hasTraversalSegment(pattern) || hasTraversalSegment(windowsNormalized);
  const decodedTraversal = hasTraversalSegment(decoded);
  if (rawTraversal || decodedTraversal) {
    const encoded = !rawTraversal && decodedTraversal;
    push(
      encoded ? GLOBCAGE_ERROR_CODES.ENCODED_TRAVERSAL : GLOBCAGE_ERROR_CODES.TRAVERSAL,
      severityFor(policy.allowTraversal),
      encoded ? 'percent-encoded glob segments decode to parent directory traversal' : 'glob pattern contains a parent directory traversal segment',
      { detail: { encoded } }
    );
  }

  const hasDevicePath = separatorForms.some((form) => form.startsWith('//?/') || form.startsWith('//./'));
  const hasUncPath = separatorForms.some((form) => looksLikeUncPath(form) || form.startsWith('//'));
  const hasDrivePath = separatorForms.some((form) => driveLike(form));
  const hasAbsolutePath = directForms.some((form) => form.startsWith('/'));
  if (hasDevicePath) {
    push(GLOBCAGE_ERROR_CODES.DEVICE_PATH, severityFor(policy.allowUNC), 'glob pattern uses a Windows device path namespace');
  } else if (hasUncPath) {
    push(GLOBCAGE_ERROR_CODES.UNC_PATH, severityFor(policy.allowUNC), 'glob pattern uses a UNC or server-share path');
  } else if (hasDrivePath) {
    push(GLOBCAGE_ERROR_CODES.WINDOWS_DRIVE_PATH, severityFor(policy.allowWindowsDrive), 'glob pattern uses a Windows drive-letter path');
  } else if (hasAbsolutePath) {
    push(GLOBCAGE_ERROR_CODES.ABSOLUTE_PATH, severityFor(policy.allowAbsolute), 'glob pattern is an absolute path');
  }

  const tildeForm = firstMapped(directForms, (form) => {
    const firstSegment = form.split('/')[0] || '';
    return firstSegment === '~' || firstSegment.startsWith('~') ? firstSegment : null;
  });
  if (tildeForm !== null) {
    push(GLOBCAGE_ERROR_CODES.TILDE_EXPANSION, severityFor(policy.allowTilde), 'glob pattern can invoke home-directory tilde expansion');
  }

  if (!policy.allowBroadWildcard && isBroadOnlyPattern(pattern)) {
    push(GLOBCAGE_ERROR_CODES.BROAD_WILDCARD, GLOBCAGE_SEVERITY.HIGH, 'glob pattern is an unbounded broad wildcard');
  }

  const dotfile = firstMapped(separatorForms, (form) => firstDotfileSegment(form));
  if (!policy.allowDotfiles && dotfile !== null) {
    push(GLOBCAGE_ERROR_CODES.DOTFILE_DENIED, GLOBCAGE_SEVERITY.HIGH, 'glob pattern explicitly addresses a hidden dotfile path', { offset: dotfile.offset, detail: { segment: dotfile.segment } });
  }

  const secret = firstMapped(separatorForms, (form) => secretSegmentFinding(form));
  if (policy.protectSecrets && secret !== null) {
    push(GLOBCAGE_ERROR_CODES.SECRET_FILE, GLOBCAGE_SEVERITY.CRITICAL, 'glob pattern explicitly addresses a credential, key, or secret-file location', { detail: { segment: secret } });
  }
}
