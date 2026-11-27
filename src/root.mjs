import { existsSync, realpathSync } from 'node:fs';
import { GLOBCAGE_ERROR_CODES, GlobCageError } from './errors.mjs';
import { compileGlob, isCompiledGlob, matchCompiled } from './matcher.mjs';
import { resolvePolicy } from './policy.mjs';
import { percentDecodeRepeated } from './security.mjs';
import { bidiOrLineControlOffset, controlCharacterOffset, deepFreeze, firstUnpairedSurrogateOffset, normalizeSeparators, utf8ByteLength } from './utils.mjs';

function isDrivePrefix(text) {
  return text.length >= 2 && ((text[0] >= 'a' && text[0] <= 'z') || (text[0] >= 'A' && text[0] <= 'Z')) && text[1] === ':';
}

function isAbsoluteLexical(text) {
  return text.startsWith('/') || (isDrivePrefix(text) && text[2] === '/');
}

function normalizeAbsoluteLexical(input) {
  const text = normalizeSeparators(input);
  const unc = text.startsWith('//');
  const drive = isDrivePrefix(text);
  if (!unc && !drive && !text.startsWith('/')) return null;
  let prefix = '';
  let rest = text;
  if (unc) {
    prefix = '/';
    rest = text.slice(1);
  } else if (drive) {
    if (text[2] !== '/') return null;
    prefix = text.slice(0, 2);
    rest = text.slice(2);
  }
  const output = [];
  for (const segment of rest.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      output.pop();
      continue;
    }
    output.push(segment);
  }
  const joined = output.join('/');
  if (unc) return '/' + '/' + joined;
  if (drive) return prefix + '/' + joined;
  return '/' + joined;
}

function windowsTrailingParentSegment(segment) {
  return /^\.{2}[. ]+$/.test(segment);
}

function hasParentForm(path) {
  return normalizeSeparators(path).split('/').some((segment) => segment === '..' || windowsTrailingParentSegment(segment));
}

function cleanCandidateInput(path, policy) {
  if (typeof path !== 'string' || path.length === 0) return false;
  if (utf8ByteLength(path) > policy.maxPathLength) return false;
  if (path.includes('\0')) return false;
  if (controlCharacterOffset(path) !== -1) return false;
  if (bidiOrLineControlOffset(path) !== -1) return false;
  if (firstUnpairedSurrogateOffset(path) !== -1) return false;
  const normalized = normalizeSeparators(path);
  if (isDrivePrefix(normalized) && normalized[2] !== '/') return false;
  const decoded = percentDecodeRepeated(path);
  const decodedNormalized = normalizeSeparators(decoded);
  if (hasParentForm(path) || hasParentForm(decoded)) return false;
  if (normalized.split('/').length !== decodedNormalized.split('/').length) return false;
  return true;
}

function pathParent(path) {
  const index = path.lastIndexOf('/');
  if (index <= 0) return path.startsWith('/') ? '/' : null;
  return path.slice(0, index);
}

function realishPath(path) {
  let current = path;
  const suffix = [];
  for (let depth = 0; depth < 256; depth += 1) {
    if (existsSync(current)) {
      try {
        let real = normalizeSeparators(realpathSync(current));
        for (let index = suffix.length - 1; index >= 0; index -= 1) real += '/' + suffix[index];
        return normalizeAbsoluteLexical(real);
      } catch {
        return null;
      }
    }
    const parent = pathParent(current);
    if (parent === null || parent === current) return null;
    const finalSlash = current.lastIndexOf('/');
    suffix.push(current.slice(finalSlash + 1));
    current = parent;
  }
  return null;
}

function sameOrInside(root, candidate, caseSensitive) {
  let rootCompare = root;
  let candidateCompare = candidate;
  if (!caseSensitive) {
    rootCompare = rootCompare.toLowerCase();
    candidateCompare = candidateCompare.toLowerCase();
  }
  if (candidateCompare === rootCompare) return true;
  const prefix = rootCompare.endsWith('/') ? rootCompare : rootCompare + '/';
  return candidateCompare.startsWith(prefix);
}

function relativeToRoot(root, candidate) {
  if (candidate === root) return '';
  const prefix = root.endsWith('/') ? root : root + '/';
  return candidate.startsWith(prefix) ? candidate.slice(prefix.length) : null;
}

function validateRoot(rootDir) {
  if (typeof rootDir !== 'string' || rootDir.length === 0) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.ROOT_INVALID, 'root directory must be a non-empty string');
  }
  if (utf8ByteLength(rootDir) > 4096 || rootDir.includes('\0') || controlCharacterOffset(rootDir) !== -1 || bidiOrLineControlOffset(rootDir) !== -1 || firstUnpairedSurrogateOffset(rootDir) !== -1) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.ROOT_INVALID, 'root directory contains a NUL, control, or invalid Unicode character');
  }
  const normalized = normalizeAbsoluteLexical(rootDir);
  if (normalized !== null) {
    const lowered = normalized.toLowerCase();
    if (lowered.startsWith('//./') || lowered.startsWith('//?/')) {
      throw new GlobCageError(GLOBCAGE_ERROR_CODES.ROOT_INVALID, 'root directory must not use a Windows device namespace path');
    }
  }
  if (normalized === null) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.ROOT_INVALID, 'root directory must be an absolute POSIX, Windows drive, or UNC path');
  }
  return normalized;
}

function containment(root, candidate, policy) {
  if (!cleanCandidateInput(candidate, policy)) return null;
  const normalizedInput = normalizeSeparators(candidate);
  const rawHasParent = normalizedInput.split('/').includes('..');
  if (rawHasParent) return null;
  const absoluteInput = isAbsoluteLexical(normalizedInput);
  const joined = absoluteInput ? normalizedInput : (root.endsWith('/') ? root + normalizedInput : root + '/' + normalizedInput);
  const lexical = normalizeAbsoluteLexical(joined);
  if (lexical === null || !sameOrInside(root, lexical, policy.caseSensitive)) return null;
  let effectiveRoot = root;
  let effectiveCandidate = lexical;
  if (policy.realpath) {
    const realRoot = realishPath(root);
    const realCandidate = realishPath(lexical);
    if (realRoot !== null) effectiveRoot = realRoot;
    if (realCandidate === null) return null;
    effectiveCandidate = realCandidate;
    if (!sameOrInside(effectiveRoot, effectiveCandidate, policy.caseSensitive)) return null;
  }
  const relative = relativeToRoot(root, lexical);
  if (relative === null || relative.includes('\0')) return null;
  return { lexical, relative };
}

export function isPathWithinRoot(rootDir, candidate, options) {
  const policy = resolvePolicy(options);
  const root = validateRoot(rootDir);
  return containment(root, candidate, policy) !== null;
}

export function matchWithinRoot(rootDir, patternOrCompiled, candidatePaths, options) {
  const policy = resolvePolicy(options || (isCompiledGlob(patternOrCompiled) ? patternOrCompiled.policyConfig || patternOrCompiled.policy : undefined));
  const root = validateRoot(rootDir);
  if (!Array.isArray(candidatePaths)) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INPUT_TYPE, 'candidate paths must be an array of strings', { detail: { type: typeof candidatePaths } });
  }
  if (candidatePaths.length > policy.maxCandidates) {
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.TOO_MANY_CANDIDATES, 'candidate path count exceeds policy budget', { detail: { count: candidatePaths.length, maximum: policy.maxCandidates } });
  }
  const compiled = isCompiledGlob(patternOrCompiled) ? patternOrCompiled : compileGlob(patternOrCompiled, policy);
  const matches = [];
  for (const candidate of candidatePaths) {
    const contained = containment(root, candidate, policy);
    if (contained === null || contained.relative === '') continue;
    try {
      if (matchCompiled(compiled, contained.relative, policy)) matches.push(candidate);
    } catch {
      continue;
    }
  }
  return deepFreeze(matches);
}
