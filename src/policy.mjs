import { GLOBCAGE_ERROR_CODES, GlobCageError } from './errors.mjs';
import { deepFreeze, hasDangerousKey, integerInRange, isPlainObject, nullObject } from './utils.mjs';

const NUMERIC_KEYS = Object.freeze([
  'maxPatternLength',
  'maxPathLength',
  'maxSegments',
  'maxComponentLength',
  'maxCandidates',
  'maxBraceDepth',
  'maxExpansions',
  'maxRangeSpan',
  'maxGlobstars',
  'maxExtglobDepth',
  'maxExtglobAlternatives',
  'maxStates',
  'maxSteps',
  'maxFindings'
]);

const BOOLEAN_KEYS = Object.freeze([
  'dot',
  'extglob',
  'braceExpansion',
  'gitignore',
  'negation',
  'caseSensitive',
  'normalizeSeparators',
  'allowTraversal',
  'allowAbsolute',
  'allowWindowsDrive',
  'allowUNC',
  'allowTilde',
  'allowBroadWildcard',
  'allowDotfiles',
  'protectSecrets',
  'realpath'
]);

const ALLOWED_KEYS = Object.freeze(['name', 'policy', ...NUMERIC_KEYS, ...BOOLEAN_KEYS]);

function basePolicy(name, values) {
  const policy = nullObject();
  policy.name = name;
  Object.assign(policy, values);
  return deepFreeze(policy);
}

const COMMON = Object.freeze({
  maxPatternLength: 1024,
  maxPathLength: 4096,
  maxSegments: 128,
  maxComponentLength: 1024,
  maxCandidates: 4096,
  maxBraceDepth: 6,
  maxExpansions: 256,
  maxRangeSpan: 1000,
  maxGlobstars: 4,
  maxExtglobDepth: 4,
  maxExtglobAlternatives: 16,
  maxStates: 4096,
  maxSteps: 200000,
  maxFindings: 100,
  dot: false,
  extglob: true,
  braceExpansion: true,
  gitignore: false,
  negation: false,
  caseSensitive: true,
  normalizeSeparators: true,
  allowTraversal: false,
  allowAbsolute: false,
  allowWindowsDrive: false,
  allowUNC: false,
  allowTilde: false,
  allowBroadWildcard: true,
  allowDotfiles: true,
  protectSecrets: true,
  realpath: true
});

export const GLOBCAGE_POLICY_PRESETS = deepFreeze({
  strict: basePolicy('strict', {
    ...COMMON,
    maxPatternLength: 512,
    maxPathLength: 2048,
    maxSegments: 64,
    maxComponentLength: 512,
    maxCandidates: 2048,
    maxBraceDepth: 4,
    maxExpansions: 64,
    maxRangeSpan: 256,
    maxGlobstars: 2,
    maxExtglobDepth: 0,
    maxExtglobAlternatives: 0,
    maxStates: 2048,
    maxSteps: 100000,
    extglob: false,
    allowBroadWildcard: false,
    allowDotfiles: false
  }),
  upload: basePolicy('upload', {
    ...COMMON,
    maxPatternLength: 512,
    maxSegments: 64,
    maxBraceDepth: 4,
    maxExpansions: 96,
    maxRangeSpan: 256,
    maxGlobstars: 2,
    maxExtglobDepth: 1,
    maxExtglobAlternatives: 8,
    maxStates: 2048,
    maxSteps: 100000,
    allowBroadWildcard: false,
    allowDotfiles: false
  }),
  workspace: basePolicy('workspace', {
    ...COMMON,
    maxExpansions: 256,
    maxGlobstars: 3,
    maxExtglobDepth: 2,
    maxExtglobAlternatives: 12,
    allowBroadWildcard: true,
    allowDotfiles: true
  }),
  gitignore: basePolicy('gitignore', {
    ...COMMON,
    maxExpansions: 1,
    braceExpansion: false,
    gitignore: true,
    negation: true,
    dot: true,
    extglob: false,
    maxExtglobDepth: 0,
    maxExtglobAlternatives: 0,
    allowBroadWildcard: true,
    allowDotfiles: true
  }),
  search: basePolicy('search', {
    ...COMMON,
    maxPatternLength: 2048,
    maxPathLength: 8192,
    maxSegments: 256,
    maxComponentLength: 2048,
    maxCandidates: 8192,
    maxBraceDepth: 8,
    maxExpansions: 512,
    maxRangeSpan: 4096,
    maxGlobstars: 8,
    maxExtglobDepth: 5,
    maxExtglobAlternatives: 24,
    maxStates: 8192,
    maxSteps: 500000,
    allowBroadWildcard: true,
    allowDotfiles: true
  })
});

export const GLOBCAGE_DEFAULT_POLICY = GLOBCAGE_POLICY_PRESETS.strict;

function policyError(message, detail) {
  return new GlobCageError(GLOBCAGE_ERROR_CODES.POLICY_INVALID, message, { detail });
}

function validatePolicyObject(policy) {
  for (const key of NUMERIC_KEYS) {
    const value = policy[key];
    const minimum = key === 'maxFindings' || key === 'maxExtglobDepth' || key === 'maxExtglobAlternatives' ? 0 : 1;
    if (!integerInRange(value, minimum, 10000000)) {
      throw policyError('policy numeric field is outside its supported range', { key, value });
    }
  }
  if (policy.maxExtglobDepth === 0 && policy.extglob) {
    throw policyError('extglob cannot be enabled with a zero depth budget', { key: 'maxExtglobDepth' });
  }
  for (const key of BOOLEAN_KEYS) {
    if (typeof policy[key] !== 'boolean') {
      throw policyError('policy boolean field has the wrong type', { key, value: policy[key] });
    }
  }
  if (typeof policy.name !== 'string' || policy.name.length === 0 || policy.name.length > 64) {
    throw policyError('policy name must be a short non-empty string', { key: 'name' });
  }
}

export function createPolicy(base = 'strict', overrides = {}) {
  let baseName = base;
  let actualOverrides = overrides;
  if (isPlainObject(base) && overrides && Object.keys(overrides).length === 0) {
    actualOverrides = base;
    baseName = typeof base.policy === 'string' ? base.policy : (typeof base.name === 'string' && GLOBCAGE_POLICY_PRESETS[base.name] ? base.name : 'strict');
  }
  if (baseName === undefined || baseName === null) baseName = 'strict';
  if (typeof baseName !== 'string' || GLOBCAGE_POLICY_PRESETS[baseName] === undefined) {
    throw policyError('unknown glob policy preset', { policy: baseName });
  }
  if (!isPlainObject(actualOverrides)) {
    throw policyError('policy overrides must be a plain object', { type: typeof actualOverrides });
  }
  if (hasDangerousKey(actualOverrides)) {
    throw policyError('policy overrides contain a prototype mutation or object method key');
  }
  const merged = nullObject();
  Object.assign(merged, GLOBCAGE_POLICY_PRESETS[baseName]);
  for (const key of Object.keys(actualOverrides)) {
    if (key === 'policy') continue;
    if (!ALLOWED_KEYS.includes(key)) {
      throw policyError('unknown policy option', { key });
    }
    if (key !== 'name') merged[key] = actualOverrides[key];
  }
  if (typeof actualOverrides.name === 'string' && GLOBCAGE_POLICY_PRESETS[actualOverrides.name] === undefined) {
    merged.name = actualOverrides.name;
  }
  validatePolicyObject(merged);
  return deepFreeze(merged);
}

export function getPolicy(name) {
  if (typeof name !== 'string' || GLOBCAGE_POLICY_PRESETS[name] === undefined) {
    throw policyError('unknown glob policy preset', { policy: name });
  }
  return GLOBCAGE_POLICY_PRESETS[name];
}

export function resolvePolicy(input) {
  if (input === undefined || input === null) return GLOBCAGE_DEFAULT_POLICY;
  if (typeof input === 'string') return getPolicy(input);
  if (!isPlainObject(input)) {
    throw policyError('policy must be a preset name or plain object', { type: typeof input });
  }
  if (hasDangerousKey(input)) {
    throw policyError('policy contains a prototype mutation or object method key');
  }
  if (Object.keys(input).length === 0) return GLOBCAGE_DEFAULT_POLICY;
  const base = typeof input.policy === 'string' ? input.policy : 'strict';
  return createPolicy(base, input);
}
