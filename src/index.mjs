import { GLOBCAGE_VERSION, GLOBCAGE_ERROR_CODES, GLOBCAGE_FINDING_CODES, GLOBCAGE_SEVERITY, SEVERITY, GlobCageError, globcageError, isGlobCageError } from './errors.mjs';
import { GLOBCAGE_POLICY_PRESETS, GLOBCAGE_DEFAULT_POLICY, createPolicy, getPolicy } from './policy.mjs';
import { analyzeBraceExpansion, expandBraces } from './braces.mjs';
import { compileGlob, filterPaths, isCompiledGlob, matchCompiled, matchGlob } from './matcher.mjs';
import { assertSafeGlob, auditGlob, isSafeGlob, validateGlob } from './audit.mjs';
import { escapeGlob } from './escape.mjs';
import { isPathWithinRoot, matchWithinRoot } from './root.mjs';

const globcage = Object.freeze({
  GLOBCAGE_VERSION,
  GLOBCAGE_ERROR_CODES,
  GLOBCAGE_FINDING_CODES,
  GLOBCAGE_SEVERITY,
  SEVERITY,
  GlobCageError,
  globcageError,
  isGlobCageError,
  GLOBCAGE_POLICY_PRESETS,
  GLOBCAGE_DEFAULT_POLICY,
  createPolicy,
  getPolicy,
  analyzeBraceExpansion,
  expandBraces,
  compileGlob,
  isCompiledGlob,
  matchCompiled,
  matchGlob,
  filterPaths,
  auditGlob,
  validateGlob,
  assertSafeGlob,
  isSafeGlob,
  escapeGlob,
  isPathWithinRoot,
  matchWithinRoot
});

export {
  GLOBCAGE_VERSION,
  GLOBCAGE_ERROR_CODES,
  GLOBCAGE_FINDING_CODES,
  GLOBCAGE_SEVERITY,
  SEVERITY,
  GlobCageError,
  globcageError,
  isGlobCageError,
  GLOBCAGE_POLICY_PRESETS,
  GLOBCAGE_DEFAULT_POLICY,
  createPolicy,
  getPolicy,
  analyzeBraceExpansion,
  expandBraces,
  compileGlob,
  isCompiledGlob,
  matchCompiled,
  matchGlob,
  filterPaths,
  auditGlob,
  validateGlob,
  assertSafeGlob,
  isSafeGlob,
  escapeGlob,
  isPathWithinRoot,
  matchWithinRoot
};

export default globcage;
