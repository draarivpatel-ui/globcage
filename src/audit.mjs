import { GLOBCAGE_ERROR_CODES, GLOBCAGE_SEVERITY, GlobCageError } from './errors.mjs';
import { compileGlobInternal, compiledSecurityFindings, matchCompiled } from './matcher.mjs';
import { resolvePolicy } from './policy.mjs';
import { scanPatternLexical } from './security.mjs';
import { deepFreeze, hasBlockingFinding, makeFinding, nullObject, pushFinding } from './utils.mjs';

const SECRET_CANARIES = Object.freeze([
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
  '.env.production'
]);

const DOTFILE_CANARIES = Object.freeze([
  '.hidden',
  '.config/settings.json'
]);

const SYNTAX_INVALID_CODES = new Set([
  GLOBCAGE_ERROR_CODES.INPUT_TYPE,
  GLOBCAGE_ERROR_CODES.NUL_BYTE,
  GLOBCAGE_ERROR_CODES.CONTROL_CHARACTER,
  GLOBCAGE_ERROR_CODES.BIDI_CONTROL,
  GLOBCAGE_ERROR_CODES.UNPAIRED_SURROGATE,
  GLOBCAGE_ERROR_CODES.BRACE_SYNTAX,
  GLOBCAGE_ERROR_CODES.BRACE_RANGE_SYNTAX,
  GLOBCAGE_ERROR_CODES.CLASS_SYNTAX,
  GLOBCAGE_ERROR_CODES.ESCAPE_SYNTAX,
  GLOBCAGE_ERROR_CODES.EXTGLOB_SYNTAX,
  GLOBCAGE_ERROR_CODES.GITIGNORE_SYNTAX
]);


function severityForSyntax(code) {
  return code === GLOBCAGE_ERROR_CODES.EXTGLOB_DISABLED || code === GLOBCAGE_ERROR_CODES.BRACE_DISABLED
    ? GLOBCAGE_SEVERITY.HIGH
    : GLOBCAGE_SEVERITY.CRITICAL;
}

function pushSyntaxFinding(findings, error, policy, state) {
  pushFinding(
    findings,
    makeFinding(error.code || GLOBCAGE_ERROR_CODES.BRACE_SYNTAX, severityForSyntax(error.code), error.message, { offset: error.offset, detail: error.detail }),
    policy.maxFindings,
    state
  );
}

function addSemanticFindings(compiled, policy, findings, state) {
  if (compiled === null || compiled.comment) return;
  for (const item of compiledSecurityFindings(compiled, policy)) {
    if (findings.some((finding) => finding.code === item.code)) continue;
    pushFinding(findings, makeFinding(item.code, item.severity, item.message), policy.maxFindings, state);
  }
}

function addCanaryFindings(compiled, policy, findings, state) {
  if (compiled === null || compiled.comment) return;
  const explicitSecret = findings.some((finding) => finding.code === GLOBCAGE_ERROR_CODES.SECRET_FILE);
  if (policy.protectSecrets && !explicitSecret) {
    for (const canary of SECRET_CANARIES) {
      try {
        if (matchCompiled(compiled, canary, policy)) {
          pushFinding(
            findings,
            makeFinding(GLOBCAGE_ERROR_CODES.SECRET_FILE, GLOBCAGE_SEVERITY.CRITICAL, 'glob pattern can match credential, key, or secret-file canaries', { detail: { canary } }),
            policy.maxFindings,
            state
          );
          break;
        }
      } catch {
        break;
      }
    }
  }
  if (!policy.allowDotfiles) {
    for (const canary of DOTFILE_CANARIES) {
      try {
        if (matchCompiled(compiled, canary, policy)) {
          pushFinding(
            findings,
            makeFinding(GLOBCAGE_ERROR_CODES.DOTFILE_DENIED, GLOBCAGE_SEVERITY.HIGH, 'glob pattern can match hidden dotfile paths', { detail: { canary } }),
            policy.maxFindings,
            state
          );
          break;
        }
      } catch {
        break;
      }
    }
  }
}

export function auditGlob(pattern, options) {
  let policy;
  try {
    policy = resolvePolicy(options);
  } catch (error) {
    if (error instanceof GlobCageError) throw error;
    throw new GlobCageError(GLOBCAGE_ERROR_CODES.INVALID_OPTIONS, 'invalid glob audit options', { detail: { message: error instanceof Error ? error.message : String(error) } });
  }
  const findings = [];
  const state = { capped: false, blocking: false, failClosed: false, total: 0 };
  scanPatternLexical(pattern, policy, findings, state);
  let compiled = null;
  let syntaxValid = typeof pattern === 'string';
  if (typeof pattern === 'string') {
    try {
      compiled = compileGlobInternal(pattern, policy, false, { findings, state });
    } catch (error) {
      if (error instanceof GlobCageError) {
        syntaxValid = SYNTAX_INVALID_CODES.has(error.code) ? false : syntaxValid;
        pushSyntaxFinding(findings, error, policy, state);
      } else {
        syntaxValid = false;
        pushFinding(findings, makeFinding(GLOBCAGE_ERROR_CODES.BRACE_SYNTAX, GLOBCAGE_SEVERITY.CRITICAL, 'glob parser failed unexpectedly'), policy.maxFindings, state);
      }
    }
  }
  addSemanticFindings(compiled, policy, findings, state);
  addCanaryFindings(compiled, policy, findings, state);
  const stats = compiled === null
    ? deepFreeze({ atoms: 0, stars: 0, classes: 0, extglobs: 0, globstars: 0, states: 0, expansions: 0, segments: 0 })
    : compiled.stats;
  const blocking = hasBlockingFinding(findings) || state.blocking;
  const report = nullObject();
  report.input = typeof pattern === 'string' ? pattern : null;
  report.inputType = typeof pattern;
  report.valid = syntaxValid;
  report.safe = report.valid && !blocking && !state.failClosed;
  report.findings = Object.freeze(findings);
  report.metrics = deepFreeze({
    length: typeof pattern === 'string' ? pattern.length : 0,
    atoms: stats.atoms,
    stars: stats.stars,
    classes: stats.classes,
    extglobs: stats.extglobs,
    globstars: stats.globstars,
    states: stats.states,
    expansions: stats.expansions,
    segments: stats.segments
  });
  report.policy = policy.name;
  report.truncated = state.capped;
  report.stats = deepFreeze({ findingsTotal: state.total, findingsCapped: state.capped, failClosed: state.failClosed });
  return deepFreeze(report);
}

function firstBlockingFinding(report) {
  return report.findings.find((finding) => finding.severity === 'critical' || finding.severity === 'high') || null;
}

export function validateGlob(pattern, options) {
  const report = auditGlob(pattern, options);
  const blocking = firstBlockingFinding(report);
  if (!report.valid) {
    const syntax = report.findings[0] || makeFinding(GLOBCAGE_ERROR_CODES.BRACE_SYNTAX, GLOBCAGE_SEVERITY.CRITICAL, 'glob pattern is invalid');
    throw new GlobCageError(syntax.code, syntax.message, { offset: syntax.offset, detail: syntax.detail });
  }
  if (!report.safe) {
    const selected = blocking || makeFinding(GLOBCAGE_ERROR_CODES.FINDINGS_CAP, GLOBCAGE_SEVERITY.HIGH, 'glob audit findings exceeded the zero-size findings budget');
    throw new GlobCageError(selected.code, selected.message, { offset: selected.offset, detail: selected.detail });
  }
  return true;
}

export function assertSafeGlob(pattern, options) {
  return validateGlob(pattern, options);
}

export function isSafeGlob(pattern, options) {
  try {
    return auditGlob(pattern, options).safe;
  } catch {
    return false;
  }
}
