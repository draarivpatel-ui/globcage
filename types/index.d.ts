export const GLOBCAGE_VERSION: '1.0.0';

export interface GlobCageErrorCodes {
  readonly INPUT_TYPE: 'GLOBCAGE_INPUT_TYPE';
  readonly INVALID_OPTIONS: 'GLOBCAGE_INVALID_OPTIONS';
  readonly POLICY_INVALID: 'GLOBCAGE_POLICY_INVALID';
  readonly INPUT_TOO_LONG: 'GLOBCAGE_INPUT_TOO_LONG';
  readonly PATH_TOO_LONG: 'GLOBCAGE_PATH_TOO_LONG';
  readonly TOO_MANY_SEGMENTS: 'GLOBCAGE_TOO_MANY_SEGMENTS';
  readonly COMPONENT_TOO_LONG: 'GLOBCAGE_COMPONENT_TOO_LONG';
  readonly TOO_MANY_CANDIDATES: 'GLOBCAGE_TOO_MANY_CANDIDATES';
  readonly CONTROL_CHARACTER: 'GLOBCAGE_CONTROL_CHARACTER';
  readonly BIDI_CONTROL: 'GLOBCAGE_BIDI_CONTROL';
  readonly NUL_BYTE: 'GLOBCAGE_NUL_BYTE';
  readonly UNPAIRED_SURROGATE: 'GLOBCAGE_UNPAIRED_SURROGATE';
  readonly TRAVERSAL: 'GLOBCAGE_TRAVERSAL';
  readonly ENCODED_TRAVERSAL: 'GLOBCAGE_ENCODED_TRAVERSAL';
  readonly ABSOLUTE_PATH: 'GLOBCAGE_ABSOLUTE_PATH';
  readonly WINDOWS_DRIVE_PATH: 'GLOBCAGE_WINDOWS_DRIVE_PATH';
  readonly UNC_PATH: 'GLOBCAGE_UNC_PATH';
  readonly DEVICE_PATH: 'GLOBCAGE_DEVICE_PATH';
  readonly TILDE_EXPANSION: 'GLOBCAGE_TILDE_EXPANSION';
  readonly BROAD_WILDCARD: 'GLOBCAGE_BROAD_WILDCARD';
  readonly DOTFILE_DENIED: 'GLOBCAGE_DOTFILE_DENIED';
  readonly SECRET_FILE: 'GLOBCAGE_SECRET_FILE';
  readonly BRACE_SYNTAX: 'GLOBCAGE_BRACE_SYNTAX';
  readonly BRACE_DISABLED: 'GLOBCAGE_BRACE_DISABLED';
  readonly BRACE_DEPTH: 'GLOBCAGE_BRACE_DEPTH';
  readonly BRACE_EXPANSION_LIMIT: 'GLOBCAGE_BRACE_EXPANSION_LIMIT';
  readonly BRACE_RANGE_SPAN: 'GLOBCAGE_BRACE_RANGE_SPAN';
  readonly BRACE_RANGE_SYNTAX: 'GLOBCAGE_BRACE_RANGE_SYNTAX';
  readonly GLOBSTAR_LIMIT: 'GLOBCAGE_GLOBSTAR_LIMIT';
  readonly PATTERN_COMPLEXITY: 'GLOBCAGE_PATTERN_COMPLEXITY';
  readonly STATE_LIMIT: 'GLOBCAGE_STATE_LIMIT';
  readonly STEP_LIMIT: 'GLOBCAGE_STEP_LIMIT';
  readonly EXTGLOB_DISABLED: 'GLOBCAGE_EXTGLOB_DISABLED';
  readonly EXTGLOB_DEPTH: 'GLOBCAGE_EXTGLOB_DEPTH';
  readonly EXTGLOB_ALTERNATION_LIMIT: 'GLOBCAGE_EXTGLOB_ALTERNATION_LIMIT';
  readonly EXTGLOB_SYNTAX: 'GLOBCAGE_EXTGLOB_SYNTAX';
  readonly CLASS_SYNTAX: 'GLOBCAGE_CLASS_SYNTAX';
  readonly ESCAPE_SYNTAX: 'GLOBCAGE_ESCAPE_SYNTAX';
  readonly NEGATION_UNSUPPORTED: 'GLOBCAGE_NEGATION_UNSUPPORTED';
  readonly GITIGNORE_SYNTAX: 'GLOBCAGE_GITIGNORE_SYNTAX';
  readonly PATH_OUTSIDE_ROOT: 'GLOBCAGE_PATH_OUTSIDE_ROOT';
  readonly ROOT_INVALID: 'GLOBCAGE_ROOT_INVALID';
  readonly FINDINGS_CAP: 'GLOBCAGE_FINDINGS_CAP';
  readonly UNSAFE_GLOB: 'GLOBCAGE_UNSAFE_GLOB';
}

export const GLOBCAGE_ERROR_CODES: GlobCageErrorCodes;
export const GLOBCAGE_FINDING_CODES: GlobCageErrorCodes;
export type GlobCageErrorCode = GlobCageErrorCodes[keyof GlobCageErrorCodes];

export interface GlobCageSeverityLevels {
  readonly CRITICAL: 'critical';
  readonly HIGH: 'high';
  readonly MEDIUM: 'medium';
  readonly LOW: 'low';
  readonly INFO: 'info';
}

export const GLOBCAGE_SEVERITY: GlobCageSeverityLevels;
export const SEVERITY: GlobCageSeverityLevels;
export type GlobCageSeverity = GlobCageSeverityLevels[keyof GlobCageSeverityLevels];

export class GlobCageError extends Error {
  constructor(code: GlobCageErrorCode, message: string, options?: { readonly offset?: number; readonly detail?: unknown });
  readonly name: 'GlobCageError';
  readonly code: GlobCageErrorCode;
  readonly offset?: number;
  readonly detail?: unknown;
  toJSON(): Record<string, unknown>;
}

export function globcageError(code: GlobCageErrorCode, message: string, options?: { readonly offset?: number; readonly detail?: unknown }): GlobCageError;
export function isGlobCageError(value: unknown): value is GlobCageError;

export type GlobPolicyPresetName = 'strict' | 'upload' | 'workspace' | 'gitignore' | 'search';

export interface GlobPolicyOptions {
  readonly policy?: GlobPolicyPresetName;
  readonly name?: string;
  readonly maxPatternLength?: number;
  readonly maxPathLength?: number;
  readonly maxSegments?: number;
  readonly maxComponentLength?: number;
  readonly maxCandidates?: number;
  readonly maxBraceDepth?: number;
  readonly maxExpansions?: number;
  readonly maxRangeSpan?: number;
  readonly maxGlobstars?: number;
  readonly maxExtglobDepth?: number;
  readonly maxExtglobAlternatives?: number;
  readonly maxStates?: number;
  readonly maxSteps?: number;
  readonly maxFindings?: number;
  readonly dot?: boolean;
  readonly extglob?: boolean;
  readonly braceExpansion?: boolean;
  readonly gitignore?: boolean;
  readonly negation?: boolean;
  readonly caseSensitive?: boolean;
  readonly normalizeSeparators?: boolean;
  readonly allowTraversal?: boolean;
  readonly allowAbsolute?: boolean;
  readonly allowWindowsDrive?: boolean;
  readonly allowUNC?: boolean;
  readonly allowTilde?: boolean;
  readonly allowBroadWildcard?: boolean;
  readonly allowDotfiles?: boolean;
  readonly protectSecrets?: boolean;
  readonly realpath?: boolean;
}

export interface GlobPolicy {
  readonly name: string;
  readonly maxPatternLength: number;
  readonly maxPathLength: number;
  readonly maxSegments: number;
  readonly maxComponentLength: number;
  readonly maxCandidates: number;
  readonly maxBraceDepth: number;
  readonly maxExpansions: number;
  readonly maxRangeSpan: number;
  readonly maxGlobstars: number;
  readonly maxExtglobDepth: number;
  readonly maxExtglobAlternatives: number;
  readonly maxStates: number;
  readonly maxSteps: number;
  readonly maxFindings: number;
  readonly dot: boolean;
  readonly extglob: boolean;
  readonly braceExpansion: boolean;
  readonly gitignore: boolean;
  readonly negation: boolean;
  readonly caseSensitive: boolean;
  readonly normalizeSeparators: boolean;
  readonly allowTraversal: boolean;
  readonly allowAbsolute: boolean;
  readonly allowWindowsDrive: boolean;
  readonly allowUNC: boolean;
  readonly allowTilde: boolean;
  readonly allowBroadWildcard: boolean;
  readonly allowDotfiles: boolean;
  readonly protectSecrets: boolean;
  readonly realpath: boolean;
}

export const GLOBCAGE_POLICY_PRESETS: {
  readonly strict: GlobPolicy;
  readonly upload: GlobPolicy;
  readonly workspace: GlobPolicy;
  readonly gitignore: GlobPolicy;
  readonly search: GlobPolicy;
};
export const GLOBCAGE_DEFAULT_POLICY: GlobPolicy;
export function createPolicy(base?: GlobPolicyPresetName | GlobPolicyOptions, overrides?: GlobPolicyOptions): GlobPolicy;
export function getPolicy(name: GlobPolicyPresetName): GlobPolicy;

export interface GlobCompileStats {
  readonly atoms: number;
  readonly stars: number;
  readonly classes: number;
  readonly extglobs: number;
  readonly globstars: number;
  readonly states: number;
  readonly expansions: number;
  readonly segments: number;
}

export interface CompiledGlob {
  readonly kind: 'globcage-compiled-glob';
  readonly source: string;
  readonly pattern: string;
  readonly expandedPatterns: readonly string[];
  readonly alternatives: readonly unknown[];
  readonly negated: boolean;
  readonly anchored: boolean;
  readonly directoryOnly: boolean;
  readonly comment: boolean;
  readonly policy: string;
  readonly dot: boolean;
  readonly caseSensitive: boolean;
  readonly stats: GlobCompileStats;
  match(candidate: string): boolean;
}

export interface BraceExpansionAnalysis {
  readonly input: string;
  readonly expansionCount: number;
  readonly depth: number;
  readonly nodes: readonly unknown[];
  readonly policy: string;
}

export interface GlobFinding {
  readonly code: GlobCageErrorCode;
  readonly severity: GlobCageSeverity;
  readonly message: string;
  readonly offset?: number;
  readonly detail?: unknown;
}

export interface GlobAuditMetrics {
  readonly length: number;
  readonly atoms: number;
  readonly stars: number;
  readonly classes: number;
  readonly extglobs: number;
  readonly globstars: number;
  readonly states: number;
  readonly expansions: number;
  readonly segments: number;
}

export interface GlobAuditReport {
  readonly input: string | null;
  readonly inputType: string;
  readonly valid: boolean;
  readonly safe: boolean;
  readonly findings: readonly GlobFinding[];
  readonly metrics: GlobAuditMetrics;
  readonly policy: string;
  readonly truncated: boolean;
  readonly stats: {
    readonly findingsTotal: number;
    readonly findingsCapped: boolean;
    readonly failClosed: boolean;
  };
}

export function analyzeBraceExpansion(pattern: string, options?: GlobPolicyPresetName | GlobPolicyOptions): BraceExpansionAnalysis;
export function expandBraces(pattern: string, options?: GlobPolicyPresetName | GlobPolicyOptions): readonly string[];
export function compileGlob(pattern: string, options?: GlobPolicyPresetName | GlobPolicyOptions): CompiledGlob;
export function isCompiledGlob(value: unknown): value is CompiledGlob;
export function matchCompiled(compiled: CompiledGlob, candidate: string, options?: GlobPolicyPresetName | GlobPolicyOptions): boolean;
export function matchGlob(pattern: string | CompiledGlob, candidate: string, options?: GlobPolicyPresetName | GlobPolicyOptions): boolean;
export function filterPaths(pattern: string | CompiledGlob, candidates: readonly string[], options?: GlobPolicyPresetName | GlobPolicyOptions): readonly string[];
export function auditGlob(pattern: unknown, options?: GlobPolicyPresetName | GlobPolicyOptions): GlobAuditReport;
export function validateGlob(pattern: string, options?: GlobPolicyPresetName | GlobPolicyOptions): true;
export function assertSafeGlob(pattern: string, options?: GlobPolicyPresetName | GlobPolicyOptions): true;
export function isSafeGlob(pattern: unknown, options?: GlobPolicyPresetName | GlobPolicyOptions): boolean;
export function escapeGlob(literal: string, options?: GlobPolicyPresetName | GlobPolicyOptions): string;
export function isPathWithinRoot(rootDir: string, candidate: string, options?: GlobPolicyPresetName | GlobPolicyOptions): boolean;
export function matchWithinRoot(rootDir: string, pattern: string | CompiledGlob, candidatePaths: readonly string[], options?: GlobPolicyPresetName | GlobPolicyOptions): readonly string[];

declare const globcage: {
  readonly GLOBCAGE_VERSION: typeof GLOBCAGE_VERSION;
  readonly GLOBCAGE_ERROR_CODES: typeof GLOBCAGE_ERROR_CODES;
  readonly GLOBCAGE_FINDING_CODES: typeof GLOBCAGE_FINDING_CODES;
  readonly GLOBCAGE_SEVERITY: typeof GLOBCAGE_SEVERITY;
  readonly SEVERITY: typeof SEVERITY;
  readonly GlobCageError: typeof GlobCageError;
  readonly globcageError: typeof globcageError;
  readonly isGlobCageError: typeof isGlobCageError;
  readonly GLOBCAGE_POLICY_PRESETS: typeof GLOBCAGE_POLICY_PRESETS;
  readonly GLOBCAGE_DEFAULT_POLICY: typeof GLOBCAGE_DEFAULT_POLICY;
  readonly createPolicy: typeof createPolicy;
  readonly getPolicy: typeof getPolicy;
  readonly analyzeBraceExpansion: typeof analyzeBraceExpansion;
  readonly expandBraces: typeof expandBraces;
  readonly compileGlob: typeof compileGlob;
  readonly isCompiledGlob: typeof isCompiledGlob;
  readonly matchCompiled: typeof matchCompiled;
  readonly matchGlob: typeof matchGlob;
  readonly filterPaths: typeof filterPaths;
  readonly auditGlob: typeof auditGlob;
  readonly validateGlob: typeof validateGlob;
  readonly assertSafeGlob: typeof assertSafeGlob;
  readonly isSafeGlob: typeof isSafeGlob;
  readonly escapeGlob: typeof escapeGlob;
  readonly isPathWithinRoot: typeof isPathWithinRoot;
  readonly matchWithinRoot: typeof matchWithinRoot;
};

export default globcage;
