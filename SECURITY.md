# Security policy

## Scope

`globcage` is a defensive library for validating and matching hostile glob patterns. Its security boundary includes catastrophic matcher complexity, brace-expansion memory exhaustion, traversal outside a selected root, hidden-file exposure, secret-file exposure, malformed Unicode, terminal control injection, and policy object prototype pollution.

The library is lexical. `matchWithinRoot` performs best-effort symlink resolution for paths that exist or have existing ancestors, but it is not a replacement for operating-system sandboxing, file permissions, or a carefully designed extraction engine. Callers that write or delete files must still use safe file-descriptor oriented filesystem APIs where available.

## Guaranteed controls

- User globs are never compiled into backtracking JavaScript regular expressions.
- Matcher execution has explicit state and step budgets.
- Brace expansion count and range span are proven before allocating the complete output.
- Path traversal, absolute-path, drive, UNC, device, tilde, dotfile, and secret-file checks are enabled by the supplied policy presets.
- Audit reports are deeply frozen.
- Policy merge rejects unknown keys and object-mutation keys.
- `maxFindings: 0` fails closed instead of meaning unlimited findings.

## Reporting

Do not open a public issue for an exploitable vulnerability. Use the GitHub private vulnerability reporting flow for the repository when available. Include a minimal pattern, candidate path, policy, expected result, actual result, Node.js version, and operating system. Do not include real credentials, private file contents, or production paths.

## Hardening guidance for callers

- Prefer `strict` or `upload` for user-controlled input.
- Call `validateGlob` once at admission time, then reuse the immutable compiled object.
- Keep `protectSecrets` enabled on shared CI runners and agent permission systems.
- Treat negated gitignore rules as ordering metadata. Evaluate complete rule lists in order rather than treating one negative line as an allow decision by itself.
- Resolve and check containment immediately before filesystem use when symlinks are attacker controlled.
