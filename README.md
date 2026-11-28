# globcage

Zero-dependency glob security firewall and deterministic matcher for Node.js.

`globcage` protects CI artifact filters, build tools, upload validators, backup selectors, file routers, and AI coding-agent permission systems from hostile glob patterns. It never compiles a user-controlled glob into a backtracking JavaScript `RegExp`.

## What it blocks

- Catastrophic glob backtracking and globstar amplification, including CWE-1333 shapes such as nested `**` chains and long `a*a*a*...b` patterns.
- Brace-expansion memory bombs, including Cartesian products such as `{a,b}{a,b}{a,b}` and huge ranges such as `{1..100000000}`, covered by CWE-400 resource-exhaustion controls.
- Path traversal and scope escape through `..`, percent-encoded traversal, absolute paths, Windows drive paths, UNC paths, device paths, and tilde expansion.
- Hidden-file and secret-file exposure through `.env`, `.git`, `.ssh`, `.aws`, key material, certificate bundles, and `secrets` directories.
- Terminal and object-shape abuse through NUL bytes, control characters, bidirectional formatting characters, unpaired surrogates, and prototype-pollution keys in policy objects.

## Install

```sh
npm install globcage
```

Requires Node.js 18 or newer. There are no runtime dependencies and no development dependencies.

## Quick start

```js
import { compileGlob, filterPaths, isSafeGlob, validateGlob } from 'globcage';

validateGlob('artifacts/**/*.tgz', { policy: 'workspace' });

const compiled = compileGlob('src/**/*.{js,ts}', { policy: 'workspace' });
console.log(compiled.match('src/client/app.ts'));

console.log(filterPaths('src/**/*.js', [
  'src/index.js',
  'src/nested/util.js',
  'assets/logo.svg'
], { policy: 'workspace' }));

console.log(isSafeGlob('../../*.pem', { policy: 'strict' }));
```

CommonJS is generated and checked into the package:

```js
const { matchGlob } = require('globcage');
console.log(matchGlob('build/*.js', 'build/app.js', { policy: 'workspace' }));
```

## Security-first matching

A glob is not only a pattern language. In a permission or artifact-selection system it is an input-controlled program. `globcage` therefore separates three operations:

1. `auditGlob(pattern, options)` returns a non-throwing security report.
2. `validateGlob(pattern, options)` throws a typed `GlobCageError` for the first blocking problem.
3. `compileGlob(pattern, options)` compiles only a policy-approved pattern.

The ordinary wildcard core uses deterministic dynamic programming and Thompson-style NFA simulation. User input is never placed into a regular-expression constructor. Complement extglobs use a bounded polynomial endpoint evaluator. Every evaluation carries a `maxSteps` budget, and compilation carries state, segment, globstar, expansion, nesting, and input-length budgets.

## API

### Matching

- `compileGlob(pattern, options)` returns an immutable compiled matcher with a `match(candidate)` method.
- `matchGlob(patternOrCompiled, candidate, options)` returns a boolean.
- `filterPaths(patternOrCompiled, candidates, options)` returns an immutable array of matching candidate strings. Invalid compiled matchers throw before filtering begins. Invalid candidate strings are skipped one at a time, but evaluation and resource errors such as `GLOBCAGE_STEP_LIMIT` throw instead of being converted into a partial result.
- `matchWithinRoot(rootDir, patternOrCompiled, candidatePaths, options)` returns only matches that remain inside `rootDir` after POSIX or Windows separator normalization, parent-reference rejection, and best-effort symlink resolution.
- `isPathWithinRoot(rootDir, candidate, options)` is the boolean containment primitive.

Candidates supplied to `matchGlob` use glob semantics: `/` is the path separator and a backslash is an ordinary filename character. `matchWithinRoot` is the API that canonicalizes Windows and POSIX separators for containment decisions.

### Auditing and validation

- `auditGlob(pattern, options)` returns `{ valid, safe, findings, metrics, truncated }` without throwing for an unsafe pattern.
- `validateGlob(pattern, options)` returns `true` or throws a typed error.
- `assertSafeGlob(pattern, options)` is an alias for `validateGlob`.
- `isSafeGlob(pattern, options)` is the boolean non-throwing form.

Findings use stable `GLOBCAGE_*` codes, severities, messages, optional offsets, and optional structured details. `maxFindings: 0` is fail closed: no claim of safety is made when findings cannot be represented.

### Brace expansion

- `expandBraces(pattern, options)` expands comma alternatives, numeric ranges, and alpha ranges only after proving the complete expansion count fits in `maxExpansions`.
- `analyzeBraceExpansion(pattern, options)` returns count and nesting metadata.
- Nested braces, multiplication across adjacent groups, malformed braces, zero or misdirected steps, and excessive range spans are blocked before output allocation.

### Escaping

`escapeGlob(segment)` escapes glob metacharacters in one literal filename segment. It handles `*`, `?`, brackets, braces, parentheses, extglob sigils, backslash, and the gitignore comment sigil. It intentionally rejects `/` because a slash moves outside one path segment.

## Policies and presets

`getPolicy(name)` returns a deeply frozen preset. `createPolicy(base, overrides)` creates a validated immutable custom policy. Unknown keys and object keys such as `__proto__`, `constructor`, `prototype`, `toString`, and `valueOf` are rejected.

| Preset | Intended use | Important posture |
| --- | --- | --- |
| `strict` | permissions, security boundaries, upload admission | no extglob, tight budgets, no broad wildcard, no dotfile patterns |
| `upload` | user-supplied file selectors | tight resource budgets, no broad wildcard, no dotfile patterns |
| `workspace` | project-relative build and artifact globs | bounded braces and extglobs, secret protection retained |
| `gitignore` | individual gitignore-style lines | leading negation metadata, unanchored basename semantics, dot matching, no brace expansion |
| `search` | local trusted search tooling | wider globstar, brace, and extglob budgets while preserving hard caps |

All presets reject traversal, absolute paths, drive-letter paths, UNC paths, device paths, tilde expansion, and secret exposure by default. Those checks are policy controlled so a caller must make an explicit and auditable choice to relax them.

## Gitignore lines

With `policy: 'gitignore'`, a leading unescaped `!` is preserved as metadata on the compiled object instead of being silently treated as inversion logic:

```js
const rule = compileGlob('!generated/important.txt', { policy: 'gitignore' });
console.log(rule.negated);
console.log(rule.match('generated/important.txt'));
```

An unanchored basename rule is compiled as though it can occur at any depth. A trailing slash sets `directoryOnly`; this library performs lexical matching and does not stat the filesystem to determine whether a candidate is a directory.

## CLI

```sh
globcage audit 'src/**/*.js' --policy workspace --json
globcage match 'src/**/*.js' 'src/index.js' --policy workspace
globcage expand 'asset-{a,b}-{01..03}' --policy workspace
globcage escape 'literal*[file]'
globcage filter 'src/**/*.js' --policy workspace < paths.txt
```

Use `-` as a value to read that value from bounded standard input. Standard input is capped at 1,048,576 bytes and is not whitespace-trimmed. Output is neutralized for ANSI controls, C0 and C1 controls, bidirectional formatting characters, and Unicode line separators.

Exit codes:

- `0`: command succeeded, or a match command matched.
- `1`: unsafe input, validation failure, or no match.
- `2`: usage error, option error, or unexpected runtime failure.

## Complexity notes

For a fixed compiled glob, ordinary `*`, `?`, literals, classes, and globstar segmentation are evaluated without backtracking. Matching cost is bounded by explicit compiled-state and step budgets. Adversarial nests that explode exponentially in backtracking engines therefore complete in deterministic polynomial time, and the ordinary wildcard core is linear in candidate length for a fixed compiled pattern. Bounded complement extglobs may use the polynomial endpoint evaluator. Resource exhaustion is fail closed with `GLOBCAGE_STEP_LIMIT` rather than unbounded CPU use.

## Package layout

- `src/`: native ESM implementation.
- `cjs/`: generated CommonJS implementation.
- `types/index.d.ts`: strict TypeScript declarations.
- `bin/globcage.mjs`: command-line interface.
- `examples/`: runnable examples.
- `test/`: deterministic node:test suite.

## Verification

```sh
npm test
node scripts/build-cjs.mjs --check
node scripts/check-types.mjs
node scripts/cli-smoke.mjs
npm pack --dry-run
```

See `SECURITY.md` for the trust model and disclosure process.
