# Contributing

## Development rules

- Node.js 18 or newer.
- No runtime dependencies and no development dependencies.
- Keep ESM sources in `src/` authoritative. Never edit `cjs/index.cjs` directly.
- Run `node scripts/build-cjs.mjs` after changing `src/`.
- Run `npm test`, `node scripts/build-cjs.mjs --check`, `node scripts/check-types.mjs`, `node scripts/cli-smoke.mjs`, and `npm pack --dry-run` before submitting a change.
- Add deterministic regression tests for every security fix.
- Do not use dynamic regular expressions for glob matching.
- Do not weaken default budgets or secret-file protections without a documented threat-model reason.

## Style

Use small iterative scanners and explicit budgets rather than recursive algorithms whose stack depth depends on attacker input. Public objects returned by the API are immutable. Errors use stable `GLOBCAGE_*` codes.

## Commit expectations

A complete change includes source, generated CommonJS, type declarations, tests, documentation, and examples when the public behavior changes.
