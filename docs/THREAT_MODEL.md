# Threat model

## Assets

The protected assets are CI runner availability, memory, filesystem confidentiality, secret files, artifact integrity, and the correctness of permission decisions made from glob input.

## Adversary

The adversary can control a glob pattern, candidate paths, or both. Depending on the host application, the adversary may also control filenames, symbolic links, archive member names, upload names, or newline-delimited input sent to the CLI.

## Attack classes

1. Matcher denial of service through nested stars, globstars, alternation, complement extglobs, and long candidate paths.
2. Memory denial of service through nested braces, Cartesian products, or very large numeric and alphabetic ranges.
3. Scope escape through parent references, absolute paths, Windows drive paths, UNC paths, device namespaces, tilde expansion, encoded separators, and encoded parent references.
4. Secret exposure through hidden files, key files, certificate files, cloud credentials, and conventional secrets directories.
5. Confusing deputy behavior through Unicode control characters, bidirectional override characters, invalid surrogates, or prototype-mutating object keys.
6. Terminal injection through untrusted pattern or path text printed by the CLI.

## Controls

The matcher uses deterministic state simulation or bounded dynamic programming rather than backtracking regular expressions. Compilation and matching have explicit budgets. Brace expansion is counted before allocation. Security-sensitive lexical forms are rejected by policy. Output objects are immutable. The CLI bounds input and neutralizes terminal controls.

## Residual risk

Lexical containment cannot fully model a filesystem that changes after validation. `matchWithinRoot` performs best-effort realpath resolution, but time-of-check to time-of-use races remain when an attacker can rename directories or replace symlinks. Host applications should use file-descriptor relative filesystem operations for high-risk extraction or deletion.

Gitignore directory-only metadata is lexical. The library does not stat a candidate to decide whether it is a directory.
