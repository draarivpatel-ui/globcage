import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const isWindows = process.platform === 'win32';
const tscCommand = isWindows ? 'tsc.cmd' : 'tsc';

function runTsc(args, options = {}) {
  return spawnSync(tscCommand, args, {
    encoding: 'utf8',
    shell: isWindows,
    ...options
  });
}

const declaration = fs.readFileSync(path.join(root, 'types', 'index.d.ts'), 'utf8');
if (/\bany\b/u.test(declaration)) {
  console.error('types/index.d.ts must not use the any type');
  process.exit(1);
}
for (const required of ['compileGlob', 'matchGlob', 'filterPaths', 'expandBraces', 'auditGlob', 'validateGlob', 'escapeGlob', 'matchWithinRoot']) {
  if (!declaration.includes('function ' + required + '(')) {
    console.error('types/index.d.ts does not declare ' + required);
    process.exit(1);
  }
}

const probe = runTsc(['--version']);
if (probe.error || probe.status !== 0) {
  console.log('strict type check skipped: tsc is not installed');
  process.exitCode = 0;
} else {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'globcage-types-'));
  try {
    fs.copyFileSync(path.join(root, 'types', 'index.d.ts'), path.join(scratch, 'index.d.ts'));
    fs.writeFileSync(path.join(scratch, 'check.ts'), [
      'import { auditGlob, compileGlob, createPolicy, escapeGlob, expandBraces, filterPaths, getPolicy, isSafeGlob, matchGlob, matchWithinRoot, validateGlob, type GlobAuditReport, type GlobPolicyOptions } from "./index";',
      'const options: GlobPolicyOptions = { policy: "workspace", maxSteps: 10000, dot: false };',
      'const report: GlobAuditReport = auditGlob("src/**/*.ts", options);',
      'const safe: boolean = report.safe;',
      'validateGlob("src/**/*.ts");',
      'const policy = createPolicy("workspace", { maxSteps: 10000 });',
      'getPolicy("strict");',
      'const compiled = compileGlob("src/**/*.ts", options);',
      'const one: boolean = compiled.match("src/index.ts");',
      'const two: boolean = matchGlob("src/**/*.ts", "src/index.ts", options);',
      'const three: readonly string[] = filterPaths("src/**/*.ts", ["src/index.ts"], options);',
      'const four: readonly string[] = expandBraces("{a,b}{1..2}", options);',
      'const five: string = escapeGlob("a*");',
      'const six: boolean = isSafeGlob("src/**/*.ts", options);',
      'const seven: readonly string[] = matchWithinRoot("/srv/root", "assets/**", ["assets/a.png"], options);',
      'console.log(safe, policy, one, two, three, four, five, six, seven);'
    ].join('\n'), 'utf8');
    const result = runTsc(['--noEmit', '--strict', '--target', 'es2022', '--module', 'nodenext', '--moduleResolution', 'nodenext', 'check.ts'], { cwd: scratch });
    if (result.status !== 0) {
      process.stderr.write(result.stderr + result.stdout);
      process.exitCode = 1;
    } else {
      console.log('strict type check ok');
    }
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
}
