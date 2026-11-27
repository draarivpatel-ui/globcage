#!/usr/bin/env node
import {
  GLOBCAGE_VERSION,
  GlobCageError,
  auditGlob,
  escapeGlob,
  expandBraces,
  filterPaths,
  matchGlob
} from '../src/index.mjs';

const STDIN_LIMIT_BYTES = 1024 * 1024;

function neutralize(text) {
  let output = '';
  for (const char of String(text)) {
    const cp = char.codePointAt(0);
    const unsafe = cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) ||
      cp === 0x061c || cp === 0x200e || cp === 0x200f ||
      cp === 0x2028 || cp === 0x2029 ||
      (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
    if (!unsafe) {
      output += char;
    } else if (cp <= 0xffff) {
      output += '\\u' + cp.toString(16).padStart(4, '0');
    } else {
      output += '\\u{' + cp.toString(16) + '}';
    }
  }
  return output;
}

function printLine(text = '') {
  process.stdout.write(neutralize(text) + '\n');
}

function printJson(value) {
  process.stdout.write(neutralize(JSON.stringify(value)) + '\n');
}

function printError(error) {
  const code = error instanceof GlobCageError ? error.code : 'GLOBCAGE_CLI_ERROR';
  process.stderr.write(neutralize(code + ': ' + (error instanceof Error ? error.message : String(error))) + '\n');
}

function usage() {
  printLine('globcage ' + GLOBCAGE_VERSION);
  printLine('usage: globcage <command> [arguments] [--policy <name>] [--json]');
  printLine('commands: audit <pattern>, match <pattern> <path>, expand <pattern>, escape <segment>, filter <pattern>');
  printLine('use - as an argument to read that value from bounded stdin');
}

function parseArgs(argv) {
  const positional = [];
  const options = { json: false, policy: undefined, help: false, version: false };
  let positionalOnly = false;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (positionalOnly) {
      positional.push(arg);
    } else if (arg === '--') {
      positionalOnly = true;
    } else if (arg === '--json') {
      options.json = true;
    } else if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else if (arg === '--version' || arg === '-v') {
      options.version = true;
    } else if (arg === '--policy') {
      if (index + 1 >= argv.length) throw new Error('--policy requires a value');
      options.policy = argv[index + 1];
      index += 1;
    } else if (arg.startsWith('--policy=')) {
      options.policy = arg.slice('--policy='.length);
    } else if (arg.startsWith('-') && arg !== '-') {
      throw new Error('unknown option: ' + arg);
    } else {
      positional.push(arg);
    }
  }
  return { positional, options };
}

async function readStdin() {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    total += chunk.length;
    if (total > STDIN_LIMIT_BYTES) throw new Error('stdin exceeds the 1048576 byte input budget');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function valueArg(positional, index, label) {
  if (positional[index] === undefined || positional[index] === '-') return readStdin();
  return positional[index];
}

function splitLinesExactly(input) {
  const lines = input.split('\n');
  if (input.endsWith('\n')) lines.pop();
  return lines.map((line) => line.endsWith('\r') ? line.slice(0, -1) : line);
}

function policyOptions(options) {
  return options.policy === undefined ? undefined : { policy: options.policy };
}

async function main() {
  const { positional, options } = parseArgs(process.argv.slice(2));
  if (options.version) {
    printLine('globcage ' + GLOBCAGE_VERSION);
    return 0;
  }
  if (options.help) {
    usage();
    return 0;
  }
  const command = positional[0];
  const policy = policyOptions(options);
  if (command === 'audit') {
    const pattern = await valueArg(positional, 1, 'pattern');
    const report = auditGlob(pattern, policy);
    if (options.json) {
      printJson(report);
    } else {
      printLine('safe=' + String(report.safe) + ' valid=' + String(report.valid));
      for (const finding of report.findings) {
        printLine(finding.severity + ' ' + finding.code + (typeof finding.offset === 'number' ? ' @' + finding.offset : '') + ' ' + finding.message);
      }
    }
    return report.safe ? 0 : 1;
  }
  if (command === 'match') {
    if (positional.length < 2) throw new Error('match requires a pattern and a candidate path');
    const pattern = positional[1];
    const candidate = await valueArg(positional, 2, 'path');
    const matched = matchGlob(pattern, candidate, policy);
    if (options.json) printJson({ match: matched });
    else printLine(matched ? 'match' : 'no-match');
    return matched ? 0 : 1;
  }
  if (command === 'expand') {
    const pattern = await valueArg(positional, 1, 'pattern');
    const expanded = expandBraces(pattern, policy);
    if (options.json) printJson({ expansions: expanded });
    else for (const value of expanded) printLine(value);
    return 0;
  }
  if (command === 'escape') {
    const literal = await valueArg(positional, 1, 'segment');
    const escaped = escapeGlob(literal, policy);
    if (options.json) printJson({ escaped });
    else printLine(escaped);
    return 0;
  }
  if (command === 'filter') {
    if (positional.length < 2) throw new Error('filter requires a pattern on the command line');
    const input = await readStdin();
    const candidates = splitLinesExactly(input);
    const matches = filterPaths(positional[1], candidates, policy);
    if (options.json) printJson({ matches });
    else for (const value of matches) printLine(value);
    return matches.length > 0 ? 0 : 1;
  }
  usage();
  return 2;
}

main().then((code) => {
  process.exitCode = code;
}).catch((error) => {
  printError(error);
  process.exitCode = error instanceof GlobCageError ? 1 : 2;
});
