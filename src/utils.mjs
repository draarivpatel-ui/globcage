export function nullObject() {
  return Object.create(null);
}

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function deepFreeze(value, seen = new Set()) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return value;
  if (seen.has(value)) return value;
  seen.add(value);
  if (typeof value === 'object') {
    for (const key of Object.keys(value)) deepFreeze(value[key], seen);
  }
  return Object.freeze(value);
}

function copyForFreeze(value, seen) {
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return seen.get(value);
  if (Array.isArray(value)) {
    const copy = [];
    seen.set(value, copy);
    for (const item of value) copy.push(copyForFreeze(item, seen));
    return copy;
  }
  const copy = nullObject();
  seen.set(value, copy);
  for (const key of Object.keys(value)) copy[key] = copyForFreeze(value[key], seen);
  return copy;
}

export function deepFreezeCopy(value) {
  if (value === null || typeof value !== 'object') return value;
  return deepFreeze(copyForFreeze(value, new Map()));
}

export const DANGEROUS_KEYS = Object.freeze(['__proto__', 'constructor', 'prototype', 'toString', 'valueOf']);

export function hasDangerousKey(value, depth = 0) {
  if (value === null || typeof value !== 'object' || depth > 8) return false;
  for (const key of Object.keys(value)) {
    if (DANGEROUS_KEYS.includes(key)) return true;
    if (hasDangerousKey(value[key], depth + 1)) return true;
  }
  return false;
}

export function makeFinding(code, severity, message, extras = {}) {
  const finding = nullObject();
  finding.code = code;
  finding.severity = severity;
  finding.message = message;
  if (typeof extras.offset === 'number') finding.offset = extras.offset;
  if (extras.detail !== undefined) finding.detail = deepFreezeCopy(extras.detail);
  return Object.freeze(finding);
}

export function pushFinding(findings, finding, maxFindings, state) {
  state.total = (state.total || 0) + 1;
  if (finding.severity === 'critical' || finding.severity === 'high') state.blocking = true;
  if (maxFindings === 0) {
    state.capped = true;
    state.failClosed = true;
    return;
  }
  if (findings.length < maxFindings) {
    findings.push(finding);
    return;
  }
  state.capped = true;
}

export function hasBlockingFinding(findings) {
  return findings.some((finding) => finding.severity === 'critical' || finding.severity === 'high');
}

export function codePoints(text) {
  return Array.from(text);
}

export function utf8ByteLength(text) {
  let total = 0;
  for (const char of text) {
    const cp = char.codePointAt(0);
    if (cp <= 0x7f) total += 1;
    else if (cp <= 0x7ff) total += 2;
    else if (cp <= 0xffff) total += 3;
    else total += 4;
  }
  return total;
}

export function isHighSurrogate(unit) {
  return unit >= 0xd800 && unit <= 0xdbff;
}

export function isLowSurrogate(unit) {
  return unit >= 0xdc00 && unit <= 0xdfff;
}

export function firstUnpairedSurrogateOffset(text) {
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (isHighSurrogate(unit)) {
      const next = index + 1 < text.length ? text.charCodeAt(index + 1) : 0;
      if (!isLowSurrogate(next)) return index;
      index += 1;
    } else if (isLowSurrogate(unit)) {
      return index;
    }
  }
  return -1;
}

export function bidiOrLineControlOffset(text) {
  for (let index = 0; index < text.length; index += 1) {
    const cp = text.codePointAt(index);
    if (
      cp === 0x061c ||
      cp === 0x200e || cp === 0x200f ||
      cp === 0x2028 || cp === 0x2029 ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069)
    ) return index;
    if (cp > 0xffff) index += 1;
  }
  return -1;
}

export function controlCharacterOffset(text) {
  for (let index = 0; index < text.length; index += 1) {
    const cp = text.codePointAt(index);
    if (cp !== 0 && (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f))) return index;
    if (cp > 0xffff) index += 1;
  }
  return -1;
}

export function normalizeSeparators(text) {
  return text.replaceAll('\\', '/');
}

export function splitPath(text) {
  return text.split('/');
}

export function canonicalChar(char, caseSensitive) {
  return caseSensitive ? char : char.toLowerCase();
}

export function charsEqual(left, right, caseSensitive) {
  return canonicalChar(left, caseSensitive) === canonicalChar(right, caseSensitive);
}

export function integerInRange(value, minimum, maximum) {
  return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}

export function isPlainObjectOrUndefined(value) {
  return value === undefined || isPlainObject(value);
}

export function uniqueStrings(values) {
  return Object.freeze(Array.from(new Set(values)));
}
