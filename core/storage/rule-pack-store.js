import { compareVersions, parseVersion } from './version.js';

export function validateRules(rules) {
  if (!Array.isArray(rules)) throw new TypeError('Rule pack rules must be an array.');
  for (const rule of rules) {
    if (!rule || typeof rule !== 'object' || typeof rule.type !== 'string' || !rule.type) {
      throw new TypeError('Every rule needs a non-empty type.');
    }
    if (rule.value !== undefined && typeof rule.value !== 'string') {
      throw new TypeError(`Rule ${rule.type} value must be a string.`);
    }
    if (rule.permission !== undefined && typeof rule.permission !== 'string') {
      throw new TypeError(`Rule ${rule.type} permission must be a string.`);
    }
    if (rule.purposes !== undefined
      && (!Array.isArray(rule.purposes) || rule.purposes.some((purpose) => typeof purpose !== 'string' || !purpose))) {
      throw new TypeError(`Rule ${rule.type} purposes must be non-empty strings.`);
    }
    if (rule.action !== undefined && typeof rule.action !== 'string') {
      throw new TypeError(`Rule ${rule.type} action must be a string.`);
    }
    if (['KNOWN_HASH', 'PHISHING_DOMAIN', 'ALLOWED_HOST', 'ALLOWED_DESTINATION'].includes(rule.type)
      && !rule.value) {
      throw new TypeError(`Rule ${rule.type} needs a non-empty value.`);
    }
    if (rule.type === 'PERMISSION_PURPOSE' && (!rule.permission || !Array.isArray(rule.purposes) || rule.purposes.length === 0)) {
      throw new TypeError('PERMISSION_PURPOSE needs a permission and at least one purpose.');
    }
  }
}

function validatePack(pack) {
  if (!pack || typeof pack.version !== 'string' || !Array.isArray(pack.rules)) {
    throw new TypeError('A rule pack needs a version and a rules array.');
  }
  parseVersion(pack.version);
  validateRules(pack.rules);
}

/** Atomic in-memory snapshot swap. A native store can persist the same snapshot. */
export class RulePackStore {
  #current;
  history = [];

  constructor(initialPack) {
    validatePack(initialPack);
    this.#current = structuredClone(initialPack);
    this.history.push({ version: initialPack.version, action: 'INITIAL' });
  }

  get current() {
    return structuredClone(this.#current);
  }

  swap(nextPack) {
    validatePack(nextPack);
    if (compareVersions(nextPack.version, this.#current.version) <= 0) {
      throw new RangeError('Delta versions must increase monotonically.');
    }
    // Assignment is the atomic commit point; validation happens before it.
    this.#current = structuredClone(nextPack);
    this.history.push({ version: nextPack.version, action: 'SWAPPED' });
    return this.current;
  }
}
