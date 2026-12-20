import { AgentId, Severity, Verdict } from '../../core/bus/envelope.js';
import { toBytes } from '../../core/storage/hash.js';
import { compareVersions, parseVersion } from '../../core/storage/version.js';
import { validateRules } from '../../core/storage/rule-pack-store.js';

function bytesToBase64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function hmac(secret, value) {
  const key = await globalThis.crypto.subtle.importKey(
    'raw', toBytes(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'],
  );
  return globalThis.crypto.subtle.sign('HMAC', key, toBytes(value));
}

function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    const encoded = JSON.stringify(value);
    if (encoded === undefined) throw new TypeError('Bundle contains a non-JSON value.');
    return encoded;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  return `{${Object.keys(value).sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
}

function canonicalBundle(bundle) {
  return canonicalize({ version: bundle.version, payload: bundle.payload });
}

/** Sign a bundle for tests or an approved provisioning tool. Never embed a production key. */
export async function signBundle(bundle, secret) {
  if (!bundle || typeof bundle.version !== 'string' || !bundle.payload) {
    throw new TypeError('A signed bundle needs a version and payload.');
  }
  parseVersion(bundle.version);
  validateRules(bundle.payload.rules);
  const signature = bytesToBase64(new Uint8Array(await hmac(secret, canonicalBundle(bundle))));
  return { ...bundle, signature };
}

/** Verified, non-blocking threat-intelligence delta updater. */
export class BahethAgent {
  id = AgentId.BAHETH;
  #store;
  #secret;
  #budget;

  constructor({ store, secret, budget }) {
    if (!store || !secret || !budget) throw new TypeError('Baheth requires a rule store, signing secret, and budget.');
    this.#store = store;
    this.#secret = secret;
    this.#budget = budget;
  }

  async verify(bundle) {
    if (!bundle || typeof bundle.version !== 'string' || !bundle.payload
      || !Array.isArray(bundle.payload.rules) || typeof bundle.signature !== 'string') return false;
    try {
      validateRules(bundle.payload.rules);
      const key = await globalThis.crypto.subtle.importKey(
        'raw', toBytes(this.#secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'],
      );
      const valid = await globalThis.crypto.subtle.verify(
        'HMAC', key, base64ToBytes(bundle.signature), toBytes(canonicalBundle(bundle)),
      );
      return valid && compareVersions(bundle.version, this.#store.current.version) > 0;
    } catch {
      return false;
    }
  }

  async update(bundle, context = {}) {
    const budget = this.#budget.evaluate(this.id, context);
    if (!budget.allowed) {
      return {
        agent_id: this.id,
        verdict: Verdict.DEFERRED,
        confidence: 1,
        severity: Severity.INFO,
        artifacts: [{ type: budget.reason, value: budget.reason }],
        recommended_action: 'DEFER_UPDATE',
        escalate_to_purifier: false,
        evidence: [budget.reason],
        metadata: { updated: false },
      };
    }
    if (!await this.verify(bundle)) {
      return {
        agent_id: this.id,
        verdict: Verdict.SUSPICIOUS,
        confidence: 1,
        severity: Severity.HIGH,
        artifacts: [{ type: 'INVALID_DELTA_SIGNATURE', value: 'INVALID_DELTA_SIGNATURE' }],
        recommended_action: 'REJECT_DELTA',
        escalate_to_purifier: false,
        evidence: ['INVALID_DELTA_SIGNATURE'],
        metadata: { updated: false },
      };
    }
    // Merge deltas into the current snapshot; REMOVE rules are explicit tombstones.
    const ruleKey = (rule) => JSON.stringify([rule.type, rule.value ?? '', rule.permission ?? '']);
    const merged = new Map(this.#store.current.rules.map((rule) => [ruleKey(rule), rule]));
    for (const rule of bundle.payload.rules) {
      if (rule.action === 'REMOVE') merged.delete(ruleKey(rule));
      else merged.set(ruleKey(rule), rule);
    }
    this.#store.swap({ version: bundle.version, rules: [...merged.values()] });
    return {
      agent_id: this.id,
      verdict: Verdict.SAFE,
      confidence: 1,
      severity: Severity.INFO,
      artifacts: [{ type: 'SIGNED_DELTA_VERIFIED', value: bundle.version }],
      recommended_action: 'ACTIVATE_RULE_PACK',
      escalate_to_purifier: false,
      evidence: ['SIGNED_DELTA_VERIFIED'],
      metadata: { updated: true, version: bundle.version },
    };
  }

  async handle(event) {
    return this.update(event.payload.bundle, event.payload.context ?? {});
  }
}
