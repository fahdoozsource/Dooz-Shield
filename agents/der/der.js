import { AgentId, Severity, Verdict } from '../../core/bus/envelope.js';

const blockedSchemes = new Set(['file:', 'javascript:', 'data:', 'content:', 'intent:']);
const trackerKeys = new Set(['utm_source', 'utm_medium', 'gclid', 'fbclid']);

/** Network/link guard. It never performs a network request unless explicitly injected. */
export class DerAgent {
  id = AgentId.DER;
  #rulePack;

  constructor(rulePack = { phishingDomains: [], allowedHosts: [] }) {
    this.#rulePack = rulePack;
  }

  setRulePack(rulePack) {
    this.#rulePack = { ...this.#rulePack, ...rulePack };
  }

  async inspectLink(input) {
    const source = input ?? {};
    const rawUrl = typeof source === 'string' ? source : source.url;
    const redirects = typeof source === 'object' && Array.isArray(source.redirects) ? source.redirects : [];
    let url;
    try {
      url = new URL(rawUrl);
    } catch {
      return this.#result(Verdict.MALICIOUS, 1, Severity.HIGH, ['INVALID_URL'], 'BLOCK', true);
    }
    const evidence = [];
    let verdict = Verdict.SAFE;
    let confidence = 0.95;
    let severity = Severity.INFO;
    let action = 'ALLOW';
    let escalate = false;

    if (blockedSchemes.has(url.protocol)) {
      evidence.push('BLOCKED_URL_SCHEME');
      verdict = Verdict.MALICIOUS;
      severity = Severity.CRITICAL;
      action = 'BLOCK';
      escalate = true;
    } else if (!['http:', 'https:'].includes(url.protocol)) {
      evidence.push('UNSUPPORTED_URL_SCHEME');
      verdict = Verdict.SUSPICIOUS;
      severity = Severity.HIGH;
      action = 'BLOCK';
    } else {
      if (url.protocol === 'http:') {
        evidence.push('UNENCRYPTED_HTTP');
        if (verdict === Verdict.SAFE) verdict = Verdict.SUSPICIOUS;
        severity = Severity.MEDIUM;
        action = 'WARN';
      }
      if (url.username || url.password) {
        evidence.push('EMBEDDED_CREDENTIALS');
        verdict = Verdict.SUSPICIOUS;
        severity = Severity.HIGH;
        action = 'BLOCK';
      }
      const hostname = url.hostname.toLowerCase();
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes('xn--')) {
        evidence.push(hostname.includes('xn--') ? 'PUNYCODE_HOMOGRAPH' : 'RAW_IP_HOST');
        verdict = Verdict.SUSPICIOUS;
        confidence = Math.min(confidence, 0.75);
        severity = Severity.HIGH;
        action = 'INSPECT';
      }
      if ((this.#rulePack.phishingDomains ?? []).some((domain) => hostname === domain || hostname.endsWith(`.${domain}`))) {
        evidence.push('KNOWN_PHISHING_DOMAIN');
        verdict = Verdict.MALICIOUS;
        confidence = 1;
        severity = Severity.CRITICAL;
        action = 'BLOCK';
        escalate = true;
      }
      if ((this.#rulePack.allowedHosts ?? []).length > 0
        && !(this.#rulePack.allowedHosts ?? []).some((host) => hostname === host || hostname.endsWith(`.${host}`))) {
        evidence.push('HOST_OUTSIDE_ALLOWLIST');
        if (verdict === Verdict.SAFE) verdict = Verdict.SUSPICIOUS;
        action = 'INSPECT';
      }
      for (const key of url.searchParams.keys()) {
        if (trackerKeys.has(key.toLowerCase())) evidence.push('TRACKER_PARAMETER');
      }
    }

    if (redirects.length > 5) {
      evidence.push('REDIRECT_CHAIN_TOO_LONG');
      verdict = Verdict.SUSPICIOUS;
      severity = Severity.HIGH;
      action = 'BLOCK';
    }
    for (const redirect of redirects) {
      try {
        const next = new URL(redirect, url);
        if (blockedSchemes.has(next.protocol) || next.protocol === 'http:') {
          evidence.push('UNSAFE_REDIRECT');
          verdict = Verdict.MALICIOUS;
          severity = Severity.CRITICAL;
          action = 'BLOCK';
          escalate = true;
        }
      } catch {
        evidence.push('INVALID_REDIRECT');
        verdict = Verdict.SUSPICIOUS;
        action = 'BLOCK';
      }
    }

    return this.#result(verdict, confidence, severity, [...new Set(evidence)], action, escalate);
  }

  #result(verdict, confidence, severity, evidence, action, escalate) {
    return {
      agent_id: this.id,
      verdict,
      confidence,
      severity,
      artifacts: evidence.map((type) => ({ type, value: type })),
      recommended_action: action,
      escalate_to_purifier: escalate,
      evidence,
    };
  }

  async handle(event) {
    return this.inspectLink(event.payload);
  }
}
