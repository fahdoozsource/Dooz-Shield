import { AgentId, Severity, Verdict } from '../../core/bus/envelope.js';

const sensitivePermissions = new Set(['CAMERA', 'MICROPHONE', 'LOCATION', 'ACCESSIBILITY', 'SMS', 'CONTACTS']);
const defaultPurposes = Object.freeze({
  CAMERA: ['VIDEO_CAPTURE', 'QR_SCAN'],
  MICROPHONE: ['AUDIO_RECORDING', 'VOICE_ASSISTANT'],
  LOCATION: ['NAVIGATION', 'LOCAL_WEATHER'],
  ACCESSIBILITY: ['USER_ASSISTANCE'],
  SMS: ['MESSAGING'],
  CONTACTS: ['ADDRESS_BOOK'],
});

/** Runtime behavior and permission-purpose watcher. */
export class KashefAgent {
  id = AgentId.KASHEF;
  #rulePack;

  constructor(rulePack = {}) {
    this.#rulePack = {
      permissionPurposes: defaultPurposes,
      allowedDestinations: [],
      ...rulePack,
    };
  }

  setRulePack(rulePack) {
    this.#rulePack = { ...this.#rulePack, ...rulePack };
  }

  async assessPermission(observation) {
    if (!observation || typeof observation !== 'object') throw new TypeError('A permission observation is required.');
    const permission = String(observation.permission ?? 'UNKNOWN').toUpperCase();
    const purpose = String(observation.purpose ?? 'UNKNOWN').toUpperCase();
    const purposes = this.#rulePack.permissionPurposes?.[permission] ?? defaultPurposes[permission] ?? [];
    const justified = purposes.includes(purpose);
    const evidence = [];
    let score = justified ? 0.08 : 0.42;
    if (!justified) evidence.push('PERMISSION_PURPOSE_MISMATCH');
    if (sensitivePermissions.has(permission)) score += 0.12;
    if (observation.background === true && sensitivePermissions.has(permission)) {
      score += 0.24;
      evidence.push('SENSITIVE_BACKGROUND_ACCESS');
    }
    if (['ACCESSIBILITY', 'SMS'].includes(permission)) {
      score += 0.2;
      evidence.push('HIGH_RISK_PERMISSION');
    }
    if (observation.network === true) {
      const destination = String(observation.destination ?? '').toLowerCase();
      const allowed = (this.#rulePack.allowedDestinations ?? []).map((host) => host.toLowerCase());
      if (!allowed.includes(destination)) {
        score += 0.28;
        evidence.push('UNAPPROVED_NETWORK_DESTINATION');
      }
    }
    if (observation.exfiltrationPattern === true) {
      score += 0.35;
      evidence.push('COVERT_EXFILTRATION_PATTERN');
    }
    score = Math.min(1, Number(score.toFixed(3)));
    const verdict = score >= 0.85 && evidence.includes('COVERT_EXFILTRATION_PATTERN')
      ? Verdict.MALICIOUS
      : score >= 0.55 ? Verdict.SUSPICIOUS : Verdict.SAFE;
    const severity = verdict === Verdict.MALICIOUS ? Severity.CRITICAL
      : verdict === Verdict.SUSPICIOUS ? Severity.HIGH : Severity.INFO;
    const action = verdict === Verdict.MALICIOUS ? 'REVOKE_PERMISSION'
      : verdict === Verdict.SUSPICIOUS ? 'INSPECT' : 'ALLOW';
    return {
      agent_id: this.id,
      verdict,
      confidence: Math.max(0.55, score),
      severity,
      anomaly_score: score,
      artifacts: evidence.map((type) => ({ type, value: type })),
      recommended_action: action,
      escalate_to_purifier: score >= 0.7,
      evidence,
      privacy: {
        app_id: observation.appId ?? 'unknown',
        permission,
        purpose,
        justified,
        revocation_key: verdict === Verdict.SAFE ? null : 'privacy.revoke_permission',
      },
    };
  }

  buildPrivacyReport(appId, observations) {
    if (!Array.isArray(observations) || observations.length === 0) {
      return { app_id: appId, score: 100, recommendations: ['privacy.no_issues'] };
    }
    const scored = observations.map((observation) => ({
      permission: observation.permission,
      justified: (this.#rulePack.permissionPurposes?.[observation.permission] ?? []).includes(observation.purpose),
    }));
    const unjustified = scored.filter((item) => !item.justified).length;
    const score = Math.max(0, Math.round(100 - (unjustified / scored.length) * 100));
    return {
      app_id: appId,
      score,
      recommendations: unjustified > 0 ? ['privacy.review_permissions', 'privacy.revoke_permission'] : ['privacy.no_issues'],
    };
  }

  async handle(event) {
    return this.assessPermission(event.payload.observation ?? event.payload);
  }
}
