import { AgentId, Severity, Verdict } from '../../core/bus/envelope.js';
import { InMemoryActionDispatcher } from '../../platform/shared/adapters.js';
import { QuarantineStore } from '../../core/storage/quarantine.js';
import { sha256Hex } from '../../core/storage/hash.js';
import { SaqrAgent } from '../saqr/saqr.js';

const severityRank = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

/** Deep verification and remediation coordinator. Destructive actions are adapter-controlled. */
export class PurifierAgent {
  id = AgentId.PURIFIER;
  #saqr;
  #quarantine;
  #actions;

  constructor({ saqr = new SaqrAgent(), quarantine = new QuarantineStore(), actions = new InMemoryActionDispatcher() } = {}) {
    this.#saqr = saqr;
    this.#quarantine = quarantine;
    this.#actions = actions;
  }

  async #remediate(artifact, inspection) {
    const hasContent = artifact.bytes !== undefined || artifact.content !== undefined;
    const expectedHash = hasContent
      ? await sha256Hex(artifact.bytes ?? artifact.content)
      : artifact.sha256 ?? null;
    const quarantined = this.#quarantine.quarantine(artifact, inspection.verdict);
    await this.#actions.quarantine(artifact, inspection.verdict);
    const integrityVerified = expectedHash ? await this.verifyIntegrity(artifact, expectedHash) : false;
    return { status: quarantined.status, integrity_verified: integrityVerified };
  }

  async scanBaseline(artifacts) {
    if (!Array.isArray(artifacts)) throw new TypeError('Baseline artifacts must be an array.');
    const results = [];
    let remediated = false;
    let highestSeverity = Severity.INFO;
    for (const artifact of artifacts) {
      const inspection = await this.#saqr.inspectFile(artifact);
      const result = { artifact: artifact.name ?? artifact.path ?? 'artifact', ...inspection };
      results.push(result);
      if (severityRank[inspection.severity] > severityRank[highestSeverity]) highestSeverity = inspection.severity;
      if ([Verdict.MALICIOUS, Verdict.SUSPICIOUS].includes(inspection.verdict)) {
        result.remediation = await this.#remediate(artifact, inspection);
        remediated = true;
      }
    }
    const verdict = remediated ? Verdict.REMEDIATED : Verdict.CLEAN;
    return {
      agent_id: this.id,
      verdict,
      confidence: remediated ? 0.9 : 0.98,
      severity: highestSeverity,
      artifacts: results.flatMap((result) => result.artifacts),
      recommended_action: remediated ? 'VERIFY_INTEGRITY' : 'NONE',
      escalate_to_purifier: false,
      evidence: results.flatMap((result) => result.evidence ?? []),
      metadata: { results, remediated },
    };
  }

  async verifyIntegrity(artifact, expectedHash) {
    const hasContent = artifact.bytes !== undefined || artifact.content !== undefined;
    if (!hasContent || !expectedHash) return false;
    const actualHash = await sha256Hex(artifact.bytes ?? artifact.content);
    return actualHash === expectedHash;
  }

  async handle(event) {
    if (event.event_type === 'event.purifier.escalation') {
      const artifact = event.payload.artifact;
      const inspection = await this.#saqr.inspectFile(artifact);
      if ([Verdict.MALICIOUS, Verdict.SUSPICIOUS].includes(inspection.verdict)) {
        const remediation = await this.#remediate(artifact, inspection);
        return {
          ...inspection,
          agent_id: this.id,
          verdict: Verdict.REMEDIATED,
          recommended_action: 'VERIFY_INTEGRITY',
          escalate_to_purifier: false,
          metadata: { remediation, integrity_verified: remediation.integrity_verified },
        };
      }
      return { ...inspection, agent_id: this.id, verdict: Verdict.CLEAN, escalate_to_purifier: false };
    }
    return this.scanBaseline(event.payload.artifacts ?? []);
  }
}
