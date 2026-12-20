import { AgentId, Severity, Verdict } from '../../core/bus/envelope.js';
import { sha256Hex, shannonEntropy, toBytes } from '../../core/storage/hash.js';

const executableMagic = [
  { bytes: [0x7f, 0x45, 0x4c, 0x46], evidence: 'ELF_EXECUTABLE' },
  { bytes: [0x4d, 0x5a], evidence: 'PE_EXECUTABLE' },
  { bytes: [0xca, 0xfe, 0xba, 0xbe], evidence: 'JAVA_CLASS' },
  { bytes: [0x50, 0x4b, 0x03, 0x04], evidence: 'ZIP_APK_ARCHIVE' },
];

const dangerousMarkers = [
  'child_process', 'runtime.getruntime', 'dexclassloader', 'eval(',
  'base64.decode', 'system(', 'process.env', 'cmd.exe', 'powershell',
];

/** Pre-commit sentinel: inspect structure before an artifact is committed. */
export class SaqrAgent {
  id = AgentId.SAQR;
  #rulePack;

  constructor(rulePack = { knownHashes: [], maxBytes: 10 * 1024 * 1024 }) {
    this.#rulePack = rulePack;
  }

  setRulePack(rulePack) {
    this.#rulePack = { ...this.#rulePack, ...rulePack };
  }

  async inspectFile(artifact) {
    if (!artifact || typeof artifact !== 'object') throw new TypeError('An artifact is required.');
    const hasContent = artifact.bytes !== undefined || artifact.content !== undefined;
    const bytes = hasContent ? toBytes(artifact.bytes ?? artifact.content) : new Uint8Array();
    if (bytes.length > (this.#rulePack.maxBytes ?? 10 * 1024 * 1024)) {
      return this.#report(Verdict.SUSPICIOUS, 0.99, Severity.HIGH, ['FILE_SIZE_LIMIT'], 'QUARANTINE', true);
    }
    if (!hasContent && !artifact.sha256) {
      return this.#report(Verdict.SUSPICIOUS, 0.99, Severity.MEDIUM, ['MISSING_ARTIFACT_CONTENT'], 'INSPECT', false);
    }
    // Content is always hashed locally; a caller-supplied hash cannot bypass inspection.
    const hash = hasContent ? await sha256Hex(bytes) : artifact.sha256;
    const evidence = [];
    let verdict = Verdict.SAFE;
    let confidence = 0.96;
    let severity = Severity.INFO;
    let action = 'ALLOW';
    let escalate = false;

    if ((this.#rulePack.knownHashes ?? []).includes(hash)) {
      verdict = Verdict.MALICIOUS;
      confidence = 1;
      severity = Severity.CRITICAL;
      evidence.push('KNOWN_MALICIOUS_HASH');
      action = 'QUARANTINE';
      escalate = true;
    } else {
      const magic = executableMagic.find((candidate) => candidate.bytes.every((byte, index) => bytes[index] === byte));
      if (magic) evidence.push(magic.evidence);
      const text = new TextDecoder().decode(bytes.slice(0, 4096)).toLowerCase();
      const marker = dangerousMarkers.find((candidate) => text.includes(candidate));
      if (marker) {
        evidence.push('DANGEROUS_STRUCTURAL_MARKER');
        verdict = Verdict.SUSPICIOUS;
        confidence = 0.82;
        severity = Severity.HIGH;
        action = 'QUARANTINE';
        escalate = true;
      }
      const entropy = shannonEntropy(bytes);
      if (entropy >= 7.5 && (magic || /\.(apk|exe|dll|so|jar)$/i.test(artifact.name ?? ''))) {
        evidence.push('HIGH_ENTROPY_EXECUTABLE');
        if (verdict === Verdict.SAFE) verdict = Verdict.SUSPICIOUS;
        confidence = Math.min(confidence, 0.68);
        severity = Severity.MEDIUM;
        action = 'INSPECT';
      }
      if (bytes.length === 0) {
        evidence.push('EMPTY_ARTIFACT');
        verdict = Verdict.SUSPICIOUS;
        confidence = 0.9;
        severity = Severity.MEDIUM;
        action = 'INSPECT';
      }
    }

    return {
      ...this.#report(verdict, confidence, severity, evidence, action, escalate),
      metadata: { sha256: hash, hash_verified: hasContent, entropy: shannonEntropy(bytes), size: bytes.length },
    };
  }

  #report(verdict, confidence, severity, evidence, action, escalate) {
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
    return this.inspectFile(event.payload.artifact);
  }
}
