/**
 * Shared IPC vocabulary. The same values are represented in agent_events.proto.
 * User-facing text is deliberately represented by locale keys, never by raw copy.
 */
export const AgentId = Object.freeze({
  MANAGER: 'manager',
  PURIFIER: 'purifier',
  SAQR: 'saqr',
  DER: 'der',
  KASHEF: 'kashef',
  BAHETH: 'baheth',
});

export const LifecycleState = Object.freeze({
  SLEEPING: 'SLEEPING',
  WAKING: 'WAKING',
  ACTIVE: 'ACTIVE',
  REPORTING: 'REPORTING',
});

export const Severity = Object.freeze({
  INFO: 'INFO',
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
  CRITICAL: 'CRITICAL',
});

export const Verdict = Object.freeze({
  SAFE: 'SAFE',
  SUSPICIOUS: 'SUSPICIOUS',
  MALICIOUS: 'MALICIOUS',
  CLEAN: 'CLEAN',
  REMEDIATED: 'REMEDIATED',
  DEFERRED: 'DEFERRED',
  ERROR: 'ERROR',
});

export const EventType = Object.freeze({
  BASELINE: 'event.scan.baseline',
  FILE_PRE_WRITE: 'event.file.pre_write',
  DOWNLOAD_STARTED: 'event.download.started',
  LINK_CLICKED: 'event.link.clicked',
  PERMISSION_ACCESSED: 'event.permission.accessed',
  DELTA_REFRESH: 'event.delta.refresh',
  PURIFIER_ESCALATION: 'event.purifier.escalation',
  SCREEN_OFF: 'event.screen.off',
});

const severityValues = new Set(Object.values(Severity));
const verdictValues = new Set(Object.values(Verdict));

/**
 * Validate the wire envelope at the trust boundary.
 * @param {Record<string, unknown>} envelope
 * @returns {Record<string, unknown>} the validated envelope
 */
export function validateEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object') {
    throw new TypeError('Event envelope must be an object.');
  }
  const requiredStrings = ['event_id', 'agent_id', 'event_type', 'recommended_action', 'locale_key'];
  for (const key of requiredStrings) {
    if (typeof envelope[key] !== 'string' || envelope[key].length === 0) {
      throw new TypeError(`Envelope field ${key} must be a non-empty string.`);
    }
  }
  if (typeof envelope.confidence !== 'number' || !Number.isFinite(envelope.confidence)
    || envelope.confidence < 0 || envelope.confidence > 1) {
    throw new RangeError('Envelope confidence must be between 0 and 1.');
  }
  if (!severityValues.has(envelope.severity)) {
    throw new RangeError('Envelope severity is invalid.');
  }
  if (!verdictValues.has(envelope.verdict)) {
    throw new RangeError('Envelope verdict is invalid.');
  }
  if (!Array.isArray(envelope.artifacts)) {
    throw new TypeError('Envelope artifacts must be an array.');
  }
  if (!Number.isInteger(envelope.latency_us) || envelope.latency_us < 0) {
    throw new RangeError('Envelope latency_us must be a non-negative integer.');
  }
  if (!Number.isFinite(envelope.timestamp_ms)) {
    throw new TypeError('Envelope timestamp_ms must be finite.');
  }
  return envelope;
}

/**
 * Build a complete envelope with safe defaults for optional metadata.
 */
export function createEnvelope(input) {
  const envelope = {
    event_id: input.event_id,
    agent_id: input.agent_id ?? AgentId.MANAGER,
    event_type: input.event_type,
    confidence: input.confidence ?? 0,
    severity: input.severity ?? Severity.INFO,
    verdict: input.verdict ?? Verdict.SAFE,
    artifacts: input.artifacts ?? [],
    recommended_action: input.recommended_action ?? 'NONE',
    latency_us: input.latency_us ?? 0,
    locale_key: input.locale_key ?? 'en',
    timestamp_ms: input.timestamp_ms ?? Date.now(),
    escalate_to_purifier: input.escalate_to_purifier ?? false,
    notification: input.notification ?? null,
    metadata: input.metadata ?? {},
  };
  return validateEnvelope(envelope);
}
