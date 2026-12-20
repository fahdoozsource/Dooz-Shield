import {
  AgentId, EventType, LifecycleState, Severity, Verdict, createEnvelope,
} from '../bus/envelope.js';
import { AgentLifecycle } from './lifecycle.js';
import { BudgetGovernor } from './budget.js';

const wakeLatchByEvent = Object.freeze({
  [EventType.BASELINE]: 'package_changed',
  [EventType.FILE_PRE_WRITE]: 'download_started',
  [EventType.DOWNLOAD_STARTED]: 'download_started',
  [EventType.LINK_CLICKED]: 'link_clicked',
  [EventType.PERMISSION_ACCESSED]: 'permission_changed',
  [EventType.DELTA_REFRESH]: 'screen_on',
});

const routes = Object.freeze({
  [EventType.BASELINE]: AgentId.PURIFIER,
  [EventType.FILE_PRE_WRITE]: AgentId.SAQR,
  [EventType.DOWNLOAD_STARTED]: AgentId.SAQR,
  [EventType.LINK_CLICKED]: AgentId.DER,
  [EventType.PERMISSION_ACCESSED]: AgentId.KASHEF,
  [EventType.DELTA_REFRESH]: AgentId.BAHETH,
  [EventType.PURIFIER_ESCALATION]: AgentId.PURIFIER,
});

/** Central orchestrator: one route, one active sub-agent, explicit policy actions. */
export class Manager {
  #bus;
  #agents;
  #store;
  #actions;
  #wakeLatches;
  #rulePackStore;
  #idGenerator;
  #nowUs;
  #timestamp;
  managerLifecycle = new AgentLifecycle(AgentId.MANAGER);
  lifecycles = new Map();
  budget;

  constructor({
    bus, agents, store, actions, wakeLatches, rulePackStore, budget,
    idGenerator = () => crypto.randomUUID(), nowUs = () => performance.now() * 1000,
    timestamp = () => Date.now(),
  }) {
    if (!bus || !agents || !store || !actions || !wakeLatches || !rulePackStore || !budget) {
      throw new TypeError('Manager dependencies are incomplete.');
    }
    this.#bus = bus;
    this.#agents = agents;
    this.#store = store;
    this.#actions = actions;
    this.#wakeLatches = wakeLatches;
    this.#rulePackStore = rulePackStore;
    this.#idGenerator = idGenerator;
    this.#nowUs = nowUs;
    this.#timestamp = timestamp;
    this.budget = budget;
    for (const [id, agent] of Object.entries(agents)) {
      this.lifecycles.set(id, new AgentLifecycle(id));
    }
    this.#applyRulePack();
    this.#bus.subscribe('*', (event) => this.handle(event));
  }

  async handle(event) {
    event = { ...event, payload: event.payload ?? {} };
    const latch = wakeLatchByEvent[event.event_type];
    if (latch) this.#wakeLatches.disarm?.(latch);
    const started = this.#nowUs();
    const manager = this.managerLifecycle;
    manager.wake(this.#timestamp());
    manager.activate(this.#timestamp());
    const agentId = routes[event.event_type] ?? AgentId.MANAGER;
    const agent = this.#agents[agentId];
    const lifecycle = this.lifecycles.get(agentId);
    let report;
    try {
      if (event.event_type === EventType.SCREEN_OFF) {
        report = { verdict: Verdict.SAFE, confidence: 1, severity: Severity.INFO, recommended_action: 'SLEEP', evidence: [] };
      } else {
        if (!agent) throw new Error(`No route for event type ${event.event_type}.`);
        lifecycle.wake(this.#timestamp());
        lifecycle.activate(this.#timestamp());
        const decision = this.budget.evaluate(agentId, event.payload.context ?? {});
        if (!decision.allowed) {
          report = this.#deferredReport(agentId, decision.reason);
          lifecycle.sleep(this.#timestamp());
        } else {
          report = await agent.handle(event);
          lifecycle.report(this.#timestamp());
          lifecycle.sleep(this.#timestamp());
        }
      }
      const envelope = this.#makeEnvelope(event, agentId, report, started);
      await this.#recordAndAct(envelope, event);
      if (envelope.escalate_to_purifier && agentId !== AgentId.PURIFIER) this.#escalate(event, envelope);
      if (agentId === AgentId.BAHETH && report.metadata?.updated) this.#applyRulePack();
      manager.report(this.#timestamp());
      manager.sleep(this.#timestamp());
      return envelope;
    } catch (error) {
      this.#sleepIfNeeded(lifecycle);
      const errorReport = {
        verdict: Verdict.ERROR,
        confidence: 0,
        severity: Severity.HIGH,
        artifacts: [{ type: 'AGENT_ERROR', value: 'AGENT_ERROR' }],
        recommended_action: 'REVIEW_ERROR',
        escalate_to_purifier: false,
        evidence: ['AGENT_ERROR'],
        metadata: { error_name: error.name ?? 'Error' },
      };
      const envelope = this.#makeEnvelope(event, agentId, errorReport, started);
      await this.#recordAndAct(envelope, event);
      this.#sleepIfNeeded(manager);
      return envelope;
    }
  }

  #makeEnvelope(event, agentId, report, started) {
    return createEnvelope({
      event_id: event.event_id,
      agent_id: agentId,
      event_type: event.event_type,
      confidence: report.confidence ?? 0,
      severity: report.severity ?? Severity.INFO,
      verdict: report.verdict ?? Verdict.SAFE,
      artifacts: report.artifacts ?? [],
      recommended_action: report.recommended_action ?? 'NONE',
      latency_us: Math.max(0, Math.round(this.#nowUs() - started)),
      locale_key: event.locale_key ?? 'en',
      timestamp_ms: this.#timestamp(),
      escalate_to_purifier: report.escalate_to_purifier ?? false,
      notification: this.#notificationFor(report),
      metadata: {
        ...report.metadata,
        evidence: report.evidence ?? [],
        anomaly_score: report.anomaly_score,
        privacy: report.privacy,
      },
    });
  }

  #deferredReport(agentId, reason) {
    return {
      agent_id: agentId,
      verdict: Verdict.DEFERRED,
      confidence: 1,
      severity: Severity.INFO,
      artifacts: [{ type: reason, value: reason }],
      recommended_action: 'DEFER',
      escalate_to_purifier: false,
      evidence: [reason],
    };
  }

  #notificationFor(report) {
    if (report.verdict === Verdict.DEFERRED) return { locale_key: 'notification.deferred', params: {} };
    if (report.verdict === Verdict.MALICIOUS) return { locale_key: 'notification.blocked', params: {} };
    if (report.verdict === Verdict.SUSPICIOUS || report.verdict === Verdict.ERROR) {
      return { locale_key: 'notification.review', params: {} };
    }
    if (report.metadata?.updated) return { locale_key: 'notification.updated', params: { version: report.metadata.version } };
    if (report.verdict === Verdict.REMEDIATED) return { locale_key: 'notification.remediated', params: {} };
    return { locale_key: 'notification.clean', params: {} };
  }

  async #recordAndAct(envelope, event) {
    const entry = {
      event_id: envelope.event_id,
      event_type: envelope.event_type,
      agent_id: envelope.agent_id,
      verdict: envelope.verdict,
      severity: envelope.severity,
      confidence: envelope.confidence,
      latency_us: envelope.latency_us,
      recommended_action: envelope.recommended_action,
      locale_key: envelope.locale_key,
      timestamp_ms: envelope.timestamp_ms,
      evidence: envelope.metadata.evidence,
      notification: envelope.notification,
    };
    this.#store.append(entry);
    const hasArtifact = event.payload.artifact ?? event.payload.observation?.artifact;
    const purifierWillQuarantine = envelope.recommended_action === 'QUARANTINE'
      && envelope.escalate_to_purifier && hasArtifact;
    if (!['ALLOW', 'NONE', 'SLEEP', 'DEFER'].includes(envelope.recommended_action)
      && envelope.agent_id !== AgentId.PURIFIER && !purifierWillQuarantine) {
      await this.#actions.dispatch(envelope.recommended_action, hasArtifact ?? event.payload);
    }
    if (envelope.notification) await this.#actions.notify(envelope.notification);
  }

  #escalate(event, envelope) {
    const artifact = event.payload.artifact ?? event.payload.observation?.artifact;
    if (!artifact) {
      envelope.metadata.escalation_requested = true;
      return;
    }
    this.#bus.publish({
      event_id: this.#idGenerator(),
      event_type: EventType.PURIFIER_ESCALATION,
      locale_key: event.locale_key,
      payload: { artifact, cause: event.event_id, original_report: envelope },
    });
  }

  #applyRulePack() {
    const pack = this.#rulePackStore.current;
    const rules = pack.rules ?? [];
    const values = (type) => rules.filter((rule) => rule.type === type).map((rule) => rule.value);
    this.#agents[AgentId.SAQR]?.setRulePack({ knownHashes: values('KNOWN_HASH') });
    this.#agents[AgentId.DER]?.setRulePack({
      phishingDomains: values('PHISHING_DOMAIN'),
      allowedHosts: values('ALLOWED_HOST'),
    });
    this.#agents[AgentId.KASHEF]?.setRulePack({
      allowedDestinations: values('ALLOWED_DESTINATION'),
      ...(rules.some((rule) => rule.type === 'PERMISSION_PURPOSE') ? {
        permissionPurposes: Object.fromEntries(rules
          .filter((rule) => rule.type === 'PERMISSION_PURPOSE')
          .map((rule) => [rule.permission, rule.purposes])),
      } : {}),
    });
  }

  #sleepIfNeeded(lifecycle) {
    if (!lifecycle) return;
    if (lifecycle.state === LifecycleState.WAKING || lifecycle.state === LifecycleState.ACTIVE
      || lifecycle.state === LifecycleState.REPORTING) lifecycle.sleep(this.#timestamp());
  }

  async screenOff() {
    await this.#bus.drain();
    const flushed = this.#store.flush();
    for (const lifecycle of [this.managerLifecycle, ...this.lifecycles.values()]) this.#sleepIfNeeded(lifecycle);
    for (const latch of ['package_changed', 'download_started', 'link_clicked', 'permission_changed', 'screen_on']) {
      this.#wakeLatches.arm(latch);
    }
    return { state: LifecycleState.SLEEPING, ...flushed, wake_latches: this.#wakeLatches.snapshot() };
  }

  snapshot() {
    return {
      manager_state: this.managerLifecycle.state,
      agents: Object.fromEntries([...this.lifecycles.values()].map((lifecycle) => [lifecycle.agentId, lifecycle.snapshot()])),
      timeline: this.#store.list(),
      budget: this.budget.snapshot(),
      rule_pack_version: this.#rulePackStore.current.version,
    };
  }
}
