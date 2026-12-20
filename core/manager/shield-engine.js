import { EventBus } from '../bus/event-bus.js';
import { EventType } from '../bus/envelope.js';
import { EventStore } from '../storage/event-store.js';
import { QuarantineStore } from '../storage/quarantine.js';
import { RulePackStore } from '../storage/rule-pack-store.js';
import { InMemoryActionDispatcher, InMemoryWakeLatch } from '../../platform/shared/adapters.js';
import { SaqrAgent } from '../../agents/saqr/saqr.js';
import { DerAgent } from '../../agents/der/der.js';
import { KashefAgent } from '../../agents/kashef/kashef.js';
import { PurifierAgent } from '../../agents/purifier/purifier.js';
import { BahethAgent } from '../../agents/baheth/baheth.js';
import { Manager } from './manager.js';
import { BudgetGovernor } from './budget.js';

export const initialRulePack = Object.freeze({
  version: '1.0.0',
  rules: Object.freeze([
    { type: 'PHISHING_DOMAIN', value: 'phishing-example.invalid' },
    { type: 'ALLOWED_HOST', value: 'example.com' },
    { type: 'ALLOWED_DESTINATION', value: 'api.example.com' },
  ]),
});

function randomSecret() {
  return globalThis.crypto.getRandomValues(new Uint8Array(32));
}

/** Composition root for the reference engine and the browser demo. */
export class ShieldEngine {
  constructor({
    rulePack = initialRulePack,
    signingSecret = randomSecret(),
    idGenerator = () => crypto.randomUUID(),
    nowUs = () => performance.now() * 1000,
    timestamp = () => Date.now(),
    budgetOptions = {},
    actions = new InMemoryActionDispatcher(),
    wakeLatches = new InMemoryWakeLatch(),
    store = new EventStore(),
    quarantine = new QuarantineStore(),
  } = {}) {
    this.idGenerator = idGenerator;
    this.actions = actions;
    this.wakeLatches = wakeLatches;
    this.quarantine = quarantine;
    this.bus = new EventBus();
    this.store = store;
    this.rulePackStore = new RulePackStore(rulePack);
    this.budget = new BudgetGovernor(budgetOptions);
    this.saqr = new SaqrAgent();
    this.der = new DerAgent();
    this.kashef = new KashefAgent();
    this.purifier = new PurifierAgent({ saqr: this.saqr, quarantine, actions });
    this.baheth = new BahethAgent({ store: this.rulePackStore, secret: signingSecret, budget: this.budget });
    this.manager = new Manager({
      bus: this.bus,
      agents: {
        purifier: this.purifier,
        saqr: this.saqr,
        der: this.der,
        kashef: this.kashef,
        baheth: this.baheth,
      },
      store,
      actions,
      wakeLatches,
      rulePackStore: this.rulePackStore,
      budget: this.budget,
      idGenerator,
      nowUs,
      timestamp,
    });
  }

  async #dispatch(eventType, payload, localeKey = 'en') {
    const event = {
      event_id: this.idGenerator(),
      event_type: eventType,
      locale_key: localeKey,
      payload: payload ?? {},
    };
    const response = await this.bus.request(event);
    await this.bus.drain();
    if (response.duplicate) return response;
    return response.result ?? this.manager.snapshot().timeline.at(-1);
  }

  install({ artifacts = [], locale = 'en' } = {}) {
    return this.#dispatch(EventType.BASELINE, { artifacts, context: { explicit: true } }, locale);
  }

  download(artifact, locale = 'en') {
    const normalized = artifact && typeof artifact === 'object'
      && !(artifact instanceof ArrayBuffer) && !ArrayBuffer.isView(artifact)
      ? artifact : { name: 'download.bin', bytes: artifact };
    return this.#dispatch(EventType.DOWNLOAD_STARTED, { artifact: normalized, context: { explicit: true } }, locale);
  }

  clickLink(input, locale = 'en') {
    const payload = typeof input === 'string' ? { url: input } : (input ?? {});
    return this.#dispatch(EventType.LINK_CLICKED, { ...payload, context: { explicit: true } }, locale);
  }

  permission(observation, locale = 'en') {
    return this.#dispatch(EventType.PERMISSION_ACCESSED, {
      observation,
      context: { explicit: true },
    }, locale);
  }

  refreshDeltas(bundle, { explicit = true, ...context } = {}, locale = 'en') {
    return this.#dispatch(EventType.DELTA_REFRESH, {
      bundle,
      context: { ...context, explicit, unmeteredWiFi: context.unmeteredWiFi ?? true },
    }, locale);
  }

  screenOff() {
    return this.manager.screenOff();
  }

  snapshot() {
    return {
      ...this.manager.snapshot(),
      actions: structuredClone(this.actions.actions ?? []),
      quarantine: this.quarantine.list?.() ?? [],
    };
  }
}
