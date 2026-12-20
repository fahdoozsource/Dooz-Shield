import { LifecycleState } from '../bus/envelope.js';

const allowedTransitions = Object.freeze({
  [LifecycleState.SLEEPING]: new Set([LifecycleState.WAKING]),
  [LifecycleState.WAKING]: new Set([LifecycleState.ACTIVE, LifecycleState.SLEEPING]),
  [LifecycleState.ACTIVE]: new Set([LifecycleState.REPORTING, LifecycleState.SLEEPING]),
  [LifecycleState.REPORTING]: new Set([LifecycleState.SLEEPING, LifecycleState.ACTIVE]),
});

/** Explicit state machine shared by Manager and every sub-agent. */
export class AgentLifecycle {
  #state;
  agentId;
  history = [];

  constructor(agentId, initialState = LifecycleState.SLEEPING) {
    this.agentId = agentId;
    this.#state = initialState;
    this.history.push({ state: initialState, at: Date.now() });
  }

  get state() {
    return this.#state;
  }

  transition(nextState, at = Date.now()) {
    if (nextState === this.#state) return this.#state;
    if (!allowedTransitions[this.#state]?.has(nextState)) {
      throw new Error(`Invalid lifecycle transition ${this.#state} -> ${nextState} for ${this.agentId}.`);
    }
    this.#state = nextState;
    this.history.push({ state: nextState, at });
    return nextState;
  }

  wake(at) {
    return this.transition(LifecycleState.WAKING, at);
  }

  activate(at) {
    return this.transition(LifecycleState.ACTIVE, at);
  }

  report(at) {
    return this.transition(LifecycleState.REPORTING, at);
  }

  sleep(at) {
    // REPORTING -> SLEEPING is the normal ACK_SLEEP path. WAKING -> SLEEPING
    // is used when a throttled wake is cancelled before work starts.
    return this.transition(LifecycleState.SLEEPING, at);
  }

  snapshot() {
    return { agent_id: this.agentId, state: this.#state, history: [...this.history] };
  }
}
