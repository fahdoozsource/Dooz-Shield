/**
 * A small serialized event bus. Events are queued, not polled.
 * A single worker invokes handlers in order, which prevents two agents from
 * mutating the same event concurrently. Nested events may be published without
 * being awaited by a handler; callers use drain() at a lifecycle boundary.
 */
export class EventBus {
  #handlers = new Map();
  #queue = [];
  #seen = new Set();
  #seenOrder = [];
  #active = 0;
  #pumping = false;
  #idleWaiters = [];
  #dedupe;
  #maxSeen;
  lastError = null;

  constructor({ dedupe = true, maxSeen = 10_000 } = {}) {
    this.#dedupe = dedupe;
    this.#maxSeen = maxSeen;
  }

  subscribe(type, handler) {
    if (typeof handler !== 'function') throw new TypeError('Handler must be a function.');
    const handlers = this.#handlers.get(type) ?? [];
    handlers.push(handler);
    this.#handlers.set(type, handlers);
    return () => {
      const current = this.#handlers.get(type) ?? [];
      this.#handlers.set(type, current.filter((candidate) => candidate !== handler));
    };
  }

  /** Publish without waiting for a result. Useful for escalation edges. */
  publish(event) {
    return this.#enqueue(event, null, null);
  }

  /** Publish and resolve with the handler result after the event is processed. */
  request(event) {
    return new Promise((resolve, reject) => {
      this.#enqueue(event, resolve, reject);
    });
  }

  #enqueue(event, resolve, reject) {
    if (!event || typeof event.event_id !== 'string' || !event.event_id) {
      if (reject) reject(new TypeError('An event_id is required.'));
      else this.lastError = new TypeError('An event_id is required.');
      return false;
    }
    if (this.#dedupe && this.#seen.has(event.event_id)) {
      if (resolve) resolve({ duplicate: true, event_id: event.event_id });
      return false;
    }
    if (this.#dedupe) {
      this.#seen.add(event.event_id);
      this.#seenOrder.push(event.event_id);
      if (this.#seenOrder.length > this.#maxSeen) {
        this.#seen.delete(this.#seenOrder.shift());
      }
    }
    this.#queue.push({ event, resolve, reject });
    this.#schedule();
    return true;
  }

  #schedule() {
    if (this.#pumping) return;
    this.#pumping = true;
    queueMicrotask(() => this.#pump());
  }

  async #pump() {
    try {
      while (this.#queue.length > 0) {
        const item = this.#queue.shift();
        this.#active += 1;
        try {
          const result = await this.#invoke(item.event);
          item.resolve?.(result);
        } catch (error) {
          this.lastError = error;
          if (item.reject) item.reject(error);
        } finally {
          this.#active -= 1;
        }
      }
    } finally {
      this.#pumping = false;
      if (this.#queue.length === 0 && this.#active === 0) {
        for (const resolve of this.#idleWaiters.splice(0)) resolve();
      } else {
        this.#schedule();
      }
    }
  }

  async #invoke(event) {
    const handlers = [
      ...(this.#handlers.get(event.event_type) ?? []),
      ...(this.#handlers.get('*') ?? []),
    ];
    let result;
    for (const handler of handlers) result = await handler(event);
    return { handled: handlers.length > 0, result };
  }

  /** Wait until all queued and active events have completed. */
  drain() {
    if (!this.#pumping && this.#queue.length === 0 && this.#active === 0) {
      return Promise.resolve();
    }
    return new Promise((resolve) => this.#idleWaiters.push(resolve));
  }

  get pending() {
    return this.#queue.length + this.#active;
  }
}
