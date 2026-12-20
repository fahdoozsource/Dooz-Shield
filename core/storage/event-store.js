/** Bounded, append-only timeline storage for the reference core. */
export class EventStore {
  #entries = [];
  #maxEntries;
  flushCount = 0;

  constructor({ maxEntries = 500 } = {}) {
    this.#maxEntries = maxEntries;
  }

  append(entry) {
    this.#entries.push(structuredClone(entry));
    if (this.#entries.length > this.#maxEntries) this.#entries.shift();
    return structuredClone(entry);
  }

  list({ limit = this.#maxEntries } = {}) {
    return this.#entries.slice(-limit).map((entry) => structuredClone(entry));
  }

  /** Native adapters override this hook to flush their durable log. */
  flush() {
    this.flushCount += 1;
    return { flushed: this.#entries.length, flush_count: this.flushCount };
  }

  get size() {
    return this.#entries.length;
  }
}
