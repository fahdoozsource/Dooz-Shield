const loggableKeys = new Set([
  'name', 'path', 'sha256', 'url', 'destination', 'appId', 'app_id',
  'permission', 'purpose', 'reason', 'version', 'status', 'locale_key', 'params',
]);

/** Keep action logs useful without retaining raw artifact content. */
function metadata(value) {
  if (!value || typeof value !== 'object') return value;
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    return { content_omitted: true, size: value.byteLength };
  }
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => loggableKeys.has(key))
    .map(([key, item]) => [key, typeof item === 'object' && item !== null ? metadata(item) : item]));
}

/** Explicit reference adapters; no adapter silently touches private device data. */
export class InMemoryActionDispatcher {
  actions = [];

  async dispatch(action, artifact = null) {
    const entry = { action, artifact: metadata(artifact), status: 'RECORDED' };
    this.actions.push(entry);
    return entry;
  }

  quarantine(artifact, reason) { return this.dispatch('QUARANTINE', { ...artifact, reason }); }
  block(artifact, reason) { return this.dispatch('BLOCK', { ...artifact, reason }); }
  kill(artifact, reason) { return this.dispatch('KILL', { ...artifact, reason }); }
  revokePermission(permission, reason) { return this.dispatch('REVOKE_PERMISSION', { permission, reason }); }
  notify(notification) { return this.dispatch('NOTIFY', notification); }
}

export class InMemoryWakeLatch {
  #armed = new Set();

  arm(name) { this.#armed.add(name); }
  disarm(name) { this.#armed.delete(name); }
  snapshot() { return [...this.#armed].sort(); }
}
