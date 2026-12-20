/** Metadata-only quarantine reference. Native adapters perform the actual move. */
export class QuarantineStore {
  #items = new Map();

  quarantine(artifact, reason = 'SUSPICIOUS') {
    const copy = structuredClone(artifact);
    const size = copy.bytes?.byteLength ?? copy.bytes?.length
      ?? (typeof copy.content === 'string' ? copy.content.length : copy.content?.byteLength ?? copy.content?.length);
    delete copy.bytes;
    delete copy.content;
    const id = copy.id ?? copy.path ?? copy.name ?? crypto.randomUUID();
    const item = {
      ...copy,
      id,
      reason,
      status: 'QUARANTINED',
      content_omitted: size !== undefined,
      ...(size !== undefined ? { size } : {}),
    };
    this.#items.set(id, item);
    return structuredClone(item);
  }

  restore(id) {
    const item = this.#items.get(id);
    if (!item) return null;
    item.status = 'RESTORED';
    return structuredClone(item);
  }

  list() {
    return [...this.#items.values()].map((item) => structuredClone(item));
  }
}
