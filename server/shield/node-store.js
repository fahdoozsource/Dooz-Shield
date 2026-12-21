import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { MemoryShieldStore } from './store.js';

/** Node-only persistent adapter for the local reference server. */
export class FileShieldStore extends MemoryShieldStore {
  constructor(directory) {
    super();
    this.directory = directory;
    this.file = path.join(directory, 'shield-store.json');
    this.writeChain = Promise.resolve();
  }

  async init() {
    await mkdir(this.directory, { recursive: true });
    try {
      const value = JSON.parse(await readFile(this.file, 'utf8'));
      this.restore(value);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }

  async changed() {
    const snapshot = JSON.stringify(this.snapshot());
    this.writeChain = this.writeChain.catch(() => {}).then(async () => {
      await mkdir(this.directory, { recursive: true });
      await writeFile(this.file, snapshot, 'utf8');
    });
    await this.writeChain;
  }
}
