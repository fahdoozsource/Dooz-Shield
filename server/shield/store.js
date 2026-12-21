import {
  MAX_AUDIT_ENTRIES,
  MAX_REPORTS,
  MAX_RULES,
  MAX_THREATS,
} from './contract.js';

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function id(prefix) {
  const random = globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return `${prefix}-${random}`;
}

/**
 * Bounded storage used by the local/reference service. Production deployments
 * can provide the same asynchronous interface with D1/KV; no file bytes are
 * stored by the scanners or by this class.
 */
export class MemoryShieldStore {
  constructor() {
    this.reports = new Map();
    this.threats = new Map();
    this.rules = new Map();
    this.audit = [];
    this.research = null;
  }

  async init() {}

  async changed() {}

  async saveReport(report) {
    const saved = {
      ...clone(report),
      reportId: report.reportId || id('report'),
      at: report.at || new Date().toISOString(),
    };
    this.reports.set(saved.reportId, saved);
    while (this.reports.size > MAX_REPORTS) {
      const oldest = this.reports.keys().next().value;
      this.reports.delete(oldest);
    }
    await this.changed();
    return clone(saved);
  }

  async getReport(reportId) {
    const report = this.reports.get(String(reportId || ''));
    return report ? clone(report) : null;
  }

  async listReports(limit = 20) {
    return [...this.reports.values()]
      .sort((left, right) => String(right.at).localeCompare(String(left.at)))
      .slice(0, Math.max(1, Math.min(100, Number(limit) || 20)))
      .map(clone);
  }

  async saveThreat(threat) {
    const key = `${threat.source}:${threat.id}`;
    const isNew = !this.threats.has(key);
    this.threats.set(key, clone(threat));
    while (this.threats.size > MAX_THREATS) {
      this.threats.delete(this.threats.keys().next().value);
    }
    await this.changed();
    return isNew;
  }

  async listThreats(limit = 100) {
    return [...this.threats.values()]
      .sort((left, right) => String(right.at || '').localeCompare(String(left.at || '')))
      .slice(0, Math.max(1, Math.min(200, Number(limit) || 100)))
      .map(clone);
  }

  async saveRule(rule) {
    const key = `${rule.type}:${String(rule.value).toLowerCase()}:${rule.source}`;
    const isNew = !this.rules.has(key);
    this.rules.set(key, clone(rule));
    while (this.rules.size > MAX_RULES) {
      this.rules.delete(this.rules.keys().next().value);
    }
    await this.changed();
    return isNew;
  }

  async listRules() {
    return [...this.rules.values()]
      .filter((rule) => rule.active !== false)
      .map(clone);
  }

  async appendAudit(entry) {
    this.audit.push(clone(entry));
    if (this.audit.length > MAX_AUDIT_ENTRIES) {
      this.audit.splice(0, this.audit.length - MAX_AUDIT_ENTRIES);
    }
    await this.changed();
  }

  async listAudit(limit = 50) {
    return this.audit.slice(-Math.max(1, Math.min(200, Number(limit) || 50))).reverse().map(clone);
  }

  async setResearchStatus(status) {
    this.research = clone(status);
    await this.changed();
  }

  async getStatus() {
    return {
      reports: this.reports.size,
      threats: this.threats.size,
      rules: this.rules.size,
      audit: this.audit.length,
      research: this.research ? clone(this.research) : null,
    };
  }

  snapshot() {
    return {
      reports: [...this.reports.values()],
      threats: [...this.threats.values()],
      rules: [...this.rules.values()],
      audit: this.audit,
      research: this.research,
    };
  }

  restore(snapshot) {
    this.reports = new Map((snapshot.reports || []).map((item) => [item.reportId, item]));
    this.threats = new Map((snapshot.threats || []).map((item) => [`${item.source}:${item.id}`, item]));
    this.rules = new Map((snapshot.rules || []).map((item) => [`${item.type}:${String(item.value).toLowerCase()}:${item.source}`, item]));
    this.audit = Array.isArray(snapshot.audit) ? snapshot.audit.slice(-MAX_AUDIT_ENTRIES) : [];
    this.research = snapshot.research || null;
  }
}
