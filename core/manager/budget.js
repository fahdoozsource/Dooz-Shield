/**
 * Deterministic battery/thermal policy. Safety-critical agents remain eligible;
 * opportunistic intelligence updates are the first work to be deferred.
 */
export class BudgetGovernor {
  #usage = new Map();

  constructor({ batteryLevel = 100, thermalCelsius = 30, charging = true, metered = false, idle = true } = {}) {
    this.batteryLevel = batteryLevel;
    this.thermalCelsius = thermalCelsius;
    this.charging = charging;
    this.metered = metered;
    this.idle = idle;
  }

  evaluate(agentId, context = {}) {
    const explicit = context.explicit === true;
    const critical = ['saqr', 'der', 'kashef', 'purifier'].includes(agentId);
    if (this.thermalCelsius >= 45 && !critical) {
      return { allowed: false, reason: 'THERMAL_THROTTLE' };
    }
    if (this.batteryLevel <= 10 && agentId === 'baheth' && !explicit) {
      return { allowed: false, reason: 'BATTERY_BUDGET' };
    }
    if (agentId === 'baheth' && !explicit
      && (this.metered || !this.charging || !this.idle || context.unmeteredWiFi !== true)) {
      return { allowed: false, reason: 'UPDATE_WINDOW_CLOSED' };
    }
    return { allowed: true, reason: 'WITHIN_BUDGET' };
  }

  record(agentId, { cpuMs = 0, energyMah = 0 } = {}) {
    const current = this.#usage.get(agentId) ?? { cpuMs: 0, energyMah: 0, runs: 0 };
    this.#usage.set(agentId, {
      cpuMs: current.cpuMs + cpuMs,
      energyMah: current.energyMah + energyMah,
      runs: current.runs + 1,
    });
  }

  snapshot() {
    return {
      battery_level: this.batteryLevel,
      thermal_celsius: this.thermalCelsius,
      charging: this.charging,
      metered: this.metered,
      idle: this.idle,
      agents: Object.fromEntries(this.#usage),
    };
  }
}
