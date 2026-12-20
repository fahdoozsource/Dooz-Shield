# Battery and thermal budget

The Budget Governor is a deterministic policy layer, not a claim of measured energy savings. Safety-critical Saqr, Der', Kashef, and Purifier work remains eligible under ordinary battery conditions. Baheth is opportunistic and is deferred when the device is thermally constrained, battery is at or below 10%, the network is metered, charging is absent, the device is busy, or an unmetered Wi-Fi update window is not available. An explicit user refresh can override the update-window restriction, but not a thermal safety constraint.

The reference snapshot records battery level, thermal state, charging, metered-network state, idle state, and per-agent CPU/energy counters. Native implementations should replace estimates with Android BatteryManager, Thermal API, and measured baseline data. The benchmark harness reports p50/p99 wake-to-verdict latency, peak RSS, and an idle CPU sample; production budgets must be set from target-device measurements rather than invented percentages.

Screen-off drains queued work, flushes the event log, transitions all lifecycles to `SLEEPING`, and arms only lightweight OS wake latches. No agent polling loop is started.
