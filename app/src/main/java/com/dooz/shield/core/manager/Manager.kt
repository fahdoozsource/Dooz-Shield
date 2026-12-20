package com.dooz.shield.core.manager

import com.dooz.shield.common.Agent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.LifecycleState
import com.dooz.shield.common.ManagerDebugState
import com.dooz.shield.common.Severity
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.TimelineEntry
import com.dooz.shield.common.TimelineSink
import com.dooz.shield.common.Verdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicBoolean

/** Central router and policy executor. Only one owner may handle an event. */
class Manager(
    private val bus: EventBus,
    private val agents: Map<AgentId, Agent>,
    private val timelineSink: TimelineSink,
    private val scope: CoroutineScope,
) {
    private val started = AtomicBoolean(false)
    private val work = Mutex()
    private val managerLifecycle = AgentLifecycle(AgentId.MANAGER)
    private val lifecycles = agents.keys.associateWith { AgentLifecycle(it) }.toMutableMap()
    private val _timeline = MutableStateFlow<List<TimelineEntry>>(emptyList())
    private val _debug = MutableStateFlow(ManagerDebugState())
    private val _state = MutableStateFlow(LifecycleState.SLEEPING)

    val timeline: StateFlow<List<TimelineEntry>> = _timeline
    val debug: StateFlow<ManagerDebugState> = _debug
    val state: StateFlow<LifecycleState> = _state

    fun start() {
        if (!started.compareAndSet(false, true)) return
        scope.launch {
            try {
                _timeline.value = timelineSink.recent()
            } catch (_: Throwable) {
                // The in-memory timeline remains usable if persistent storage is unavailable.
            }
            for (event in bus.events) {
                try {
                    process(event)
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Throwable) {
                    // A storage failure must not terminate the event collector.
                } finally {
                    bus.complete()
                }
            }
        }
    }

    suspend fun process(event: ShieldEvent): TimelineEntry = work.withLock {
        if (event.type == EventType.SCREEN_OFF) {
            return@withLock processScreenOff(event)
        }

        managerLifecycle.wake()
        managerLifecycle.activate()
        syncState()
        val owners = agents.values.filter { event.type in it.handles }
        if (owners.size != 1) {
            val report = AgentReport(
                agentId = AgentId.MANAGER,
                verdict = Verdict.ERROR,
                severity = Severity.HIGH,
                action = "REVIEW_ROUTING",
                evidence = listOf("EXPECTED_EXACTLY_ONE_OWNER"),
            )
            try {
                managerLifecycle.report()
                return@withLock record(event, AgentId.MANAGER, report, 0L)
            } finally {
                managerLifecycle.sleep()
                syncState()
            }
        }

        val agent = owners.single()
        val lifecycle = lifecycles.getValue(agent.id)
        lifecycle.wake()
        lifecycle.activate()
        _debug.update {
            it.copy(
                wakeCount = it.wakeCount + 1,
                lastWakeAtMs = event.timestampMs,
            )
        }
        val startedAt = System.nanoTime()
        try {
            val report = try {
                agent.process(event).also { result ->
                    require(result.agentId == agent.id) { "Agent returned the wrong agent id" }
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                AgentReport(
                    agentId = agent.id,
                    verdict = Verdict.ERROR,
                    severity = Severity.HIGH,
                    action = "REVIEW_ERROR",
                    evidence = listOf(error.javaClass.simpleName),
                )
            }
            val durationMs = ((System.nanoTime() - startedAt) / 1_000_000L).coerceAtLeast(0L)
            lifecycle.report()
            val entry = record(event, agent.id, report, durationMs)
            _debug.update { it.copy(activeTimeMs = it.activeTimeMs + durationMs) }
            entry
        } finally {
            lifecycle.sleep()
            managerLifecycle.sleep()
            syncState()
        }
    }

    /** Waits for queued work, flushes Room, and returns every lifecycle to sleep. */
    suspend fun screenOff() {
        bus.awaitIdle()
        work.withLock {
            timelineSink.flush()
            sleepAll()
            syncState()
            _debug.update { it.copy(screenOffCount = it.screenOffCount + 1) }
        }
    }

    fun lifecycleStates(): Map<AgentId, LifecycleState> =
        lifecycles.mapValues { it.value.state }

    private suspend fun processScreenOff(event: ShieldEvent): TimelineEntry {
        timelineSink.flush()
        sleepAll()
        syncState()
        _debug.update { it.copy(screenOffCount = it.screenOffCount + 1) }
        return record(
            event = event,
            agentId = AgentId.MANAGER,
            report = AgentReport(
                agentId = AgentId.MANAGER,
                verdict = Verdict.SAFE,
                action = "SLEEP",
            ),
            durationMs = 0L,
        )
    }

    private suspend fun record(
        event: ShieldEvent,
        agentId: AgentId,
        report: AgentReport,
        durationMs: Long,
    ): TimelineEntry {
        val entry = TimelineEntry(
            eventId = event.dedupKey,
            eventType = event.type,
            agentId = agentId,
            verdict = report.verdict,
            severity = report.severity,
            action = report.action,
            durationMs = durationMs,
            timestampMs = event.timestampMs,
            source = event.source,
            evidence = report.evidence,
        )
        timelineSink.append(entry)
        _timeline.update { current -> (listOf(entry) + current).take(200) }
        return entry
    }

    private fun sleepAll() {
        managerLifecycle.sleep()
        lifecycles.values.forEach { it.sleep() }
    }

    private fun syncState() {
        _state.value = managerLifecycle.state
    }
}
