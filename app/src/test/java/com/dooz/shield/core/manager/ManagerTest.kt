package com.dooz.shield.core.manager

import com.dooz.shield.agents.SaqrAgent
import com.dooz.shield.common.Agent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.LifecycleState
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.TimelineEntry
import com.dooz.shield.common.TimelineSink
import com.dooz.shield.common.Verdict
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

class ManagerTest {
    @Test
    fun duplicatePurifierEventDoesNotRunTwice() = runTest {
        val bus = EventBus()
        val sink = FakeTimelineSink()
        val agent = CountingAgent(AgentId.PURIFIER, setOf(EventType.BASELINE))
        val manager = Manager(bus, mapOf(agent.id to agent), sink, backgroundScope)
        manager.start()
        val event = ShieldEvent(EventType.BASELINE, "test", "baseline-once")

        bus.publish(event)
        bus.publish(event)
        bus.awaitIdle()

        assertEquals(1, agent.calls)
        assertEquals(1, sink.entries.size)
    }

    @Test
    fun ambiguousRouteReturnsErrorWithoutCallingAgents() = runTest {
        val bus = EventBus()
        val sink = FakeTimelineSink()
        val first = CountingAgent(AgentId.PURIFIER, setOf(EventType.BASELINE))
        val second = CountingAgent(AgentId.SAQR, setOf(EventType.BASELINE))
        val manager = Manager(
            bus,
            mapOf(first.id to first, second.id to second),
            sink,
            backgroundScope,
        )
        manager.start()

        bus.publish(ShieldEvent(EventType.BASELINE, "test", "ambiguous"))
        bus.awaitIdle()

        assertEquals(0, first.calls + second.calls)
        assertEquals(Verdict.ERROR, sink.entries.single().verdict)
    }

    @Test
    fun screenOffDrainsQueueAndSleepsEveryLifecycle() = runTest {
        val bus = EventBus()
        val sink = FakeTimelineSink()
        val agent = SaqrAgent()
        val manager = Manager(bus, mapOf(agent.id to agent), sink, backgroundScope)
        manager.start()
        bus.publish(
            ShieldEvent(
                EventType.FILE_SCAN,
                "test",
                "file",
                payload = mapOf("sha256" to "abc", "size" to "10"),
            ),
        )
        bus.publish(ShieldEvent(EventType.SCREEN_OFF, "test", "off"))

        bus.awaitIdle()

        assertEquals(LifecycleState.SLEEPING, manager.state.value)
        assertEquals(LifecycleState.SLEEPING, manager.lifecycleStates().values.single())
        assertEquals(2, sink.entries.size)
        assertEquals(1, sink.flushes)
    }

    private class CountingAgent(
        override val id: AgentId,
        override val handles: Set<EventType>,
    ) : Agent {
        var calls = 0

        override suspend fun process(event: ShieldEvent): AgentReport {
            calls += 1
            return AgentReport(agentId = id, verdict = Verdict.CLEAN)
        }
    }

    private class FakeTimelineSink : TimelineSink {
        val entries = mutableListOf<TimelineEntry>()
        var flushes = 0

        override suspend fun append(entry: TimelineEntry) {
            entries += entry
        }

        override suspend fun recent(limit: Int): List<TimelineEntry> = entries.takeLast(limit)

        override suspend fun flush() {
            flushes += 1
        }
    }
}
