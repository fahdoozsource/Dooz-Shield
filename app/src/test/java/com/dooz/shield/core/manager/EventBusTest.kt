package com.dooz.shield.core.manager

import com.dooz.shield.common.EventType
import com.dooz.shield.common.ShieldEvent
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EventBusTest {
    @Test
    fun duplicateKeyIsPublishedOnlyOnce() = runTest {
        val bus = EventBus()
        val event = ShieldEvent(EventType.BASELINE, "test", "same-event")

        assertTrue(bus.publish(event))
        assertFalse(bus.publish(event))
        assertEquals(1, bus.pendingCount)

        bus.complete()
        bus.awaitIdle()
        assertEquals(0, bus.pendingCount)
    }

    @Test
    fun idleWaitsForAllPendingEvents() = runTest {
        val bus = EventBus()
        bus.publish(ShieldEvent(EventType.FILE_SCAN, "test", "one"))
        bus.publish(ShieldEvent(EventType.LINK_CLICKED, "test", "two"))
        var idle = false
        val waiter = launch {
            bus.awaitIdle()
            idle = true
        }

        bus.complete()
        assertEquals(1, bus.pendingCount)
        bus.complete()
        waiter.join()
        assertTrue(idle)
    }
}
