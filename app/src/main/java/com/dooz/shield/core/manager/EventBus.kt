package com.dooz.shield.core.manager

import com.dooz.shield.common.ShieldEvent
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ReceiveChannel

/** A serialized, deduplicating event channel with an explicit idle boundary. */
class EventBus(
    private val maxDedupKeys: Int = 10_000,
) {
    private val channel = Channel<ShieldEvent>(Channel.BUFFERED)
    private val dedupKeys = mutableSetOf<String>()
    private val dedupOrder = ArrayDeque<String>()
    private val lock = Any()
    private var pending = 0
    private var idle = CompletableDeferred<Unit>()

    val events: ReceiveChannel<ShieldEvent> = channel

    val pendingCount: Int
        get() = synchronized(lock) { pending }

    init {
        require(maxDedupKeys > 0) { "maxDedupKeys must be positive" }
    }

    fun publish(event: ShieldEvent): Boolean {
        val accepted = synchronized(lock) {
            if (!dedupKeys.add(event.dedupKey)) {
                false
            } else {
                dedupOrder.addLast(event.dedupKey)
                if (dedupOrder.size > maxDedupKeys) {
                    dedupKeys.remove(dedupOrder.removeFirst())
                }
                if (pending == 0) idle = CompletableDeferred()
                pending += 1
                true
            }
        }
        if (!accepted) return false

        val result = channel.trySend(event)
        if (result.isFailure) {
            val finished = synchronized(lock) {
                dedupKeys.remove(event.dedupKey)
                dedupOrder.remove(event.dedupKey)
                pending -= 1
                if (pending == 0) idle else null
            }
            finished?.complete(Unit)
            return false
        }
        return true
    }

    /** Called by the Manager collector after each event has finished. */
    fun complete() {
        val finished = synchronized(lock) {
            check(pending > 0) { "No pending event to complete" }
            pending -= 1
            if (pending == 0) idle else null
        }
        finished?.complete(Unit)
    }

    /** Waits for the current queue to become idle; it does not poll. */
    suspend fun awaitIdle() {
        while (true) {
            val target = synchronized(lock) {
                if (pending == 0) null else idle
            } ?: return
            target.await()
        }
    }

    fun close() = channel.close()
}
