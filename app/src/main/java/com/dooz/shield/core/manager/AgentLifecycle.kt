package com.dooz.shield.core.manager

import com.dooz.shield.common.AgentId
import com.dooz.shield.common.LifecycleState

/** Explicit lifecycle state machine shared by Manager and all agents. */
class AgentLifecycle(
    val agentId: AgentId,
) {
    var state: LifecycleState = LifecycleState.SLEEPING
        private set

    private val states = mutableListOf(LifecycleState.SLEEPING)
    val history: List<LifecycleState>
        get() = states.toList()

    @Synchronized
    fun transition(next: LifecycleState) {
        val allowed = when (state) {
            LifecycleState.SLEEPING -> setOf(LifecycleState.WAKING)
            LifecycleState.WAKING -> setOf(LifecycleState.ACTIVE, LifecycleState.SLEEPING)
            LifecycleState.ACTIVE -> setOf(LifecycleState.REPORTING, LifecycleState.SLEEPING)
            LifecycleState.REPORTING -> setOf(LifecycleState.SLEEPING, LifecycleState.ACTIVE)
        }
        require(next in allowed) { "Invalid lifecycle transition $state -> $next for $agentId" }
        if (next == state) return
        state = next
        states += next
    }

    fun wake() = transition(LifecycleState.WAKING)
    fun activate() = transition(LifecycleState.ACTIVE)
    fun report() = transition(LifecycleState.REPORTING)

    fun sleep() {
        if (state != LifecycleState.SLEEPING) transition(LifecycleState.SLEEPING)
    }
}
