package com.dooz.shield.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.dooz.shield.common.EventType
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.core.manager.EventBus
import com.dooz.shield.core.manager.Manager
import com.dooz.shield.data.SignatureBaseline
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.util.UUID
import javax.inject.Inject

@HiltViewModel
class ShieldViewModel @Inject constructor(
    private val manager: Manager,
    private val bus: EventBus,
    private val baseline: SignatureBaseline,
) : ViewModel() {
    val timeline = manager.timeline
    val debug = manager.debug
    val state = manager.state
    private val _demoRunning = MutableStateFlow(false)
    val demoRunning: StateFlow<Boolean> = _demoRunning

    /** A clearly labelled local demonstration of the deterministic event sequence. */
    fun runDemo() {
        if (!_demoRunning.compareAndSet(false, true)) return
        viewModelScope.launch {
            try {
                val id = UUID.randomUUID().toString()
                val baselinePayload = runCatching { baseline.payload() }.getOrDefault(emptyMap())
                val events = listOf(
                    ShieldEvent(
                        type = EventType.BASELINE,
                        source = "guided_demo",
                        dedupKey = "demo-baseline:$id",
                        payload = baselinePayload,
                    ),
                    ShieldEvent(
                        type = EventType.FILE_SCAN,
                        source = "guided_demo",
                        dedupKey = "demo-file:$id",
                        payload = mapOf(
                            "sha256" to "dooz-local-demo-artifact",
                            "size" to "32",
                            "entropy" to "2.0",
                        ),
                    ),
                    ShieldEvent(
                        type = EventType.LINK_CLICKED,
                        source = "guided_demo",
                        dedupKey = "demo-link:$id",
                        payload = mapOf("url" to "https://example.com/"),
                    ),
                    ShieldEvent(
                        type = EventType.PERMISSION_ACCESSED,
                        source = "guided_demo",
                        dedupKey = "demo-permission:$id",
                        payload = mapOf("permission" to "CAMERA", "purpose" to "background"),
                    ),
                    ShieldEvent(
                        type = EventType.DELTA_REFRESH,
                        source = "guided_demo",
                        dedupKey = "demo-delta:$id",
                    ),
                    ShieldEvent(
                        type = EventType.SCREEN_OFF,
                        source = "guided_demo",
                        dedupKey = "demo-screen-off:$id",
                    ),
                )
                events.forEach { bus.publish(it) }
                bus.awaitIdle()
            } finally {
                _demoRunning.value = false
            }
        }
    }

    fun checkLink(value: String) {
        val url = value.trim()
        if (url.isEmpty()) return
        bus.publish(
            ShieldEvent(
                type = EventType.LINK_CLICKED,
                source = "user_link_check",
                dedupKey = "user-link:${UUID.randomUUID()}",
                payload = mapOf("url" to url),
            ),
        )
    }

    fun sleepNow() {
        viewModelScope.launch { manager.screenOff() }
    }
}
