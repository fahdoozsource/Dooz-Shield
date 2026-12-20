package com.dooz.shield

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.dooz.shield.common.EventType
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.core.manager.EventBus
import java.util.UUID

/** Converts package broadcasts to typed events without scanning on the main thread. */
class PackageChangedReceiver(
    private val bus: EventBus,
) : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val type = when (intent.action) {
            Intent.ACTION_PACKAGE_ADDED,
            Intent.ACTION_PACKAGE_CHANGED,
            Intent.ACTION_PACKAGE_REMOVED -> EventType.PACKAGE_CHANGED
            else -> return
        }
        val packageName = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
        bus.publish(
            ShieldEvent(
                type = type,
                source = "package_manager",
                dedupKey = "package:${UUID.randomUUID()}",
                payload = mapOf(
                    "packageName" to packageName,
                    "replacing" to intent.getBooleanExtra(Intent.EXTRA_REPLACING, false).toString(),
                ),
            ),
        )
    }
}

/** Screen-off is an explicit lifecycle boundary, not a polling timer. */
class ScreenStateReceiver(
    private val bus: EventBus,
) : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_SCREEN_OFF) return
        bus.publish(
            ShieldEvent(
                type = EventType.SCREEN_OFF,
                source = "system_screen",
                dedupKey = "screen-off:${UUID.randomUUID()}",
            ),
        )
    }
}
