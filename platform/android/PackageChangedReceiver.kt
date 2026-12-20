package com.dooz.shield.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** A package-change event mapped to the Manager's typed event contract. */
data class PackageChangedEvent(
    val packageName: String,
    val replacing: Boolean,
    val eventId: String,
)

/**
 * Register this receiver programmatically with an event dispatcher. The class
 * deliberately does not perform scanning or permission changes on the main thread.
 */
class PackageChangedReceiver(
    private val dispatch: (PackageChangedEvent) -> Unit,
) : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        if (action != Intent.ACTION_PACKAGE_CHANGED && action != Intent.ACTION_PACKAGE_ADDED
            && action != Intent.ACTION_PACKAGE_REMOVED) return
        val packageName = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
        dispatch(
            PackageChangedEvent(
                packageName = packageName,
                replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false),
                eventId = java.util.UUID.randomUUID().toString(),
            ),
        )
    }
}
