package com.dooz.shield

import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import android.view.View
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import com.dooz.shield.core.manager.EventBus
import com.dooz.shield.ui.DoozShieldTheme
import com.dooz.shield.ui.DoozShieldScreen
import com.dooz.shield.ui.ShieldViewModel
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    @Inject
    lateinit var eventBus: EventBus

    private val viewModel: ShieldViewModel by viewModels()
    private var packageReceiverRegistered = false
    private var screenReceiverRegistered = false
    private val packageReceiver by lazy { PackageChangedReceiver(eventBus) }
    private val screenReceiver by lazy { ScreenStateReceiver(eventBus) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        registerReceivers()
        setContent {
            val direction = if (resources.configuration.layoutDirection == View.LAYOUT_DIRECTION_RTL) {
                LayoutDirection.Rtl
            } else {
                LayoutDirection.Ltr
            }
            CompositionLocalProvider(LocalLayoutDirection provides direction) {
                DoozShieldTheme {
                    DoozShieldScreen(viewModel = viewModel)
                }
            }
        }
    }

    private fun registerReceivers() {
        val packageFilter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(
            this,
            packageReceiver,
            packageFilter,
            ContextCompat.RECEIVER_EXPORTED,
        )
        packageReceiverRegistered = true
        ContextCompat.registerReceiver(
            this,
            screenReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        screenReceiverRegistered = true
    }

    override fun onDestroy() {
        if (packageReceiverRegistered) unregisterReceiver(packageReceiver)
        if (screenReceiverRegistered) unregisterReceiver(screenReceiver)
        packageReceiverRegistered = false
        screenReceiverRegistered = false
        super.onDestroy()
    }
}
