package com.dooz.shield

import android.app.Application
import com.dooz.shield.core.manager.Manager
import dagger.hilt.android.HiltAndroidApp
import javax.inject.Inject

@HiltAndroidApp
class DoozShieldApp : Application() {
    @Inject
    lateinit var manager: Manager

    override fun onCreate() {
        super.onCreate()
        manager.start()
    }
}
