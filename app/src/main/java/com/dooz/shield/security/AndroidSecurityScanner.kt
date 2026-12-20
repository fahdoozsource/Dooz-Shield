package com.dooz.shield.security

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import com.dooz.shield.common.AppPermissionScan
import com.dooz.shield.common.AppRiskItem
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/** Android-local permission review for apps visible to this application. */
@Singleton
class AndroidSecurityScanner @Inject constructor(
    @ApplicationContext private val context: Context,
) {
    @Suppress("DEPRECATION")
    suspend fun scanInstalledApps(): AppPermissionScan = withContext(Dispatchers.IO) {
        val packageManager = context.packageManager
        val packages = try {
            packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        } catch (_: Exception) {
            return@withContext AppPermissionScan(
                scannedCount = 0,
                risks = emptyList(),
                error = "APP_SCAN_ERROR",
            )
        }
        val risks = packages.mapNotNull { pkg ->
            val permissions = pkg.requestedPermissions.orEmpty()
                .map { permission -> permission.substringAfterLast('.') }
                .filter { permission -> permission in HIGH_RISK_PERMISSIONS }
                .distinct()
                .sorted()
            if (permissions.isEmpty()) {
                null
            } else {
                val label = runCatching {
                    pkg.applicationInfo?.loadLabel(packageManager)?.toString()
                }.getOrNull().orEmpty().ifBlank { pkg.packageName }
                AppRiskItem(
                    packageName = pkg.packageName,
                    label = label,
                    permissions = permissions,
                )
            }
        }.sortedBy { it.label.lowercase() }
        AppPermissionScan(scannedCount = packages.size, risks = risks)
    }

    fun openAppSettings(packageName: String) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:$packageName"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }

    companion object {
        private val HIGH_RISK_PERMISSIONS = setOf(
            "ACCESSIBILITY",
            "BIND_ACCESSIBILITY_SERVICE",
            "BIND_NOTIFICATION_LISTENER_SERVICE",
            "CAMERA",
            "READ_CALL_LOG",
            "READ_CONTACTS",
            "READ_EXTERNAL_STORAGE",
            "READ_PHONE_STATE",
            "READ_SMS",
            "RECORD_AUDIO",
            "REQUEST_INSTALL_PACKAGES",
            "SEND_SMS",
            "SYSTEM_ALERT_WINDOW",
            "WRITE_CALL_LOG",
            "WRITE_CONTACTS",
            "WRITE_EXTERNAL_STORAGE",
            "ACCESS_COARSE_LOCATION",
            "ACCESS_FINE_LOCATION",
        )
    }
}
