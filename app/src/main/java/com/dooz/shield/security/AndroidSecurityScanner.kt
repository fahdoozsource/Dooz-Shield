package com.dooz.shield.security

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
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
            val requested = pkg.requestedPermissions.orEmpty()
                .filter { it.isNotBlank() }
                .distinct()
                .sorted()
            val category = categoryOf(pkg.applicationInfo)
            val reviews = requested.map { PermissionReviewPolicy.review(it, category) }
            val sensitive = reviews.filter { PermissionReviewPolicy.isSensitive(it.permission) }
            if (sensitive.isEmpty()) {
                null
            } else {
                val label = runCatching {
                    pkg.applicationInfo?.loadLabel(packageManager)?.toString()
                }.getOrNull().orEmpty().ifBlank { pkg.packageName }
                AppRiskItem(
                    packageName = pkg.packageName,
                    label = label,
                    permissions = sensitive.map { it.permission.substringAfterLast('.') }
                        .distinct()
                        .sorted(),
                    reviews = sensitive,
                    otherPermissions = reviews.filterNot { PermissionReviewPolicy.isSensitive(it.permission) },
                )
            }
        }.sortedBy { it.label.lowercase() }
        AppPermissionScan(scannedCount = packages.size, risks = risks)
    }

    private fun categoryOf(info: ApplicationInfo?): AppCategory = when (info?.category) {
        ApplicationInfo.CATEGORY_GAME -> AppCategory.GAME
        ApplicationInfo.CATEGORY_AUDIO,
        ApplicationInfo.CATEGORY_VIDEO,
        ApplicationInfo.CATEGORY_IMAGE -> AppCategory.MEDIA
        ApplicationInfo.CATEGORY_SOCIAL -> AppCategory.SOCIAL
        ApplicationInfo.CATEGORY_NEWS -> AppCategory.NEWS
        ApplicationInfo.CATEGORY_MAPS -> AppCategory.MAPS
        ApplicationInfo.CATEGORY_PRODUCTIVITY -> AppCategory.PRODUCTIVITY
        ApplicationInfo.CATEGORY_ACCESSIBILITY -> AppCategory.ACCESSIBILITY
        else -> AppCategory.UNDEFINED
    }

    fun openAppSettings(packageName: String) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:$packageName"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }
}
