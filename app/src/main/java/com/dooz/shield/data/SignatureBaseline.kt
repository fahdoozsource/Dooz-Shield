package com.dooz.shield.data

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.first
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton

/** Captures a local baseline for Dooz Shield itself, never for other apps. */
@Singleton
class SignatureBaseline @Inject constructor(
    @ApplicationContext private val context: Context,
    private val store: BaselineStore,
) {
    suspend fun payload(): Map<String, String> {
        val actual = currentSignatureSha256() ?: return emptyMap()
        val previous = store.expectedSignature.first()
        if (previous.isBlank()) {
            store.setExpectedSignature(actual)
            return mapOf(
                "signatureSha256" to actual,
                "expectedSignatureSha256" to actual,
                "baselineEstablished" to "true",
            )
        }
        return mapOf(
            "signatureSha256" to actual,
            "expectedSignatureSha256" to previous,
        )
    }

    private fun currentSignatureSha256(): String? = runCatching {
        val packageManager = context.packageManager
        val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNING_CERTIFICATES,
            )
            info.signingInfo?.apkContentsSigners.orEmpty()
        } else {
            @Suppress("DEPRECATION")
            val info = packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            info.signatures.orEmpty()
        }
        val bytes = signers.firstOrNull()?.toByteArray() ?: return@runCatching null
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }.getOrNull()
}
