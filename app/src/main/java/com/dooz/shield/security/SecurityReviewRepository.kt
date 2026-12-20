package com.dooz.shield.security

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.dooz.shield.agents.DerAgent
import com.dooz.shield.agents.SaqrAgent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.SecurityScanResult
import com.dooz.shield.common.ScanKind
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

/** User-initiated local checks. No network request or cross-app mutation is performed. */
@Singleton
class SecurityReviewRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val derAgent: DerAgent,
    private val saqrAgent: SaqrAgent,
    private val apkInspector: ApkInspector,
    private val androidScanner: AndroidSecurityScanner,
) {
    suspend fun checkLink(value: String): SecurityScanResult {
        val url = value.trim()
        val report = derAgent.process(
            ShieldEvent(
                type = EventType.LINK_CLICKED,
                source = "user_link_check",
                dedupKey = "user-link:${UUID.randomUUID()}",
                payload = mapOf("url" to url),
            ),
        )
        val adjusted = if (report.verdict == Verdict.SAFE) {
            report.copy(
                verdict = Verdict.DEFERRED,
                action = "REVIEW",
                evidence = (report.evidence + "LINK_REPUTATION_NOT_CHECKED").distinct(),
            )
        } else {
            report
        }
        return SecurityScanResult(ScanKind.LINK, url, adjusted)
    }

    suspend fun scanApk(uri: Uri): SecurityScanResult = withContext(Dispatchers.IO) {
        val fileName = displayName(uri)
        val input = context.contentResolver.openInputStream(uri)
        if (input == null) {
            return@withContext errorResult(fileName, "APK_READ_ERROR", Verdict.ERROR)
        }
        val inspection = input.use { apkInspector.inspect(it, fileName) }
        if (inspection.error != null) {
            val verdict = if (inspection.error == "APK_FILE_TOO_LARGE") {
                Verdict.DEFERRED
            } else {
                Verdict.ERROR
            }
            return@withContext errorResult(fileName, inspection.error, verdict)
        }

        val baseReport = saqrAgent.process(
            ShieldEvent(
                type = EventType.FILE_SCAN,
                source = "user_apk_scan",
                dedupKey = "user-apk:${UUID.randomUUID()}",
                payload = mapOf(
                    "sha256" to inspection.sha256,
                    "size" to inspection.sizeBytes.toString(),
                ),
            ),
        )
        val structureEvidence = if (inspection.structureValid) {
            "APK_STRUCTURE_CHECK_ONLY"
        } else {
            "INVALID_APK_STRUCTURE"
        }
        val verdict = when {
            baseReport.verdict == Verdict.MALICIOUS -> Verdict.MALICIOUS
            baseReport.verdict == Verdict.ERROR -> Verdict.ERROR
            !inspection.structureValid || baseReport.verdict == Verdict.SUSPICIOUS -> Verdict.SUSPICIOUS
            else -> Verdict.DEFERRED
        }
        val report = baseReport.copy(
            verdict = verdict,
            action = if (verdict == Verdict.MALICIOUS) "WARN" else "REVIEW",
            confidence = if (verdict == Verdict.DEFERRED) 0.35f else baseReport.confidence,
            evidence = (
                baseReport.evidence.filterNot { it == "LOCAL_HASH_CHECK_ONLY" } +
                    structureEvidence
                ).distinct(),
        )
        SecurityScanResult(ScanKind.APK, fileName, report)
    }

    suspend fun scanInstalledApps() = androidScanner.scanInstalledApps()

    fun openAppSettings(packageName: String) = androidScanner.openAppSettings(packageName)

    private fun errorResult(
        fileName: String,
        evidence: String,
        verdict: Verdict,
    ) = SecurityScanResult(
        kind = ScanKind.APK,
        subject = fileName,
        report = AgentReport(
            agentId = AgentId.SAQR,
            verdict = verdict,
            action = "REVIEW",
            evidence = listOf(evidence),
        ),
    )

    private fun displayName(uri: Uri): String {
        val cursor = context.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null,
        )
        try {
            if (cursor != null && cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0) {
                    val value = cursor.getString(index)?.trim().orEmpty()
                    if (value.isNotBlank()) return value
                }
            }
        } catch (_: Exception) {
            // The fallback keeps the scan usable when a document provider has no display name.
        } finally {
            cursor?.close()
        }
        return "selected.apk"
    }
}
