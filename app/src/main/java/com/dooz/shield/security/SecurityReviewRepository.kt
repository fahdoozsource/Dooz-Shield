package com.dooz.shield.security

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.OpenableColumns
import com.dooz.shield.R
import com.dooz.shield.agents.DerAgent
import com.dooz.shield.agents.SaqrAgent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.ScanDetail
import com.dooz.shield.common.SecurityScanResult
import com.dooz.shield.common.ScanKind
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.URI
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
        return SecurityScanResult(
            kind = ScanKind.LINK,
            subject = url,
            report = adjusted,
            details = linkDetails(url),
        )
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
        val metadata = if (inspection.structureValid) readPackageMetadata(uri) else null
        SecurityScanResult(
            kind = ScanKind.APK,
            subject = fileName,
            report = report,
            details = apkDetails(inspection, metadata),
        )
    }

    suspend fun scanInstalledApps() = androidScanner.scanInstalledApps()

    fun openAppSettings(packageName: String) = androidScanner.openAppSettings(packageName)

    private fun linkDetails(value: String): List<ScanDetail> {
        val details = mutableListOf<ScanDetail>()
        val uri = runCatching { URI(value) }.getOrNull()
        val scheme = uri?.scheme?.lowercase().orEmpty()
        val host = uri?.host?.trim().orEmpty()
        if (uri == null || host.isBlank() || scheme !in setOf("http", "https")) {
            details += ScanDetail(
                label = text(R.string.detail_link_status),
                value = text(R.string.detail_invalid_link),
            )
        } else {
            details += ScanDetail(text(R.string.detail_scheme), scheme)
            details += ScanDetail(text(R.string.detail_host), host)
            if (uri.port >= 0) {
                details += ScanDetail(text(R.string.detail_port), uri.port.toString())
            }
            details += ScanDetail(
                label = text(R.string.detail_path),
                value = uri.rawPath?.takeIf { it.isNotBlank() } ?: "/",
            )
            details += ScanDetail(
                label = text(R.string.detail_connection),
                value = text(
                    if (scheme == "https") R.string.detail_https else R.string.detail_http,
                ),
            )
            if (!uri.userInfo.isNullOrEmpty()) {
                details += ScanDetail(
                    label = text(R.string.detail_credentials),
                    value = text(R.string.detail_credentials_present),
                )
            }
        }
        details += ScanDetail(
            label = text(R.string.detail_network_scope),
            value = text(R.string.detail_no_network_request),
        )
        return details
    }

    private fun apkDetails(
        inspection: ApkInspection,
        metadata: ApkPackageMetadata?,
    ): List<ScanDetail> {
        val details = mutableListOf(
            ScanDetail(
                label = text(R.string.detail_file_size),
                value = context.getString(R.string.detail_bytes, inspection.sizeBytes),
            ),
            ScanDetail(label = text(R.string.detail_sha256), value = inspection.sha256),
            ScanDetail(label = text(R.string.detail_zip_entries), value = inspection.entryCount.toString()),
            ScanDetail(
                label = text(R.string.detail_manifest),
                value = text(
                    if (inspection.hasManifest) R.string.detail_present else R.string.detail_missing,
                ),
            ),
        )
        if (inspection.structureValid) {
            if (metadata == null) {
                details += ScanDetail(
                    label = text(R.string.detail_package_metadata),
                    value = text(R.string.detail_metadata_unavailable),
                )
            } else {
                metadata.packageName?.takeIf { it.isNotBlank() }?.let { packageName ->
                    details += ScanDetail(text(R.string.detail_package_name), packageName)
                }
                details += ScanDetail(
                    label = text(R.string.detail_requested_permission_count),
                    value = metadata.requestedPermissions.size.toString(),
                )
                if (metadata.requestedPermissions.isNotEmpty()) {
                    details += ScanDetail(
                        label = text(R.string.detail_requested_permissions),
                        value = metadata.requestedPermissions.joinToString("\n"),
                    )
                }
            }
        }
        details += ScanDetail(
            label = text(R.string.detail_apk_scope),
            value = text(R.string.detail_apk_not_executed),
        )
        return details
    }

    @Suppress("DEPRECATION")
    private fun readPackageMetadata(uri: Uri): ApkPackageMetadata? {
        val temporary = try {
            File.createTempFile("dooz-inspect-", ".apk", context.cacheDir)
        } catch (_: Exception) {
            return null
        }
        try {
            val input = context.contentResolver.openInputStream(uri) ?: return null
            input.use { source ->
                temporary.outputStream().use { target ->
                    if (!copyLimited(source, target, ApkInspector.DEFAULT_MAX_BYTES)) return null
                }
            }
            val info = context.packageManager.getPackageArchiveInfo(
                temporary.absolutePath,
                PackageManager.GET_PERMISSIONS,
            ) ?: return null
            return ApkPackageMetadata(
                packageName = info.packageName,
                requestedPermissions = info.requestedPermissions.orEmpty().toList(),
            )
        } catch (_: Exception) {
            return null
        } finally {
            temporary.delete()
        }
    }

    private fun copyLimited(input: InputStream, output: OutputStream, maxBytes: Long): Boolean {
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) return true
            if (count == 0) continue
            total += count
            if (total > maxBytes) return false
            output.write(buffer, 0, count)
        }
    }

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
        details = listOf(
            ScanDetail(
                label = text(R.string.detail_check_status),
                value = text(R.string.detail_check_failed),
            ),
        ),
    )

    private fun text(id: Int): String = context.getString(id)

    private data class ApkPackageMetadata(
        val packageName: String?,
        val requestedPermissions: List<String>,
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
