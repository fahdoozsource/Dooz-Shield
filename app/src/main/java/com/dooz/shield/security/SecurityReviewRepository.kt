package com.dooz.shield.security

import android.content.Context
import android.content.pm.ComponentInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.dooz.shield.R
import com.dooz.shield.agents.DerAgent
import com.dooz.shield.agents.SaqrAgent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.ExternalSandboxAnalysis
import com.dooz.shield.common.ScanDetail
import com.dooz.shield.common.SecurityScanResult
import com.dooz.shield.common.ScanKind
import com.dooz.shield.common.ScanSource
import com.dooz.shield.common.ServerBrainAnalysis
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.URI
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

/** User-initiated checks. Network access requires an explicit caller consent flag. */
@Singleton
class SecurityReviewRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val derAgent: DerAgent,
    private val saqrAgent: SaqrAgent,
    private val apkInspector: ApkInspector,
    private val androidScanner: AndroidSecurityScanner,
    private val apkPartExtractor: ApkPartExtractor = ApkPartExtractor(),
    private val linkNetworkInspector: LinkNetworkInspector = LinkNetworkInspector(),
    private val externalSandboxClient: ExternalSandboxClient = VirusTotalSandboxClient(),
    private val shieldBrainClient: ShieldBrainClient = DoozShieldBrainClient(),
) {
    suspend fun checkLink(
        value: String,
        inspectNetwork: Boolean = false,
    ): SecurityScanResult {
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
        val validLink = isValidHttpLink(url)
        val network = if (inspectNetwork && validLink) {
            linkNetworkInspector.inspect(url)
        } else {
            null
        }
        val finalReport = when {
            network != null && network.error != null -> adjusted.copy(
                verdict = if (adjusted.verdict == Verdict.SUSPICIOUS) {
                    Verdict.SUSPICIOUS
                } else {
                    Verdict.DEFERRED
                },
                action = "REVIEW",
                evidence = (
                    adjusted.evidence + network.error + "LINK_NETWORK_INCOMPLETE"
                    ).distinct(),
            )
            network != null -> networkReport(adjusted, network)
            inspectNetwork && !validLink -> adjusted.copy(
                verdict = Verdict.SUSPICIOUS,
                action = "GUIDE",
                evidence = (adjusted.evidence + "LINK_NETWORK_NOT_ATTEMPTED").distinct(),
            )
            else -> adjusted
        }
        return SecurityScanResult(
            kind = ScanKind.LINK,
            subject = url,
            report = finalReport,
            details = linkDetails(url, network, inspectNetwork),
        )
    }

    suspend fun checkLinkExternal(
        value: String,
        apiKey: String,
        allowExternalUpload: Boolean,
    ): SecurityScanResult {
        val local = checkLink(value)
        val validationError = ExternalScanPolicy.validationError(apiKey, allowExternalUpload)
        if (validationError != null) return externalConsentResult(local, validationError)
        if (!isValidHttpLink(value.trim())) {
            return externalNotAttemptedResult(local, "EXTERNAL_NOT_ATTEMPTED_INVALID")
        }
        return try {
            val analysis = externalSandboxClient.scanLink(
                value.trim(),
                apiKey,
                allowExternalUpload,
            )
            externalResult(local, analysis)
        } catch (error: CancellationException) {
            throw error
        } catch (error: ExternalSandboxException) {
            externalErrorResult(local, error.code)
        } catch (_: Exception) {
            externalErrorResult(local, "EXTERNAL_NETWORK_ERROR")
        }
    }

    suspend fun checkLinkServer(
        value: String,
        baseUrl: String,
        appKey: String?,
        probe: Boolean,
        consent: Boolean,
    ): SecurityScanResult {
        val local = checkLink(value)
        return try {
            val brain = shieldBrainClient.scanLink(
                baseUrl = baseUrl,
                url = value.trim(),
                appKey = appKey,
                probe = probe,
                consent = consent,
            )
            serverResult(local, brain)
        } catch (error: CancellationException) {
            throw error
        } catch (error: ShieldBrainException) {
            serverErrorResult(local, error.code)
        } catch (_: Exception) {
            serverErrorResult(local, "BRAIN_NETWORK_ERROR")
        }
    }

    suspend fun scanApkServer(
        uri: Uri,
        baseUrl: String,
        appKey: String?,
    ): SecurityScanResult = withContext(Dispatchers.IO) {
        val fileName = displayName(uri)
        val input = try {
            context.contentResolver.openInputStream(uri)
        } catch (_: Exception) {
            null
        }
        if (input == null) {
            return@withContext serverErrorResult(
                errorResult(fileName, "APK_READ_ERROR", Verdict.ERROR),
                "APK_READ_ERROR",
            )
        }
        val parts = try {
            input.use { apkPartExtractor.extract(it, fileName) }
        } catch (error: ApkExtractionException) {
            return@withContext serverErrorResult(
                errorResult(fileName, error.code, Verdict.ERROR),
                error.code,
            )
        } catch (_: Exception) {
            return@withContext serverErrorResult(
                errorResult(fileName, "APK_READ_ERROR", Verdict.ERROR),
                "APK_READ_ERROR",
            )
        }
        val local = sampledApkResult(parts)
        return@withContext try {
            // The hash and only bounded parts leave the device. No full APK,
            // content URI, temporary APK file, or executable payload is sent.
            val brain = shieldBrainClient.scanApk(
                parts = parts,
                baseUrl = baseUrl,
                appKey = appKey,
            )
            serverResult(local, brain)
        } catch (error: CancellationException) {
            throw error
        } catch (error: ShieldBrainException) {
            serverErrorResult(local, error.code)
        } catch (_: Exception) {
            serverErrorResult(local, "BRAIN_NETWORK_ERROR")
        }
    }

    suspend fun scanApkExternal(
        uri: Uri,
        apiKey: String,
        allowExternalUpload: Boolean,
    ): SecurityScanResult = withContext(Dispatchers.IO) {
        val fileName = displayName(uri)
        val read = readApkBytes(uri)
        val readError = read.error
        if (readError != null) {
            val localError = errorResult(
                fileName,
                readError,
                if (readError == "APK_FILE_TOO_LARGE") Verdict.DEFERRED else Verdict.ERROR,
            )
            val code = if (readError == "APK_FILE_TOO_LARGE") {
                "EXTERNAL_APK_SIZE_INVALID"
            } else {
                "APK_READ_ERROR"
            }
            return@withContext externalNotAttemptedResult(localError, code)
        }
        val bytes = read.bytes ?: return@withContext externalNotAttemptedResult(
            errorResult(fileName, "APK_READ_ERROR", Verdict.ERROR),
            "APK_READ_ERROR",
        )
        val temporary = try {
            File.createTempFile("dooz-external-", ".apk", context.cacheDir)
        } catch (_: Exception) {
            return@withContext externalNotAttemptedResult(
                errorResult(fileName, "APK_READ_ERROR", Verdict.ERROR),
                "APK_READ_ERROR",
            )
        }
        val local = try {
            temporary.writeBytes(bytes)
            scanApk(Uri.fromFile(temporary)).copy(subject = fileName)
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            errorResult(fileName, "APK_READ_ERROR", Verdict.ERROR)
        } finally {
            temporary.delete()
        }
        val validationError = ExternalScanPolicy.validationError(apiKey, allowExternalUpload)
        if (validationError != null) return@withContext externalConsentResult(local, validationError)
        if (local.report.evidence.contains("APK_FILE_TOO_LARGE")) {
            return@withContext externalNotAttemptedResult(local, "EXTERNAL_APK_SIZE_INVALID")
        }
        if (local.report.evidence.contains("APK_READ_ERROR")) {
            return@withContext externalNotAttemptedResult(local, "APK_READ_ERROR")
        }
        if (local.report.evidence.contains("INVALID_APK_STRUCTURE") ||
            local.report.verdict == Verdict.ERROR
        ) {
            return@withContext externalNotAttemptedResult(local, "EXTERNAL_NOT_ATTEMPTED_INVALID")
        }
        if (bytes.isEmpty() || bytes.size.toLong() > VirusTotalSandboxClient.MAX_UPLOAD_BYTES) {
            return@withContext externalNotAttemptedResult(local, "EXTERNAL_APK_SIZE_INVALID")
        }
        return@withContext try {
            val analysis = externalSandboxClient.scanApk(
                bytes,
                fileName,
                apiKey,
                allowExternalUpload,
            )
            externalResult(local, analysis)
        } catch (error: CancellationException) {
            throw error
        } catch (error: ExternalSandboxException) {
            externalErrorResult(local, error.code)
        } catch (_: Exception) {
            externalErrorResult(local, "EXTERNAL_NETWORK_ERROR")
        }
    }

    suspend fun scanApk(uri: Uri): SecurityScanResult = withContext(Dispatchers.IO) {
        val fileName = displayName(uri)
        val read = readApkBytes(uri)
        if (read.error != null) {
            val verdict = if (read.error == "APK_FILE_TOO_LARGE") Verdict.DEFERRED else Verdict.ERROR
            return@withContext errorResult(fileName, read.error, verdict)
        }
        val bytes = read.bytes ?: return@withContext errorResult(
            fileName,
            "APK_READ_ERROR",
            Verdict.ERROR,
        )
        scanApkSnapshot(fileName, bytes)
    }

    /** Inspect exactly the bytes that were read from the selected document. */
    private suspend fun scanApkSnapshot(
        fileName: String,
        bytes: ByteArray,
    ): SecurityScanResult {
        val inspection = apkInspector.inspect(bytes, fileName)
        if (inspection.error != null) {
            val verdict = if (inspection.error == "APK_FILE_TOO_LARGE") {
                Verdict.DEFERRED
            } else {
                Verdict.ERROR
            }
            return errorResult(fileName, inspection.error, verdict)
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
        val hasStaticIndicators = inspection.staticIndicators.isNotEmpty()
        val verdict = when {
            baseReport.verdict == Verdict.MALICIOUS -> Verdict.MALICIOUS
            baseReport.verdict == Verdict.ERROR -> Verdict.ERROR
            !inspection.structureValid || baseReport.verdict == Verdict.SUSPICIOUS ||
                hasStaticIndicators -> Verdict.SUSPICIOUS
            else -> Verdict.DEFERRED
        }
        val report = baseReport.copy(
            verdict = verdict,
            action = if (verdict == Verdict.MALICIOUS) "WARN" else "REVIEW",
            confidence = if (verdict == Verdict.DEFERRED) 0.35f else baseReport.confidence,
            evidence = (
                baseReport.evidence.filterNot { it == "LOCAL_HASH_CHECK_ONLY" } +
                    structureEvidence + "ISOLATED_APK_EXECUTION_REQUIRED" +
                    if (hasStaticIndicators) "APK_STATIC_INDICATORS_REVIEW" else ""
                ).filter { it.isNotBlank() }.distinct(),
        )
        val metadata = if (inspection.structureValid) readPackageMetadata(bytes) else null
        val reviews = metadata?.requestedPermissions?.map {
            PermissionReviewPolicy.review(it, AppCategory.UNDEFINED)
        }.orEmpty()
        return SecurityScanResult(
            kind = ScanKind.APK,
            subject = fileName,
            report = report,
            details = apkDetails(inspection, metadata),
            permissionReviews = reviews.filter { PermissionReviewPolicy.isSensitive(it.permission) },
            otherPermissions = reviews.filterNot { PermissionReviewPolicy.isSensitive(it.permission) },
        )
    }

    private fun sampledApkResult(parts: ApkScanParts): SecurityScanResult = SecurityScanResult(
        kind = ScanKind.APK,
        subject = parts.fileName,
        report = AgentReport(
            agentId = AgentId.SAQR,
            verdict = Verdict.DEFERRED,
            action = "REVIEW",
            confidence = 0.35f,
            evidence = listOf("APK_SAMPLED_LOCAL_PARTS", "APK_STATIC_EXECUTION_REQUIRED"),
        ),
        details = listOf(
            ScanDetail(text(R.string.detail_file_size), context.getString(R.string.detail_bytes, parts.sizeBytes)),
            ScanDetail(text(R.string.detail_sha256), parts.sha256),
            ScanDetail(text(R.string.detail_zip_entries), parts.entryCount.toString()),
            ScanDetail(text(R.string.detail_apk_scope), text(R.string.detail_apk_static_scope)),
        ),
    )

    suspend fun scanInstalledApps() = androidScanner.scanInstalledApps()

    fun openAppSettings(packageName: String) = androidScanner.openAppSettings(packageName)

    private fun serverResult(
        local: SecurityScanResult,
        brain: ShieldBrainResult,
    ): SecurityScanResult {
        val brainVerdict = brain.toAppVerdict()
        // A server result adds evidence; it must never downgrade a stronger
        // local or server finding to a deferred/safe-looking result.
        val verdict = when {
            local.report.verdict == Verdict.MALICIOUS || brainVerdict == Verdict.MALICIOUS -> Verdict.MALICIOUS
            local.report.verdict == Verdict.ERROR || brainVerdict == Verdict.ERROR -> Verdict.ERROR
            local.report.verdict == Verdict.SUSPICIOUS || brainVerdict == Verdict.SUSPICIOUS -> Verdict.SUSPICIOUS
            else -> Verdict.DEFERRED
        }
        val analysis = ServerBrainAnalysis(
            reportId = brain.reportId,
            findings = brain.findings.map {
                ScanDetail(it.key, "${it.verdict}: ${it.detail} (${it.source})")
            },
            recommendations = brain.recommendations.flatMap {
                listOf(ScanDetail("ar", it.ar), ScanDetail("en", it.en))
            },
            network = brain.meta?.optJSONObject("network")?.let {
                ScanDetail("network", it.toString())
            },
            sha256 = brain.sha256,
            size = brain.size,
            scope = brain.meta?.optString("scope")?.takeIf { value -> value.isNotBlank() }
                ?: if (brain.sampled) "client-sampled-apk" else null,
        )
        return local.copy(
            subject = brain.subject.ifBlank { local.subject },
            report = local.report.copy(
                verdict = verdict,
                severity = maxOf(local.report.severity, brain.toAppSeverity()),
                action = if (verdict == Verdict.MALICIOUS) "WARN" else "REVIEW",
                confidence = 0.5f,
                evidence = (
                    local.report.evidence + listOf("SERVER_BRAIN_RESULT") +
                        listOfNotNull(
                            if (brain.sampled) "APK_SAMPLED_RESULT" else null,
                            if (brain.partial) "APK_PARTIAL_RESULT" else null,
                        ) + brain.findings.map { it.key }
                    ).distinct(),
            ),
            source = ScanSource.SERVER_BRAIN,
            externalAnalysis = null,
            serverAnalysis = analysis,
        )
    }

    private fun serverErrorResult(
        local: SecurityScanResult,
        code: String,
    ): SecurityScanResult {
        val preserved = when (local.report.verdict) {
            Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.ERROR -> local.report.verdict
            else -> Verdict.DEFERRED
        }
        return local.copy(
            report = local.report.copy(
                verdict = preserved,
                action = "REVIEW",
                evidence = (local.report.evidence + code + "SERVER_BRAIN_INCOMPLETE").distinct(),
            ),
            source = ScanSource.SERVER_BRAIN,
            externalAnalysis = null,
            serverAnalysis = ServerBrainAnalysis(
                reportId = "",
                status = "error",
                error = code,
            ),
        )
    }

    private fun externalConsentResult(
        local: SecurityScanResult,
        code: String,
    ): SecurityScanResult = externalNotAttemptedResult(local, code)

    private fun externalNotAttemptedResult(
        local: SecurityScanResult,
        code: String,
    ): SecurityScanResult {
        val preservedVerdict = when (local.report.verdict) {
            Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.ERROR -> local.report.verdict
            else -> Verdict.DEFERRED
        }
        return local.copy(
            report = local.report.copy(
                verdict = preservedVerdict,
                action = "REVIEW",
                evidence = (local.report.evidence + code + "EXTERNAL_SCAN_INCOMPLETE").distinct(),
            ),
            externalAnalysis = ExternalSandboxAnalysis(
                provider = "External analysis service",
                analysisId = "",
                status = "not_attempted",
                behaviorStatus = com.dooz.shield.common.ExternalBehaviorStatus.UNAVAILABLE,
                error = code,
            ),
        )
    }

    private fun externalErrorResult(
        local: SecurityScanResult,
        code: String,
    ): SecurityScanResult {
        val analysis = ExternalSandboxAnalysis(
            provider = "External analysis service",
            analysisId = "",
            status = "error",
            behaviorStatus = com.dooz.shield.common.ExternalBehaviorStatus.UNAVAILABLE,
            error = code,
        )
        return externalResult(local, analysis)
    }

    private fun externalResult(
        local: SecurityScanResult,
        analysis: ExternalSandboxAnalysis,
    ): SecurityScanResult {
        val externalMalicious = ExternalAnalysisPolicy.hasMaliciousDetection(analysis)
        val externalSuspicious = ExternalAnalysisPolicy.hasSuspiciousDetection(analysis)
        val verdict = when {
            local.report.verdict == Verdict.MALICIOUS -> Verdict.MALICIOUS
            local.report.verdict == Verdict.ERROR -> Verdict.ERROR
            externalMalicious -> Verdict.MALICIOUS
            analysis.error != null -> if (local.report.verdict == Verdict.SUSPICIOUS) {
                Verdict.SUSPICIOUS
            } else {
                Verdict.DEFERRED
            }
            externalSuspicious || local.report.verdict == Verdict.SUSPICIOUS -> Verdict.SUSPICIOUS
            else -> Verdict.DEFERRED
        }
        val behaviorEvidence = when (analysis.behaviorStatus) {
            com.dooz.shield.common.ExternalBehaviorStatus.AVAILABLE ->
                "EXTERNAL_BEHAVIOR_AVAILABLE"
            com.dooz.shield.common.ExternalBehaviorStatus.UNAVAILABLE ->
                "EXTERNAL_BEHAVIOR_UNAVAILABLE"
            com.dooz.shield.common.ExternalBehaviorStatus.NOT_APPLICABLE -> null
        }
        return local.copy(
            report = local.report.copy(
                verdict = verdict,
                action = if (verdict == Verdict.MALICIOUS) "WARN" else "REVIEW",
                evidence = (
                    local.report.evidence + "EXTERNAL_PROVIDER_RESULT" +
                        listOfNotNull(behaviorEvidence, analysis.error)
                    ).distinct(),
            ),
            // Local details remain separate in the UI; external facts are in externalAnalysis.
            source = if (local.kind == ScanKind.APK &&
                (analysis.behaviorStatus == com.dooz.shield.common.ExternalBehaviorStatus.AVAILABLE ||
                    analysis.suspiciousBehavior.any { it.label == "sandbox_verdict" })
            ) {
                ScanSource.EXTERNAL_SANDBOX
            } else {
                ScanSource.EXTERNAL_PROVIDER
            },
            externalAnalysis = analysis,
        )
    }

    private fun readApkBytes(
        uri: Uri,
        maxBytes: Long = ApkInspector.DEFAULT_MAX_BYTES,
    ): ApkBytesRead {
        val input = try {
            context.contentResolver.openInputStream(uri)
        } catch (_: Exception) {
            null
        } ?: return ApkBytesRead(error = "APK_READ_ERROR")
        return input.use { source ->
            val output = ByteArrayOutputStream()
            try {
                if (!copyLimited(source, output, maxBytes)) {
                    ApkBytesRead(error = "APK_FILE_TOO_LARGE")
                } else {
                    ApkBytesRead(bytes = output.toByteArray())
                }
            } catch (_: Exception) {
                ApkBytesRead(error = "APK_READ_ERROR")
            }
        }
    }

    private fun networkReport(
        adjusted: AgentReport,
        network: LinkNetworkInspection,
    ): AgentReport {
        val verdict = when {
            adjusted.verdict == Verdict.SUSPICIOUS || adjusted.verdict == Verdict.MALICIOUS ->
                adjusted.verdict
            network.indicators.isNotEmpty() -> Verdict.SUSPICIOUS
            else -> Verdict.DEFERRED
        }
        return adjusted.copy(
            verdict = verdict,
            action = "REVIEW",
            evidence = (
                adjusted.evidence + "LINK_NETWORK_INSPECTED" + network.indicators
                ).distinct(),
        )
    }

    private fun linkDetails(
        value: String,
        network: LinkNetworkInspection?,
        networkRequested: Boolean,
    ): List<ScanDetail> {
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
        if (!networkRequested) {
            details += ScanDetail(
                label = text(R.string.detail_network_scope),
                value = text(R.string.detail_no_network_request),
            )
            return details
        }
        if (network == null) {
            details += ScanDetail(
                label = text(R.string.detail_network_scope),
                value = text(R.string.detail_network_not_attempted),
            )
            return details
        }
        details += ScanDetail(
            label = text(R.string.detail_network_status),
            value = text(
                if (network.error == null) R.string.detail_network_completed
                else R.string.detail_network_failed,
            ),
        )
        network.finalUrl?.let {
            details += ScanDetail(text(R.string.detail_final_url), it)
        }
        network.statusCode?.let {
            details += ScanDetail(text(R.string.detail_http_status), it.toString())
        }
        details += ScanDetail(text(R.string.detail_redirects), network.redirectCount.toString())
        network.tlsCipher?.let {
            details += ScanDetail(text(R.string.detail_tls_cipher), it)
        }
        network.contentType?.let {
            details += ScanDetail(text(R.string.detail_content_type), it)
        }
        if (network.attempted && network.error == null) {
            details += ScanDetail(
                label = text(R.string.detail_content_bytes),
                value = context.getString(R.string.detail_bytes, network.contentBytesRead.toLong()),
            )
            if (network.contentTruncated) {
                details += ScanDetail(
                    label = text(R.string.detail_content_scope),
                    value = text(R.string.detail_content_truncated),
                )
            }
        }
        if (network.indicators.isNotEmpty()) {
            details += ScanDetail(
                label = text(R.string.detail_network_indicators),
                value = network.indicators.joinToString("\n") { networkIndicatorText(it) },
            )
        }
        network.error?.let {
            details += ScanDetail(text(R.string.detail_network_error), networkErrorText(it))
        }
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
        if (inspection.dexEntryCount > 0) {
            details += ScanDetail(
                label = text(R.string.detail_dex_entries),
                value = inspection.dexEntryCount.toString(),
            )
        }
        if (inspection.signatureEntryCount > 0) {
            details += ScanDetail(
                label = text(R.string.detail_signature_files),
                value = inspection.signatureEntryCount.toString(),
            )
        }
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
                details += ScanDetail(
                    label = text(R.string.detail_signature_count),
                    value = metadata.signatureCount.toString(),
                )
                details += ScanDetail(
                    label = text(R.string.detail_exported_components),
                    value = context.getString(
                        R.string.detail_exported_components_format,
                        metadata.exportedComponentCount,
                        metadata.componentCount,
                    ),
                )
            }
        }
        if (inspection.staticIndicators.isNotEmpty()) {
            details += ScanDetail(
                label = text(R.string.detail_static_indicators),
                value = inspection.staticIndicators.joinToString("\n") { apkIndicatorText(it) },
            )
        }
        details += ScanDetail(
            label = text(R.string.detail_apk_scope),
            value = text(R.string.detail_apk_static_scope),
        )
        details += ScanDetail(
            label = text(R.string.detail_dynamic_analysis),
            value = text(R.string.detail_apk_dynamic_required),
        )
        return details
    }

    @Suppress("DEPRECATION")
    private fun readPackageMetadata(bytes: ByteArray): ApkPackageMetadata? {
        val temporary = try {
            File.createTempFile("dooz-inspect-", ".apk", context.cacheDir)
        } catch (_: Exception) {
            return null
        }
        try {
            temporary.outputStream().use { it.write(bytes) }
            val signatureFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                PackageManager.GET_SIGNATURES
            }
            val flags = PackageManager.GET_PERMISSIONS or
                PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or signatureFlag
            val info = context.packageManager.getPackageArchiveInfo(
                temporary.absolutePath,
                flags,
            ) ?: return null
            val components = mutableListOf<ComponentInfo>()
            info.activities?.let(components::addAll)
            info.services?.let(components::addAll)
            info.receivers?.let(components::addAll)
            info.providers?.let(components::addAll)
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.signingInfo?.apkContentsSigners.orEmpty()
            } else {
                info.signatures.orEmpty()
            }
            return ApkPackageMetadata(
                packageName = info.packageName,
                requestedPermissions = info.requestedPermissions.orEmpty().toList(),
                signatureCount = signatures.size,
                componentCount = components.size,
                exportedComponentCount = components.count { it.exported },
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

    private fun isValidHttpLink(value: String): Boolean {
        val uri = runCatching { URI(value) }.getOrNull() ?: return false
        return uri.host?.isNotBlank() == true && uri.scheme?.lowercase() in setOf("http", "https")
    }

    private fun networkErrorText(code: String): String = text(
        when (code) {
            "LINK_INVALID_URL", "LINK_INVALID_REDIRECT" -> R.string.error_invalid_link_network
            "LINK_HOST_UNREACHABLE" -> R.string.error_link_host_unreachable
            "LINK_TLS_ERROR" -> R.string.error_link_tls
            "LINK_NETWORK_TIMEOUT" -> R.string.error_link_timeout
            "LINK_REDIRECT_LIMIT" -> R.string.error_link_redirect_limit
            else -> R.string.error_link_network
        },
    )

    private fun networkIndicatorText(code: String): String = text(
        when (code) {
            "LINK_SCRIPT_CONTENT" -> R.string.indicator_link_script
            "LINK_CREDENTIAL_FIELDS" -> R.string.indicator_link_credentials
            "LINK_EXECUTABLE_DOWNLOAD" -> R.string.indicator_link_executable
            "LINK_REDIRECT_CHAIN" -> R.string.indicator_link_redirects
            "LINK_INSECURE_HTTP" -> R.string.indicator_link_insecure_http
            "LINK_HTTP_ERROR" -> R.string.indicator_link_http_error
            else -> R.string.evidence_generic
        },
    )

    private fun apkIndicatorText(code: String): String = text(
        when (code) {
            "APK_DEX_ACCESSIBILITY_REFERENCE" -> R.string.indicator_apk_accessibility
            "APK_DEX_DYNAMIC_CODE_LOADING" -> R.string.indicator_apk_dynamic_loading
            "APK_DEX_COMMAND_EXECUTION" -> R.string.indicator_apk_command_execution
            "APK_DEX_BOOT_RECEIVER" -> R.string.indicator_apk_boot_receiver
            "APK_DEX_DEVICE_ADMIN_REFERENCE" -> R.string.indicator_apk_device_admin
            "APK_PRIVILEGED_PACKAGE_VISIBILITY" -> R.string.indicator_apk_package_visibility
            "APK_BROAD_STORAGE_PERMISSION" -> R.string.indicator_apk_broad_storage
            "APK_INSTALL_PACKAGES_PERMISSION" -> R.string.indicator_apk_install_packages
            else -> R.string.evidence_generic
        },
    )

    private fun text(id: Int): String = context.getString(id)

    private data class ApkBytesRead(
        val bytes: ByteArray? = null,
        val error: String? = null,
    )

    private data class ApkPackageMetadata(
        val packageName: String?,
        val requestedPermissions: List<String>,
        val signatureCount: Int,
        val componentCount: Int,
        val exportedComponentCount: Int,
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
