package com.dooz.shield.security

import com.dooz.shield.common.ExternalBehaviorStatus
import com.dooz.shield.common.ExternalSandboxAnalysis
import com.dooz.shield.common.ScanDetail
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

interface ExternalSandboxClient {
    suspend fun scanLink(
        url: String,
        apiKey: String,
        allowExternalUpload: Boolean,
    ): ExternalSandboxAnalysis

    suspend fun scanApk(
        bytes: ByteArray,
        fileName: String,
        apiKey: String,
        allowExternalUpload: Boolean,
    ): ExternalSandboxAnalysis
}

class ExternalSandboxException(
    val code: String,
    detail: String = code,
    val statusCode: Int? = null,
) : Exception(detail)

/**
 * VirusTotal is contacted only by an explicit external-scan call with a user-supplied key.
 * The key is passed in memory for that call and is never written to a file or a log.
 */
@Singleton
class VirusTotalSandboxClient @Inject constructor() : ExternalSandboxClient {
    private var baseUrl: String = DEFAULT_BASE_URL

    internal constructor(baseUrl: String) : this() {
        this.baseUrl = baseUrl.trimEnd('/')
    }

    override suspend fun scanLink(
        url: String,
        apiKey: String,
        allowExternalUpload: Boolean,
    ): ExternalSandboxAnalysis = withContext(Dispatchers.IO) {
        ExternalScanPolicy.validationError(apiKey, allowExternalUpload)?.let {
            throw ExternalSandboxException(it)
        }
        val key = requireApiKey(apiKey)
        val target = url.trim()
        if (!isHttpUrl(target)) throw ExternalSandboxException("EXTERNAL_LINK_INVALID")
        val encoded = URLEncoder.encode(target, StandardCharsets.UTF_8.name())
        val response = request(
            method = "POST",
            path = "/urls",
            apiKey = key,
            body = "url=$encoded".toByteArray(StandardCharsets.UTF_8),
            contentType = "application/x-www-form-urlencoded",
        )
        val analysis = awaitAnalysis(analysisId(response), key)
        if (analysis.error != null) return@withContext analysis
        enrichUrl(target, analysis, key)
    }

    override suspend fun scanApk(
        bytes: ByteArray,
        fileName: String,
        apiKey: String,
        allowExternalUpload: Boolean,
    ): ExternalSandboxAnalysis = withContext(Dispatchers.IO) {
        ExternalScanPolicy.validationError(apiKey, allowExternalUpload)?.let {
            throw ExternalSandboxException(it)
        }
        val key = requireApiKey(apiKey)
        if (bytes.isEmpty() || bytes.size.toLong() > MAX_UPLOAD_BYTES) {
            throw ExternalSandboxException("EXTERNAL_APK_SIZE_INVALID")
        }
        val hash = sha256(bytes)
        val response = uploadFile(bytes, fileName, key)
        val analysis = awaitAnalysis(analysisId(response), key)
        if (analysis.error != null) return@withContext analysis
        enrichFile(hash, analysis, key)
    }

    /** Parses provider facts; it does not turn engine counts into a local safety score. */
    fun parseAnalysis(json: String): ExternalSandboxAnalysis {
        val data = responseData(json)
        val id = data.optString("id").trim()
        if (id.isBlank()) throw ExternalSandboxException("EXTERNAL_RESPONSE_INVALID")
        return analysisFromData(data, "https://www.virustotal.com/gui/analysis/$id")
    }

    /** Parses a bounded behavior summary without treating observations as proof of safety. */
    fun parseBehaviorSummary(json: String): ExternalSandboxAnalysis {
        val root = jsonObject(json)
        val data = root.opt("data")
        val objects = when (data) {
            is JSONObject -> listOf(data)
            is JSONArray -> (0 until data.length()).mapNotNull { data.optJSONObject(it) }
            else -> throw ExternalSandboxException("EXTERNAL_RESPONSE_INVALID")
        }
        if (objects.isEmpty()) throw ExternalSandboxException("EXTERNAL_RESPONSE_INVALID")

        val behavior = mutableListOf<ScanDetail>()
        val suspicious = mutableListOf<ScanDetail>()
        val permissions = mutableSetOf<String>()
        var truncated = false

        fun addBehavior(code: String, values: List<String>) {
            values.forEach { value ->
                if (value.isBlank()) return@forEach
                if (behavior.size < MAX_BEHAVIOR_ITEMS) {
                    behavior += ScanDetail(code, value)
                } else {
                    truncated = true
                }
            }
        }

        fun addSuspicious(code: String, values: List<String>) {
            values.forEach { value ->
                if (value.isBlank()) return@forEach
                if (suspicious.size < MAX_SUSPICIOUS_ITEMS) {
                    suspicious += ScanDetail(code, value)
                } else {
                    truncated = true
                }
            }
        }

        objects.forEach { item ->
            val attributes = item.optJSONObject("attributes") ?: item
            addBehavior(
                "commands",
                stringList(attributes.opt("command_executions")),
            )
            addBehavior("files_written", stringList(attributes.opt("files_written")))
            addBehavior("files_deleted", stringList(attributes.opt("files_deleted")))
            addBehavior("files_opened", stringList(attributes.opt("files_opened")))
            addBehavior("activities", stringList(attributes.opt("activities_started")))
            addBehavior("highlighted_calls", stringList(attributes.opt("calls_highlighted")))
            addBehavior("processes_injected", stringList(attributes.opt("processes_injected")))
            addBehavior("services", stringList(attributes.opt("services_created")) +
                stringList(attributes.opt("services_started")))
            addBehavior("dns", stringList(attributes.opt("dns_lookups")))
            addBehavior("network", stringList(attributes.opt("ip_traffic")) +
                stringList(attributes.opt("http_conversations")))
            permissions += stringList(attributes.opt("permissions_requested"))

            addSuspicious(
                "sigma",
                jsonDescriptions(attributes.opt("sigma_analysis_results")),
            )
            addSuspicious(
                "signature",
                jsonDescriptions(attributes.opt("signature_matches")),
            )
            addSuspicious("ids_alert", jsonDescriptions(attributes.opt("ids_alerts")))
        }

        val requested = permissions.filter { it.isNotBlank() }.distinct().sorted()
        if (requested.size > MAX_REQUESTED_PERMISSIONS) truncated = true
        return ExternalSandboxAnalysis(
            provider = PROVIDER_NAME,
            analysisId = "",
            status = "completed",
            behavior = behavior,
            behaviorStatus = ExternalBehaviorStatus.AVAILABLE,
            requestedPermissions = requested.take(MAX_REQUESTED_PERMISSIONS),
            suspiciousBehavior = suspicious,
            providerNote = if (truncated) "BEHAVIOR_EXCERPT_LIMITED" else null,
        )
    }

    private fun enrichUrl(
        target: String,
        analysis: ExternalSandboxAnalysis,
        apiKey: String,
    ): ExternalSandboxAnalysis {
        val id = Base64.getUrlEncoder().withoutPadding().encodeToString(
            target.toByteArray(StandardCharsets.UTF_8),
        )
        val reportJson = try {
            request("GET", "/urls/$id", apiKey)
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            return analysis.copy(
                behaviorStatus = ExternalBehaviorStatus.UNAVAILABLE,
                providerNote = "URL_OBSERVATIONS_UNAVAILABLE",
            )
        }
        val report = try {
            parseAnalysis(reportJson)
        } catch (_: Exception) {
            return analysis.copy(
                behaviorStatus = ExternalBehaviorStatus.UNAVAILABLE,
                providerNote = "URL_OBSERVATIONS_UNAVAILABLE",
            )
        }
        val attributes = responseData(reportJson).optJSONObject("attributes") ?: JSONObject()
        val behavior = mutableListOf<ScanDetail>()
        val suspicious = mutableListOf<ScanDetail>()
        attributes.optString("last_final_url").takeIf { it.isNotBlank() }?.let {
            behavior += ScanDetail("final_url", it)
        }
        val redirects = stringList(attributes.opt("redirection_chain"))
        if (redirects.isNotEmpty()) {
            behavior += ScanDetail("redirect_chain", redirects.joinToString(" -> "))
        }
        val status = attributes.optInt("last_http_response_code", -1)
        if (status >= 0) behavior += ScanDetail("http_status", status.toString())
        val contentLength = attributes.optInt("last_http_response_content_length", -1)
        if (contentLength >= 0) {
            behavior += ScanDetail("response_bytes", contentLength.toString())
        }
        val categories = mutableListOf<String>()
        val categoryObject = attributes.optJSONObject("categories")
        if (categoryObject != null) {
            val keys = categoryObject.keys()
            while (keys.hasNext()) {
                val provider = keys.next()
                val category = categoryObject.optString(provider)
                categories += "$provider: $category"
                if (category.contains("phish", ignoreCase = true) ||
                    category.contains("malware", ignoreCase = true)
                ) {
                    // This is a provider category, not a local malware verdict.
                    suspicious += ScanDetail("url_category", "$provider: $category")
                }
            }
        }
        if (categories.isNotEmpty()) {
            behavior += ScanDetail("url_categories", categories.joinToString("\n"))
        }
        return mergeAnalysis(analysis, report).copy(
            reportUrl = "https://www.virustotal.com/gui/url/$id",
            behavior = behavior,
            behaviorStatus = ExternalBehaviorStatus.AVAILABLE,
            suspiciousBehavior = suspicious,
            providerNote = null,
        )
    }

    private fun enrichFile(
        hash: String,
        analysis: ExternalSandboxAnalysis,
        apiKey: String,
    ): ExternalSandboxAnalysis {
        var result = analysis.copy(reportUrl = "https://www.virustotal.com/gui/file/$hash")
        val fileReportJson = try {
            request("GET", "/files/$hash", apiKey)
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            null
        }
        val fileReport = fileReportJson?.let { json ->
            try {
                parseAnalysis(json)
            } catch (_: Exception) {
                null
            }
        }
        if (fileReport != null && fileReportJson != null) {
            result = mergeAnalysis(result, fileReport).copy(
                reportUrl = "https://www.virustotal.com/gui/file/$hash",
                suspiciousBehavior = result.suspiciousBehavior +
                    sandboxVerdicts(fileReportJson),
            )
        }
        val behaviorReport = try {
            parseBehaviorSummary(request("GET", "/files/$hash/behaviour_summary", apiKey))
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            null
        }
        if (behaviorReport == null) {
            return result.copy(
                behaviorStatus = ExternalBehaviorStatus.UNAVAILABLE,
                providerNote = "BEHAVIOR_NOT_AVAILABLE",
            )
        }
        return result.copy(
            behavior = behaviorReport.behavior,
            behaviorStatus = ExternalBehaviorStatus.AVAILABLE,
            requestedPermissions = behaviorReport.requestedPermissions,
            suspiciousBehavior = (result.suspiciousBehavior + behaviorReport.suspiciousBehavior)
                .distinctBy { "${it.label}\u0000${it.value}" },
            providerNote = behaviorReport.providerNote,
        )
    }

    private fun sandboxVerdicts(json: String): List<ScanDetail> {
        val attributes = responseData(json).optJSONObject("attributes") ?: return emptyList()
        val verdicts = attributes.optJSONObject("sandbox_verdicts") ?: return emptyList()
        val keys = verdicts.keys()
        val result = mutableListOf<ScanDetail>()
        while (keys.hasNext()) {
            val sandbox = keys.next()
            val verdict = verdicts.optJSONObject(sandbox) ?: continue
            val category = verdict.optString("category", "unknown")
            if (category != "malicious" && category != "suspicious") continue
            val classifications = stringList(verdict.opt("malware_classification"))
            val confidence = verdict.optInt("confidence", -1)
            result += ScanDetail(
                label = "sandbox_verdict",
                value = buildString {
                    append("$sandbox: $category")
                    if (confidence >= 0) append(" (confidence $confidence%)")
                    if (classifications.isNotEmpty()) {
                        append("; ").append(classifications.joinToString(", "))
                    }
                },
            )
        }
        return result.take(MAX_SUSPICIOUS_ITEMS)
    }

    private suspend fun awaitAnalysis(
        id: String,
        apiKey: String,
    ): ExternalSandboxAnalysis {
        var latest: ExternalSandboxAnalysis? = null
        repeat(MAX_POLL_ATTEMPTS) { attempt ->
            val parsed = parseAnalysis(request("GET", "/analyses/$id", apiKey))
            latest = parsed
            if (parsed.status.equals("completed", ignoreCase = true)) return parsed
            if (parsed.status.equals("failed", ignoreCase = true)) {
                return parsed.copy(error = "EXTERNAL_ANALYSIS_FAILED")
            }
            if (attempt < MAX_POLL_ATTEMPTS - 1) delay(POLL_INTERVAL_MS)
        }
        return (latest ?: ExternalSandboxAnalysis(PROVIDER_NAME, id, "unknown")).copy(
            error = "EXTERNAL_ANALYSIS_TIMEOUT",
        )
    }

    private fun analysisId(json: String): String {
        val id = jsonObject(json).optJSONObject("data")?.optString("id")?.trim().orEmpty()
        if (id.isBlank()) throw ExternalSandboxException("EXTERNAL_RESPONSE_INVALID")
        return id
    }

    private fun analysisFromData(
        data: JSONObject,
        reportUrl: String,
    ): ExternalSandboxAnalysis {
        val attributes = data.optJSONObject("attributes") ?: JSONObject()
        val stats = attributes.optJSONObject("stats")
            ?: attributes.optJSONObject("last_analysis_stats")
        val results = attributes.optJSONObject("results")
            ?: attributes.optJSONObject("last_analysis_results")
        val allFindings = mutableListOf<ScanDetail>()
        if (results != null) {
            val engines = mutableListOf<String>()
            val keys = results.keys()
            while (keys.hasNext()) engines += keys.next()
            engines.forEach { engine ->
                val result = results.optJSONObject(engine) ?: return@forEach
                val category = result.optString("category", "unknown")
                val value = when (val raw = result.opt("result")) {
                    null, JSONObject.NULL -> category
                    else -> "$category: $raw"
                }
                allFindings += ScanDetail(engine, value)
            }
        }
        val findings = allFindings.sortedWith(
            compareBy<ScanDetail> { finding ->
                when (finding.value.substringBefore(':')) {
                    "malicious" -> 0
                    "suspicious" -> 1
                    "failure", "timeout", "confirmed-timeout" -> 2
                    else -> 3
                }
            }.thenBy { it.label },
        ).take(MAX_FINDINGS)
        var totalEngines: Int? = null
        if (stats != null && stats.length() > 0) {
            var total = 0
            val keys = stats.keys()
            while (keys.hasNext()) total += stats.optInt(keys.next(), 0)
            totalEngines = total
        }
        return ExternalSandboxAnalysis(
            provider = PROVIDER_NAME,
            analysisId = data.optString("id"),
            status = attributes.optString("status", "unknown"),
            maliciousEngines = stats?.optInt("malicious", -1)?.takeIf { it >= 0 },
            suspiciousEngines = stats?.optInt("suspicious", -1)?.takeIf { it >= 0 },
            harmlessEngines = stats?.optInt("harmless", -1)?.takeIf { it >= 0 },
            undetectedEngines = stats?.optInt("undetected", -1)?.takeIf { it >= 0 },
            totalEngines = totalEngines,
            reportUrl = reportUrl,
            findings = findings,
            providerNote = if (allFindings.size > MAX_FINDINGS) "FINDINGS_EXCERPT_LIMITED" else null,
        )
    }

    private fun mergeAnalysis(
        primary: ExternalSandboxAnalysis,
        secondary: ExternalSandboxAnalysis,
    ): ExternalSandboxAnalysis = primary.copy(
        maliciousEngines = primary.maliciousEngines ?: secondary.maliciousEngines,
        suspiciousEngines = primary.suspiciousEngines ?: secondary.suspiciousEngines,
        harmlessEngines = primary.harmlessEngines ?: secondary.harmlessEngines,
        undetectedEngines = primary.undetectedEngines ?: secondary.undetectedEngines,
        totalEngines = primary.totalEngines ?: secondary.totalEngines,
        findings = if (primary.findings.isNotEmpty()) primary.findings else secondary.findings,
    )

    private fun requireApiKey(apiKey: String): String {
        val key = apiKey.trim()
        if (key.isBlank()) throw ExternalSandboxException("EXTERNAL_API_KEY_REQUIRED")
        return key
    }

    private fun isHttpUrl(value: String): Boolean = try {
        val uri = java.net.URI(value)
        uri.host?.isNotBlank() == true && uri.scheme?.lowercase() in setOf("http", "https")
    } catch (_: Exception) {
        false
    }

    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun request(
        method: String,
        path: String,
        apiKey: String,
        body: ByteArray? = null,
        contentType: String? = null,
    ): String = withConnection(method, path, apiKey, contentType) { connection ->
        if (body != null) {
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(body.size)
            connection.outputStream.use { it.write(body) }
        }
        readResponse(connection)
    }

    private fun uploadFile(
        bytes: ByteArray,
        fileName: String,
        apiKey: String,
    ): String {
        val boundary = "----DoozShield${UUID.randomUUID().toString().replace("-", "")}"
        val safeName = fileName.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80)
            .ifBlank { "selected.apk" }
        val prefix = (
            "--$boundary\r\n" +
                "Content-Disposition: form-data; name=\"file\"; filename=\"$safeName\"\r\n" +
                "Content-Type: application/vnd.android.package-archive\r\n\r\n"
            ).toByteArray(StandardCharsets.UTF_8)
        val suffix = "\r\n--$boundary--\r\n".toByteArray(StandardCharsets.UTF_8)
        return withConnection(
            method = "POST",
            path = "/files",
            apiKey = apiKey,
            contentType = "multipart/form-data; boundary=$boundary",
        ) { connection ->
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(prefix.size.toLong() + bytes.size + suffix.size)
            connection.outputStream.use { output ->
                output.write(prefix)
                output.write(bytes)
                output.write(suffix)
            }
            readResponse(connection)
        }
    }

    private fun <T> withConnection(
        method: String,
        path: String,
        apiKey: String,
        contentType: String?,
        block: (HttpURLConnection) -> T,
    ): T {
        val connection = URL("$baseUrl$path").openConnection() as HttpURLConnection
        try {
            connection.requestMethod = method
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.useCaches = false
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("x-apikey", apiKey)
            if (contentType != null) connection.setRequestProperty("Content-Type", contentType)
            return block(connection)
        } catch (error: ExternalSandboxException) {
            throw error
        } catch (_: SocketTimeoutException) {
            throw ExternalSandboxException("EXTERNAL_TIMEOUT")
        } catch (_: Exception) {
            throw ExternalSandboxException("EXTERNAL_NETWORK_ERROR")
        } finally {
            connection.disconnect()
        }
    }

    private fun readResponse(connection: HttpURLConnection): String {
        val status = connection.responseCode
        val stream = if (status >= 400) connection.errorStream else connection.inputStream
        val response = stream?.use { readLimited(it, MAX_RESPONSE_BYTES) }.orEmpty()
        if (status !in 200..299) {
            val code = when (status) {
                401, 403 -> "EXTERNAL_AUTH_ERROR"
                404 -> "EXTERNAL_NOT_FOUND"
                413 -> "EXTERNAL_APK_SIZE_INVALID"
                429 -> "EXTERNAL_RATE_LIMIT"
                else -> "EXTERNAL_HTTP_ERROR"
            }
            throw ExternalSandboxException(code, "HTTP $status", status)
        }
        return response
    }

    private fun readLimited(input: InputStream, maxBytes: Int): String {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val count = input.read(buffer, 0, minOf(buffer.size, maxBytes - total + 1))
            if (count < 0) break
            if (count == 0) continue
            output.write(buffer, 0, count)
            total += count
            if (total > maxBytes) throw ExternalSandboxException("EXTERNAL_RESPONSE_TOO_LARGE")
        }
        return output.toString(StandardCharsets.UTF_8.name())
    }

    private fun responseData(json: String): JSONObject =
        jsonObject(json).optJSONObject("data")
            ?: throw ExternalSandboxException("EXTERNAL_RESPONSE_INVALID")

    private fun jsonObject(json: String): JSONObject = try {
        JSONObject(json)
    } catch (_: Exception) {
        throw ExternalSandboxException("EXTERNAL_RESPONSE_INVALID")
    }

    private fun stringList(value: Any?): List<String> = when (value) {
        is JSONArray -> (0 until value.length()).mapNotNull { index ->
            value.opt(index)?.takeUnless { it == JSONObject.NULL }?.toString()
        }
        is Collection<*> -> value.mapNotNull { it?.toString() }
        null, JSONObject.NULL -> emptyList()
        else -> listOf(value.toString())
    }

    private fun jsonDescriptions(value: Any?): List<String> = when (value) {
        is JSONArray -> (0 until value.length()).mapNotNull { index ->
            describeJson(value.opt(index))
        }
        is JSONObject -> {
            val keys = value.keys()
            val descriptions = mutableListOf<String>()
            while (keys.hasNext()) {
                val key = keys.next()
                descriptions += describeJson(value.opt(key)).ifBlank { key }
            }
            descriptions
        }
        null, JSONObject.NULL -> emptyList()
        else -> listOf(value.toString())
    }

    private fun describeJson(value: Any?): String = when (value) {
        null, JSONObject.NULL -> ""
        is JSONObject -> {
            val title = value.optString("rule_title")
                .ifBlank { value.optString("name") }
                .ifBlank { value.optString("signature") }
                .ifBlank { value.optString("title") }
            val level = value.optString("rule_level").ifBlank { value.optString("severity") }
            when {
                title.isNotBlank() && level.isNotBlank() -> "$title — $level"
                title.isNotBlank() -> title
                else -> value.toString()
            }
        }
        else -> value.toString()
    }

    companion object {
        const val DEFAULT_BASE_URL = "https://www.virustotal.com/api/v3"
        const val MAX_UPLOAD_BYTES = 32_000_000L
        private const val PROVIDER_NAME = "VirusTotal"
        private const val MAX_RESPONSE_BYTES = 1024 * 1024
        private const val MAX_FINDINGS = 20
        private const val MAX_BEHAVIOR_ITEMS = 16
        private const val MAX_SUSPICIOUS_ITEMS = 12
        private const val MAX_REQUESTED_PERMISSIONS = 40
        private const val MAX_POLL_ATTEMPTS = 8
        private const val POLL_INTERVAL_MS = 10_000L
        private const val CONNECT_TIMEOUT_MS = 15_000
        private const val READ_TIMEOUT_MS = 30_000
    }
}
