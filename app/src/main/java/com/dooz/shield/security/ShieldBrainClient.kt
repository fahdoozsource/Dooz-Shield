package com.dooz.shield.security

import com.dooz.shield.common.Severity
import com.dooz.shield.common.Verdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.Base64
import javax.inject.Inject
import javax.inject.Singleton

data class ShieldBrainFinding(
    val key: String,
    val verdict: String,
    val detail: String,
    val source: String,
)

data class ShieldBrainRecommendation(
    val ar: String,
    val en: String,
)

data class ShieldBrainResult(
    val reportId: String,
    val subject: String,
    val kind: String,
    val verdict: String,
    val severity: String,
    val findings: List<ShieldBrainFinding>,
    val recommendations: List<ShieldBrainRecommendation>,
    val meta: JSONObject?,
    val sha256: String?,
    val size: Long?,
)

data class ShieldBrainThreat(
    val id: String,
    val source: String,
    val sourceUrl: String,
    val type: String,
    val severity: String,
    val title: String,
)

data class ShieldBrainStatus(
    val guardianEnabled: Boolean,
    val lastResearchAt: String?,
    val rulesCount: Int,
    val threatsCount: Int,
    val liveProbe: String,
)

class ShieldBrainException(
    val code: String,
    detail: String = code,
    val statusCode: Int? = null,
) : Exception(detail)

interface ShieldBrainClient {
    suspend fun scanLink(
        baseUrl: String,
        url: String,
        appKey: String?,
        probe: Boolean,
        consent: Boolean,
    ): ShieldBrainResult

    suspend fun scanFile(
        baseUrl: String,
        bytes: ByteArray,
        fileName: String,
        appKey: String?,
    ): ShieldBrainResult

    suspend fun fetchThreats(baseUrl: String, appKey: String?): List<ShieldBrainThreat>
    suspend fun fetchStatus(baseUrl: String, appKey: String?): ShieldBrainStatus
}

/**
 * Android client for the website's Dooz Shield brain. The base URL is supplied by
 * the caller; no user data or credentials are sent to a hard-coded host. App keys
 * are kept only in memory for the current request and are never logged.
 */
@Singleton
class DoozShieldBrainClient @Inject constructor() : ShieldBrainClient {
    override suspend fun scanLink(
        baseUrl: String,
        url: String,
        appKey: String?,
        probe: Boolean,
        consent: Boolean,
    ): ShieldBrainResult = post(
        baseUrl,
        "/api/shield/scan-url",
        JSONObject()
            .put("url", url.trim())
            .put("probe", probe)
            .put("consent", consent),
        appKey,
    )

    override suspend fun scanFile(
        baseUrl: String,
        bytes: ByteArray,
        fileName: String,
        appKey: String?,
    ): ShieldBrainResult {
        if (bytes.isEmpty() || bytes.size.toLong() > MAX_FILE_BYTES) {
            throw ShieldBrainException("BRAIN_FILE_SIZE_INVALID")
        }
        val body = JSONObject()
            .put("name", fileName.take(120))
            .put("contentBase64", Base64.getEncoder().encodeToString(bytes))
        return post(baseUrl, "/api/shield/scan-file", body, appKey)
    }

    override suspend fun fetchThreats(
        baseUrl: String,
        appKey: String?,
    ): List<ShieldBrainThreat> = withContext(Dispatchers.IO) {
        val json = call(baseUrl, "GET", "/api/shield/threats", null, appKey)
        val items = json.optJSONArray("items") ?: JSONArray()
        (0 until items.length()).mapNotNull { index -> parseThreat(items.optJSONObject(index)) }
    }

    override suspend fun fetchStatus(
        baseUrl: String,
        appKey: String?,
    ): ShieldBrainStatus = withContext(Dispatchers.IO) {
        val json = call(baseUrl, "GET", "/api/shield/status", null, appKey)
        parseStatus(json) ?: throw ShieldBrainException("BRAIN_RESPONSE_INVALID")
    }

    private suspend fun post(
        baseUrl: String,
        path: String,
        body: JSONObject,
        appKey: String?,
    ): ShieldBrainResult = withContext(Dispatchers.IO) {
        val json = call(baseUrl, "POST", path, body.toString(), appKey)
        parseResult(json) ?: throw ShieldBrainException("BRAIN_RESPONSE_INVALID")
    }

    private fun call(
        baseUrl: String,
        method: String,
        path: String,
        body: String?,
        appKey: String?,
    ): JSONObject {
        val bodyBytes = body?.toByteArray(StandardCharsets.UTF_8)
        if (bodyBytes != null && bodyBytes.size.toLong() > MAX_JSON_BYTES) {
            throw ShieldBrainException("BRAIN_PAYLOAD_TOO_LARGE")
        }
        val connection = endpoint(baseUrl, path).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = method
            connection.connectTimeout = 15_000
            connection.readTimeout = 60_000
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("User-Agent", "DoozShield-App/1.0")
            if (!appKey.isNullOrBlank()) connection.setRequestProperty("X-App-Key", appKey)
            if (bodyBytes != null) {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                connection.setFixedLengthStreamingMode(bodyBytes.size)
                connection.outputStream.use { it.write(bodyBytes) }
            }
            val status = connection.responseCode
            val text = readBounded(
                if (status in 200..299) connection.inputStream else connection.errorStream,
            )
            if (status !in 200..299) {
                val code = runCatching { JSONObject(text).optString("code") }.getOrNull()
                    ?.takeIf { it.matches(Regex("[A-Z0-9_]{3,60}")) }
                    ?: "BRAIN_HTTP_ERROR"
                throw ShieldBrainException(code, code, status)
            }
            return try {
                JSONObject(text)
            } catch (_: Exception) {
                throw ShieldBrainException("BRAIN_RESPONSE_INVALID")
            }
        } catch (error: ShieldBrainException) {
            throw error
        } catch (error: CancellationException) {
            throw error
        } catch (_: SocketTimeoutException) {
            throw ShieldBrainException("BRAIN_TIMEOUT")
        } catch (_: Exception) {
            throw ShieldBrainException("BRAIN_NETWORK_ERROR")
        } finally {
            connection.disconnect()
        }
    }

    private fun endpoint(baseUrl: String, path: String): URL {
        val base = baseUrl.trim().trimEnd('/')
        if (base.isBlank()) throw ShieldBrainException("BRAIN_BASE_URL_INVALID")
        val url = try {
            URL("$base$path")
        } catch (_: Exception) {
            throw ShieldBrainException("BRAIN_BASE_URL_INVALID")
        }
        val host = url.host.removeSurrounding("[", "]")
        val loopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
        if (url.protocol != "https" && !(url.protocol == "http" && loopback)) {
            throw ShieldBrainException("BRAIN_BASE_URL_INVALID")
        }
        return url
    }

    private fun readBounded(stream: InputStream?): String {
        if (stream == null) return ""
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        stream.use { input ->
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (output.size() + count > MAX_RESPONSE_BYTES) {
                    throw ShieldBrainException("BRAIN_RESPONSE_TOO_LARGE")
                }
                output.write(buffer, 0, count)
            }
        }
        return output.toString(StandardCharsets.UTF_8.name())
    }

    companion object {
        const val MAX_FILE_BYTES = 5 * 1024 * 1024
        const val MAX_JSON_BYTES = 8 * 1024 * 1024
        const val MAX_RESPONSE_BYTES = 1024 * 1024

        fun parseResult(json: JSONObject?): ShieldBrainResult? {
            if (json == null) return null
            val verdict = json.optString("verdict", "").uppercase()
            if (verdict !in setOf("DEFERRED", "SUSPICIOUS", "MALICIOUS", "ERROR")) return null
            val kind = json.optString("kind", "").lowercase()
            if (kind !in setOf("url", "file")) return null
            val findingsJson = json.optJSONArray("findings") ?: json.optJSONArray("evidence") ?: JSONArray()
            val findings = (0 until findingsJson.length()).mapNotNull { index ->
                val item = findingsJson.optJSONObject(index) ?: return@mapNotNull null
                ShieldBrainFinding(
                    key = item.optString("key").take(100),
                    verdict = item.optString("verdict").uppercase().take(20),
                    detail = item.optString("detail").take(500),
                    source = item.optString("source").take(100),
                )
            }
            val recommendationsJson = json.optJSONArray("recommendations") ?: JSONArray()
            val recommendations = (0 until recommendationsJson.length()).mapNotNull { index ->
                val item = recommendationsJson.optJSONObject(index) ?: return@mapNotNull null
                ShieldBrainRecommendation(
                    ar = item.optString("ar").take(1000),
                    en = item.optString("en").take(1000),
                )
            }
            val meta = json.optJSONObject("meta")?.let { JSONObject(it.toString()) }
            val sha256 = json.optString("sha256").ifBlank { meta?.optString("sha256").orEmpty() }
                .takeIf { it.matches(Regex("[a-fA-F0-9]{64}")) }
            val size = if (json.has("size") && !json.isNull("size")) json.optLong("size") else null
            return ShieldBrainResult(
                reportId = json.optString("reportId").take(100),
                subject = json.optString("subject").take(400),
                kind = kind,
                verdict = verdict,
                severity = json.optString("severity").uppercase().take(20),
                findings = findings,
                recommendations = recommendations,
                meta = meta,
                sha256 = sha256,
                size = size,
            )
        }

        fun parseThreat(json: JSONObject?): ShieldBrainThreat? {
            if (json == null) return null
            val title = json.optString("title").ifBlank { json.optString("id") }
            if (title.isBlank()) return null
            return ShieldBrainThreat(
                id = json.optString("id").take(160),
                source = json.optString("source").take(80),
                sourceUrl = json.optString("sourceUrl").take(300),
                type = json.optString("type").take(60),
                severity = json.optString("severity").uppercase().take(20),
                title = title.take(240),
            )
        }

        fun parseStatus(json: JSONObject?): ShieldBrainStatus? {
            if (json == null) return null
            val guardian = json.optJSONObject("guardian") ?: return null
            if (!guardian.has("enabled")) return null
            val rulesCount = json.optInt("rulesCount", -1)
            val threatsCount = json.optInt("threatsCount", -1)
            if (rulesCount < 0 || threatsCount < 0) return null
            return ShieldBrainStatus(
                guardianEnabled = guardian.optBoolean("enabled"),
                lastResearchAt = json.optString("lastResearchAt")
                    .takeIf { it.isNotBlank() && it != "null" },
                rulesCount = rulesCount,
                threatsCount = threatsCount,
                liveProbe = json.optString("liveProbe").ifBlank { "disabled" },
            )
        }
    }
}

fun ShieldBrainResult.toAppVerdict(): Verdict = when (verdict) {
    "MALICIOUS" -> Verdict.MALICIOUS
    "SUSPICIOUS" -> Verdict.SUSPICIOUS
    "ERROR" -> Verdict.ERROR
    else -> Verdict.DEFERRED
}

fun ShieldBrainResult.toAppSeverity(): Severity = when (severity) {
    "CRITICAL" -> Severity.CRITICAL
    "HIGH" -> Severity.HIGH
    "MEDIUM" -> Severity.MEDIUM
    "LOW" -> Severity.LOW
    else -> Severity.INFO
}

fun ShieldBrainThreat.toAppSeverity(): Severity = when (severity) {
    "CRITICAL" -> Severity.CRITICAL
    "HIGH" -> Severity.HIGH
    "MEDIUM" -> Severity.MEDIUM
    "LOW" -> Severity.LOW
    else -> Severity.INFO
}
