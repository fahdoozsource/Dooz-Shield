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
    val ar: String = "",
    val en: String = "",
    val weight: Int = 0,
)

data class ShieldBrainRecommendation(
    val ar: String,
    val en: String,
)

data class ShieldBrainAttackType(
    val id: String,
    val ar: String = "",
    val en: String = "",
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
    val score: Int = 0,
    val attackTypes: List<ShieldBrainAttackType> = emptyList(),
    val sampled: Boolean = false,
    val partial: Boolean = false,
    val agentThreatAr: String = "",
    val agentThreatEn: String = "",
    val raw: JSONObject? = null,
)

data class ShieldBrainThreat(
    val id: String,
    val source: String,
    val sourceUrl: String,
    val type: String,
    val severity: String,
    val title: String,
    val what: String = "",
    val defense: String = "",
    val titleAr: String = "",
    val titleEn: String = "",
    val whatAr: String = "",
    val whatEn: String = "",
    val defenseAr: String = "",
    val defenseEn: String = "",
)

data class ShieldBrainStatus(
    val guardianEnabled: Boolean,
    val lastResearchAt: String?,
    val rulesCount: Int,
    val threatsCount: Int,
    val liveProbe: String,
)

data class ShieldAppVersion(
    val version: String,
    val publishedAt: String,
    val apkUrl: String,
    val notes: String = "",
)

data class ShieldVersionInfo(
    val brainVersion: String,
    val brainUpdatedAt: String,
    val brainNotesAr: List<String>,
    val brainNotesEn: List<String>,
    val app: ShieldAppVersion?,
)

class ShieldBrainException(
    val code: String,
    detail: String = code,
    val statusCode: Int? = null,
) : Exception(detail)

/** A bounded, locally extracted APK snapshot. It never contains the full APK. */
data class ApkScanPart(
    val name: String,
    val data: ByteArray,
    val truncated: Boolean = false,
)

data class ApkScanParts(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
    val entries: List<String>,
    val entryCount: Int,
    val hasLib: Boolean = false,
    val manifest: ByteArray? = null,
    val dex: List<ApkScanPart> = emptyList(),
    val certs: List<ApkScanPart> = emptyList(),
    val partial: Boolean = true,
    val manifestTruncated: Boolean = false,
    val entriesTruncated: Boolean = false,
) {
    fun toJson(): JSONObject {
        require(sizeBytes >= 0) { "APK size must be non-negative" }
        require(entryCount >= 0) { "APK entry count must be non-negative" }
        require(sha256.matches(Regex("[a-fA-F0-9]{64}"))) { "APK SHA-256 is required" }
        require(dex.size <= MAX_DEX_SAMPLES) { "Too many DEX samples" }
        require(certs.size <= MAX_CERT_SAMPLES) { "Too many certificate samples" }
        val json = JSONObject()
            .put("name", fileName.take(120))
            .put("size", sizeBytes)
            .put("sha256", sha256.lowercase())
            .put("entries", JSONArray(entries.take(MAX_ZIP_ENTRIES).map { it.take(200) }))
            .put("entryCount", entryCount)
            .put("hasLib", hasLib)
            .put("partial", partial)
            .put("manifestTruncated", manifestTruncated)
            .put("entriesTruncated", entriesTruncated)
        manifest?.let {
            require(it.size <= MAX_MANIFEST_BYTES) { "Manifest sample is too large" }
            json.put("manifest", Base64.getEncoder().encodeToString(it))
        }
        json.put("dex", JSONArray(dex.map { part ->
            require(part.data.size <= MAX_DEX_BYTES) { "DEX sample is too large" }
            JSONObject()
                .put("name", part.name.take(60))
                .put("data", Base64.getEncoder().encodeToString(part.data))
                .put("truncated", part.truncated)
        }))
        json.put("certs", JSONArray(certs.map { part ->
            require(part.data.size <= MAX_CERT_BYTES) { "Certificate sample is too large" }
            JSONObject()
                .put("name", part.name.take(80))
                .put("data", Base64.getEncoder().encodeToString(part.data))
                .put("truncated", part.truncated)
        }))
        return json
    }

    companion object {
        const val MAX_ZIP_ENTRIES = 1500
        const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024
        const val MAX_DEX_SAMPLES = 2
        const val MAX_DEX_BYTES = 1536 * 1024
        const val MAX_CERT_SAMPLES = 2
        const val MAX_CERT_BYTES = 128 * 1024
    }
}

/**
 * Android client for the Dooz Shield brain. Both the original uppercase result
 * contract and the production lowercase/evidence contract are accepted.
 * App keys are request-scoped, memory-only values and are never logged.
 */
interface ShieldVersionClient {
    suspend fun fetchVersion(baseUrl: String, appKey: String?): ShieldVersionInfo
}

interface ShieldBrainClient : ShieldVersionClient {
    suspend fun scanLink(
        url: String,
        probe: Boolean,
        appKey: String?,
        consent: Boolean = false,
    ): ShieldBrainResult

    suspend fun scanFile(
        b64: String,
        name: String,
        appKey: String? = null,
    ): ShieldBrainResult

    suspend fun scanApk(
        parts: ApkScanParts,
        appKey: String? = null,
    ): ShieldBrainResult

    suspend fun fetchThreats(): List<ShieldBrainThreat>
    suspend fun fetchStatus(): ShieldBrainStatus

    // Explicit-base-URL forms keep the existing integration source-compatible.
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

    suspend fun scanApk(
        parts: ApkScanParts,
        baseUrl: String,
        appKey: String?,
    ): ShieldBrainResult

    suspend fun fetchThreats(baseUrl: String, appKey: String?): List<ShieldBrainThreat>
    suspend fun fetchStatus(baseUrl: String, appKey: String?): ShieldBrainStatus
}

@Singleton
class DoozShieldBrainClient @Inject constructor() : ShieldBrainClient {
    private var baseUrl: String = DEFAULT_BASE_URL

    internal constructor(baseUrl: String) : this() {
        this.baseUrl = baseUrl.trim().trimEnd('/')
    }

    override suspend fun scanLink(
        url: String,
        probe: Boolean,
        appKey: String?,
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
        b64: String,
        name: String,
        appKey: String?,
    ): ShieldBrainResult {
        validateBase64(b64)
        return post(
            baseUrl,
            "/api/shield/scan-file",
            JSONObject().put("name", name.take(120)).put("content", b64),
            appKey,
        )
    }

    override suspend fun scanFile(
        baseUrl: String,
        bytes: ByteArray,
        fileName: String,
        appKey: String?,
    ): ShieldBrainResult {
        if (bytes.isEmpty() || bytes.size.toLong() > MAX_FILE_BYTES) {
            throw ShieldBrainException("BRAIN_FILE_SIZE_INVALID")
        }
        return post(
            baseUrl,
            "/api/shield/scan-file",
            JSONObject()
                .put("name", fileName.take(120))
                .put("content", Base64.getEncoder().encodeToString(bytes)),
            appKey,
        )
    }

    override suspend fun scanApk(
        parts: ApkScanParts,
        appKey: String?,
    ): ShieldBrainResult = scanApk(parts, baseUrl, appKey)

    override suspend fun scanApk(
        parts: ApkScanParts,
        baseUrl: String,
        appKey: String?,
    ): ShieldBrainResult {
        val body = parts.toJson().toString()
        if (body.toByteArray(StandardCharsets.UTF_8).size.toLong() > MAX_JSON_BYTES) {
            throw ShieldBrainException("BRAIN_PAYLOAD_TOO_LARGE")
        }
        // Only bounded parts are sent. There is deliberately no full-file field.
        return post(baseUrl, "/api/shield/scan-apk", JSONObject(body), appKey)
    }

    override suspend fun fetchThreats(): List<ShieldBrainThreat> = fetchThreats(baseUrl, null)

    override suspend fun fetchThreats(
        baseUrl: String,
        appKey: String?,
    ): List<ShieldBrainThreat> = withContext(Dispatchers.IO) {
        val json = call(baseUrl, "GET", "/api/shield/threats", null, appKey)
        val items = json.optJSONArray("items") ?: JSONArray()
        (0 until items.length()).mapNotNull { index -> parseThreat(items.optJSONObject(index)) }
    }

    override suspend fun fetchStatus(): ShieldBrainStatus = fetchStatus(baseUrl, null)

    override suspend fun fetchStatus(
        baseUrl: String,
        appKey: String?,
    ): ShieldBrainStatus = withContext(Dispatchers.IO) {
        val json = call(baseUrl, "GET", "/api/shield/status", null, appKey)
        parseStatus(json) ?: throw ShieldBrainException("BRAIN_RESPONSE_INVALID")
    }

    override suspend fun fetchVersion(
        baseUrl: String,
        appKey: String?,
    ): ShieldVersionInfo = withContext(Dispatchers.IO) {
        val json = call(baseUrl, "GET", "/api/version", null, appKey)
        parseVersion(json) ?: throw ShieldBrainException("BRAIN_RESPONSE_INVALID")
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
            connection.setRequestProperty("User-Agent", "DoozShield-App/2.0")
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
                    ?: if (status == 429) "RATE_LIMITED" else "BRAIN_HTTP_ERROR"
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

    private fun validateBase64(value: String) {
        val maxEncoded = ((MAX_FILE_BYTES + 2) / 3) * 4
        if (value.length > maxEncoded) throw ShieldBrainException("BRAIN_FILE_SIZE_INVALID")
        try {
            val bytes = Base64.getDecoder().decode(value)
            if (bytes.isEmpty() || bytes.size.toLong() > MAX_FILE_BYTES ||
                Base64.getEncoder().encodeToString(bytes) != value
            ) {
                throw ShieldBrainException("BRAIN_FILE_SIZE_INVALID")
            }
        } catch (error: ShieldBrainException) {
            throw error
        } catch (_: Exception) {
            throw ShieldBrainException("BRAIN_FILE_ENCODING_INVALID")
        }
    }

    companion object {
        const val DEFAULT_BASE_URL = "https://doozfixphone.fahdooz.workers.dev"
        const val MAX_FILE_BYTES = 5 * 1024 * 1024
        const val MAX_JSON_BYTES = 8 * 1024 * 1024
        const val MAX_RESPONSE_BYTES = 1024 * 1024

        fun parseResult(json: JSONObject?): ShieldBrainResult? {
            if (json == null) return null
            val rawVerdict = json.optString("verdict", "").lowercase()
            val verdict = when (rawVerdict) {
                "clean" -> "CLEAN"
                "suspicious" -> "SUSPICIOUS"
                "dangerous", "malicious" -> "MALICIOUS"
                "deferred" -> "DEFERRED"
                "error" -> "ERROR"
                else -> return null
            }
            val kind = json.optString("kind", "").lowercase()
            if (kind !in setOf("url", "file")) return null
            val findingsJson = json.optJSONArray("findings") ?: json.optJSONArray("evidence") ?: JSONArray()
            val findings = (0 until findingsJson.length()).mapNotNull { index ->
                val item = findingsJson.optJSONObject(index) ?: return@mapNotNull null
                ShieldBrainFinding(
                    key = item.optString("key").take(100),
                    verdict = item.optString("verdict").uppercase().ifBlank {
                        when {
                            item.optInt("weight", 0) >= 50 -> "MALICIOUS"
                            item.optInt("weight", 0) > 0 -> "SUSPICIOUS"
                            else -> "INFO"
                        }
                    }.take(20),
                    detail = item.optString("detail").take(500),
                    source = item.optString("source").ifBlank { "shield-brain" }.take(100),
                    ar = item.optString("ar").take(1000),
                    en = item.optString("en").take(1000),
                    weight = item.optInt("weight", 0),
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
            val attacksJson = json.optJSONArray("attack_types") ?: JSONArray()
            val attacks = (0 until attacksJson.length()).mapNotNull { index ->
                val item = attacksJson.optJSONObject(index) ?: return@mapNotNull null
                ShieldBrainAttackType(
                    id = item.optString("id").take(80),
                    ar = item.optString("ar").take(500),
                    en = item.optString("en").take(500),
                )
            }
            val meta = json.optJSONObject("meta")?.let { JSONObject(it.toString()) }
            val sha256 = json.optString("sha256").ifBlank { meta?.optString("sha256").orEmpty() }
                .takeIf { it.matches(Regex("[a-fA-F0-9]{64}")) }
            val size = if (json.has("size") && !json.isNull("size")) {
                json.optLong("size")
            } else {
                meta?.let { if (it.has("size")) it.optLong("size") else null }
            }
            val agent = json.optJSONObject("agent_text")
            val sampled = meta?.optBoolean("sampled", false) == true
            val score = json.optInt("score", 0)
            val severity = json.optString("severity").uppercase().ifBlank {
                when {
                    score >= 80 -> "CRITICAL"
                    score >= 50 -> "HIGH"
                    score >= 20 -> "MEDIUM"
                    else -> "INFO"
                }
            }
            return ShieldBrainResult(
                reportId = json.optString("reportId").ifBlank { json.optString("id") }.take(100),
                subject = json.optString("subject").take(400),
                kind = kind,
                verdict = verdict,
                severity = severity.take(20),
                findings = findings,
                recommendations = recommendations,
                meta = meta,
                sha256 = sha256,
                size = size,
                score = score,
                attackTypes = attacks,
                sampled = sampled,
                partial = meta?.optBoolean("partial", false) == true || sampled,
                agentThreatAr = agent?.optString("threat_ar").orEmpty().take(1000),
                agentThreatEn = agent?.optString("threat_en").orEmpty().take(1000),
                raw = json,
            )
        }

        fun parseThreat(json: JSONObject?): ShieldBrainThreat? {
            if (json == null) return null
            val title = json.optString("title").ifBlank { json.optString("id") }
            if (title.isBlank()) return null
            return ShieldBrainThreat(
                id = json.optString("id").ifBlank { title }.take(160),
                source = json.optString("source").take(80),
                sourceUrl = json.optString("sourceUrl").take(300),
                type = json.optString("type").take(60),
                severity = json.optString("severity").uppercase().take(20),
                title = title.take(240),
                what = json.optString("what").take(1000),
                defense = json.optString("defense").take(1000),
                titleAr = json.optString("title_ar").take(240),
                titleEn = json.optString("title_en").take(240),
                whatAr = json.optString("what_ar").take(1000),
                whatEn = json.optString("what_en").take(1000),
                defenseAr = json.optString("defense_ar").take(1000),
                defenseEn = json.optString("defense_en").take(1000),
            )
        }

        fun parseStatus(json: JSONObject?): ShieldBrainStatus? {
            if (json == null) return null
            val guardian = when {
                json.opt("guardian") is Boolean -> json.optBoolean("guardian")
                json.optJSONObject("guardian")?.has("enabled") == true ->
                    json.optJSONObject("guardian")?.optBoolean("enabled") == true
                else -> return null
            }
            val rulesCount = json.optInt("rulesCount", -1)
            val threatsCount = json.optInt("threatsCount", -1)
            if (rulesCount < 0 || threatsCount < 0) return null
            val research = json.opt("lastResearchAt")
            return ShieldBrainStatus(
                guardianEnabled = guardian,
                lastResearchAt = when (research) {
                    is Number -> research.toLong().toString()
                    is String -> research.takeIf { it.isNotBlank() && it != "null" }
                    else -> null
                },
                rulesCount = rulesCount,
                threatsCount = threatsCount,
                liveProbe = json.optString("liveProbe").ifBlank { "disabled" },
            )
        }

        fun parseVersion(json: JSONObject?): ShieldVersionInfo? {
            if (json == null) return null
            val brain = json.optJSONObject("brain") ?: return null
            val appJson = json.optJSONObject("app")
            val app = appJson?.let {
                val apkUrl = it.optString("apkUrl")
                if (apkUrl.isBlank()) null else ShieldAppVersion(
                    version = it.optString("version").ifBlank { "غير متاح" },
                    publishedAt = it.optString("publishedAt").ifBlank { "غير متاح" },
                    apkUrl = apkUrl,
                    notes = it.optString("notes").take(2000),
                )
            }
            return ShieldVersionInfo(
                brainVersion = brain.optString("version").ifBlank { "غير متاح" },
                brainUpdatedAt = brain.optString("updated_at").ifBlank { "غير متاح" },
                brainNotesAr = stringList(brain.optJSONArray("notes_ar")),
                brainNotesEn = stringList(brain.optJSONArray("notes_en")),
                app = app,
            )
        }

        private fun stringList(array: JSONArray?): List<String> =
            (0 until (array?.length() ?: 0)).mapNotNull { index ->
                array?.optString(index)?.takeIf { it.isNotBlank() }?.take(1000)
            }
    }
}

fun ShieldBrainResult.toAppVerdict(): Verdict = when (verdict.lowercase()) {
    "malicious", "dangerous" -> Verdict.MALICIOUS
    "suspicious" -> Verdict.SUSPICIOUS
    "error" -> Verdict.ERROR
    "clean" -> Verdict.CLEAN
    else -> Verdict.DEFERRED
}

fun ShieldBrainResult.toAppSeverity(): Severity = when (severity.uppercase()) {
    "CRITICAL" -> Severity.CRITICAL
    "HIGH" -> Severity.HIGH
    "MEDIUM" -> Severity.MEDIUM
    "LOW" -> Severity.LOW
    else -> Severity.INFO
}

fun ShieldBrainThreat.toAppSeverity(): Severity = when (severity.uppercase()) {
    "CRITICAL" -> Severity.CRITICAL
    "HIGH" -> Severity.HIGH
    "MEDIUM" -> Severity.MEDIUM
    "LOW" -> Severity.LOW
    else -> Severity.INFO
}
