package com.dooz.shield.security

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import javax.inject.Inject
import javax.inject.Singleton
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException

data class LinkNetworkInspection(
    val attempted: Boolean = false,
    val finalUrl: String? = null,
    val statusCode: Int? = null,
    val redirectCount: Int = 0,
    val tlsCipher: String? = null,
    val contentType: String? = null,
    val contentBytesRead: Int = 0,
    val contentTruncated: Boolean = false,
    val indicators: List<String> = emptyList(),
    val error: String? = null,
)

/**
 * Performs a user-consented, bounded HTTP inspection. It never renders a page or runs its scripts.
 * A response is evidence for review, not a reputation verdict or a safety guarantee.
 */
@Singleton
class LinkNetworkInspector @Inject constructor() {
    fun inspect(
        value: String,
        maxBytes: Long = DEFAULT_MAX_CONTENT_BYTES,
    ): LinkNetworkInspection {
        var current = parseHttpUri(value) ?: return LinkNetworkInspection(
            error = "LINK_INVALID_URL",
        )
        var redirectCount = 0
        val limit = maxBytes.coerceAtLeast(1L)

        while (true) {
            if (redirectCount > MAX_REDIRECTS) {
                return LinkNetworkInspection(
                    attempted = true,
                    finalUrl = current.toString(),
                    redirectCount = redirectCount,
                    error = "LINK_REDIRECT_LIMIT",
                )
            }
            val connection = try {
                current.toURL().openConnection() as? HttpURLConnection
            } catch (_: Exception) {
                null
            } ?: return LinkNetworkInspection(
                attempted = true,
                finalUrl = current.toString(),
                redirectCount = redirectCount,
                error = "LINK_NETWORK_ERROR",
            )

            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = CONNECT_TIMEOUT_MS
                connection.readTimeout = READ_TIMEOUT_MS
                connection.useCaches = false
                connection.setRequestProperty("Accept", "text/html,application/xhtml+xml,text/plain")
                connection.setRequestProperty("User-Agent", "DoozShield/1.0")

                val status = connection.responseCode
                val location = connection.getHeaderField("Location")
                if (isRedirect(status) && !location.isNullOrBlank()) {
                    val next = runCatching { current.resolve(location) }.getOrNull()
                    if (next == null || parseHttpUri(next.toString()) == null) {
                        return LinkNetworkInspection(
                            attempted = true,
                            finalUrl = current.toString(),
                            statusCode = status,
                            redirectCount = redirectCount,
                            error = "LINK_INVALID_REDIRECT",
                        )
                    }
                    redirectCount += 1
                    current = next
                    continue
                }

                val contentType = connection.contentType
                val response = readResponse(connection, status, limit)
                val text = decodeContent(response.bytes, contentType)
                val indicators = analyzeContent(text).toMutableList()
                if (redirectCount > 0) indicators += "LINK_REDIRECT_CHAIN"
                if (current.scheme.equals("http", ignoreCase = true)) {
                    indicators += "LINK_INSECURE_HTTP"
                }
                if (status >= 400) indicators += "LINK_HTTP_ERROR"
                return LinkNetworkInspection(
                    attempted = true,
                    finalUrl = current.toString(),
                    statusCode = status,
                    redirectCount = redirectCount,
                    tlsCipher = (connection as? HttpsURLConnection)?.cipherSuite,
                    contentType = contentType,
                    contentBytesRead = response.bytes.size,
                    contentTruncated = response.truncated,
                    indicators = indicators.distinct(),
                )
            } catch (error: Exception) {
                return failure(error, current, redirectCount)
            } finally {
                connection.disconnect()
            }
        }
    }

    /** Conservative content indicators require a human review; they are not malware verdicts. */
    fun analyzeContent(content: String): List<String> {
        val lower = content.lowercase()
        val indicators = mutableListOf<String>()
        if ("<script" in lower || "javascript:" in lower || "eval(" in lower) {
            indicators += "LINK_SCRIPT_CONTENT"
        }
        if (CREDENTIAL_PATTERN.containsMatchIn(content)) {
            indicators += "LINK_CREDENTIAL_FIELDS"
        }
        if (".apk" in lower || "application/vnd.android.package-archive" in lower) {
            indicators += "LINK_EXECUTABLE_DOWNLOAD"
        }
        return indicators
    }

    private fun readResponse(
        connection: HttpURLConnection,
        status: Int,
        maxBytes: Long,
    ): ReadResult {
        val stream = if (status >= 400) connection.errorStream else connection.inputStream
        return stream?.use { readLimited(it, maxBytes) } ?: ReadResult()
    }

    private fun readLimited(input: InputStream, maxBytes: Long): ReadResult {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0L
        var truncated = false
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            val remaining = maxBytes - total
            if (remaining <= 0) {
                truncated = true
                break
            }
            val writeCount = minOf(count.toLong(), remaining).toInt()
            output.write(buffer, 0, writeCount)
            total += writeCount
            if (writeCount < count) {
                truncated = true
                break
            }
        }
        return ReadResult(output.toByteArray(), truncated)
    }

    private fun decodeContent(bytes: ByteArray, contentType: String?): String {
        if (bytes.isEmpty()) return ""
        val charsetName = contentType
            ?.split(';')
            ?.map { it.trim() }
            ?.firstOrNull { it.startsWith("charset=", ignoreCase = true) }
            ?.substringAfter('=')
            ?.trim('"', '\'')
        val charset = runCatching {
            if (charsetName.isNullOrBlank()) StandardCharsets.UTF_8 else Charset.forName(charsetName)
        }.getOrDefault(StandardCharsets.UTF_8)
        return String(bytes, charset)
    }

    private fun failure(
        error: Exception,
        current: URI,
        redirectCount: Int,
    ): LinkNetworkInspection {
        val code = when (error) {
            is UnknownHostException -> "LINK_HOST_UNREACHABLE"
            is SSLException -> "LINK_TLS_ERROR"
            is SocketTimeoutException -> "LINK_NETWORK_TIMEOUT"
            else -> "LINK_NETWORK_ERROR"
        }
        return LinkNetworkInspection(
            attempted = true,
            finalUrl = current.toString(),
            redirectCount = redirectCount,
            error = code,
        )
    }

    private fun parseHttpUri(value: String): URI? {
        val uri = runCatching { URI(value.trim()) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase().orEmpty()
        if (scheme !in setOf("http", "https") || uri.host.isNullOrBlank()) return null
        return uri
    }

    private fun isRedirect(status: Int): Boolean = status in setOf(301, 302, 303, 307, 308)

    private data class ReadResult(
        val bytes: ByteArray = ByteArray(0),
        val truncated: Boolean = false,
    )

    companion object {
        const val DEFAULT_MAX_CONTENT_BYTES: Long = 256L * 1024L
        private const val MAX_REDIRECTS = 5
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val READ_TIMEOUT_MS = 15_000
        private val CREDENTIAL_PATTERN = Regex(
            """\b(?:password|otp|one[- ]time password)\b""",
            RegexOption.IGNORE_CASE,
        )
    }
}
