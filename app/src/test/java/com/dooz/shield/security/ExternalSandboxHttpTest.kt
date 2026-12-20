package com.dooz.shield.security

import com.dooz.shield.common.ExternalBehaviorStatus
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Collections

class ExternalSandboxHttpTest {
    @Test
    fun linkFlowSubmitsPollsAndReturnsProviderObservations() {
        val server = FakeVirusTotalServer(3) { request ->
            when {
                request.method == "POST" && request.path == "/urls" ->
                    """{"data":{"id":"analysis-1","type":"analysis"}}"""
                request.method == "GET" && request.path == "/analyses/analysis-1" ->
                    """
                    {"data":{"id":"analysis-1","attributes":{
                      "status":"completed",
                      "stats":{"malicious":1,"suspicious":0,"harmless":2,"undetected":1},
                      "results":{"EngineX":{"category":"malicious","result":"Phishing"}}
                    }}}
                    """.trimIndent()
                request.method == "GET" && request.path.startsWith("/urls/") ->
                    """
                    {"data":{"id":"url-id","attributes":{
                      "last_analysis_stats":{"malicious":1,"suspicious":0,"harmless":2,"undetected":1},
                      "last_final_url":"https://example.com/final",
                      "redirection_chain":["https://example.com/start"],
                      "last_http_response_code":200,
                      "last_http_response_content_length":42
                    }}}
                    """.trimIndent()
                else -> error("Unexpected request: ${request.method} ${request.path}")
            }
        }
        try {
            val result = runBlocking {
                VirusTotalSandboxClient(server.baseUrl).scanLink(
                    "https://example.com/start",
                    "test-key",
                    true,
                )
            }
            server.await()

            assertEquals(1, result.maliciousEngines)
            assertEquals(ExternalBehaviorStatus.AVAILABLE, result.behaviorStatus)
            assertTrue(result.behavior.any {
                it.label == "final_url" && it.value == "https://example.com/final"
            })
            assertTrue(result.behavior.any { it.label == "http_status" && it.value == "200" })
            assertEquals(3, server.requests.size)
            assertTrue(server.requests[0].path == "/urls")
            assertTrue(server.requests[1].path == "/analyses/analysis-1")
            assertTrue(server.requests[2].path.startsWith("/urls/"))
            assertTrue(server.requests.all { it.headers["x-apikey"] == "test-key" })
            assertTrue(server.requests.none { it.path.contains("test-key") })
        } finally {
            server.close()
        }
    }

    @Test
    fun apkFlowStreamsMultipartAndParsesBehaviorSummary() {
        val bytes = byteArrayOf(1, 2, 3, 4, 5)
        val hash = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val server = FakeVirusTotalServer(4) { request ->
            when {
                request.method == "POST" && request.path == "/files" ->
                    """{"data":{"id":"analysis-apk","type":"analysis"}}"""
                request.method == "GET" && request.path == "/analyses/analysis-apk" ->
                    """
                    {"data":{"id":"analysis-apk","attributes":{
                      "status":"completed",
                      "stats":{"malicious":0,"suspicious":0,"harmless":1,"undetected":0},
                      "results":{"EngineY":{"category":"harmless","result":"clean"}}
                    }}}
                    """.trimIndent()
                request.method == "GET" && request.path == "/files/$hash" ->
                    """
                    {"data":{"id":"$hash","attributes":{
                      "last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":1},
                      "last_analysis_results":{"EngineY":{"category":"harmless","result":"clean"}}
                    }}}
                    """.trimIndent()
                request.method == "GET" && request.path == "/files/$hash/behaviour_summary" ->
                    """
                    {"data":{"attributes":{
                      "command_executions":["sh -c id"],
                      "permissions_requested":["android.permission.CAMERA"]
                    }}}
                    """.trimIndent()
                else -> error("Unexpected request: ${request.method} ${request.path}")
            }
        }
        try {
            val result = runBlocking {
                VirusTotalSandboxClient(server.baseUrl).scanApk(
                    bytes,
                    "demo.apk",
                    "test-key",
                    true,
                )
            }
            server.await()

            assertEquals(ExternalBehaviorStatus.AVAILABLE, result.behaviorStatus)
            assertEquals(listOf("android.permission.CAMERA"), result.requestedPermissions)
            assertTrue(result.behavior.any { it.label == "commands" })
            assertTrue(result.reportUrl.orEmpty().endsWith(hash))
            assertEquals(4, server.requests.size)
            val upload = server.requests.first { it.method == "POST" }
            assertTrue(upload.body.size > bytes.size)
            assertTrue(String(upload.body, StandardCharsets.ISO_8859_1).contains("demo.apk"))
            assertTrue(server.requests.all { it.headers["x-apikey"] == "test-key" })
        } finally {
            server.close()
        }
    }

    data class RecordedRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val body: ByteArray,
    )

    /** A loopback fixture only; it is not a claim that VirusTotal was contacted. */
    private class FakeVirusTotalServer(
        private val expectedRequests: Int,
        private val handler: (RecordedRequest) -> String,
    ) : AutoCloseable {
        private val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        val baseUrl: String = "http://127.0.0.1:${server.localPort}"
        val requests: MutableList<RecordedRequest> =
            Collections.synchronizedList(mutableListOf())
        @Volatile
        var error: Throwable? = null
            private set
        @Volatile
        private var closed = false
        private val worker = Thread {
            try {
                server.soTimeout = 5_000
                repeat(expectedRequests) {
                    if (closed) return@repeat
                    server.accept().use { socket ->
                        val request = readRequest(socket)
                        requests += request
                        writeResponse(socket, handler(request))
                    }
                }
            } catch (throwable: Throwable) {
                if (!closed) error = throwable
            }
        }

        init {
            worker.start()
        }

        fun await() {
            worker.join(10_000)
            assertFalse("Fake server did not finish", worker.isAlive)
            assertEquals(null, error)
        }

        override fun close() {
            closed = true
            server.close()
            worker.join(5_000)
        }

        private fun readRequest(socket: Socket): RecordedRequest {
            val input = socket.getInputStream()
            val requestLine = readLine(input) ?: error("Missing request line")
            val parts = requestLine.split(" ")
            val headers = mutableMapOf<String, String>()
            while (true) {
                val line = readLine(input) ?: break
                if (line.isEmpty()) break
                val separator = line.indexOf(':')
                if (separator > 0) {
                    headers[line.substring(0, separator).lowercase()] =
                        line.substring(separator + 1).trim()
                }
            }
            if (headers["expect"]?.contains("100-continue", ignoreCase = true) == true) {
                socket.getOutputStream().write(
                    "HTTP/1.1 100 Continue\r\n\r\n".toByteArray(StandardCharsets.US_ASCII),
                )
                socket.getOutputStream().flush()
            }
            val length = headers["content-length"]?.toIntOrNull() ?: 0
            return RecordedRequest(
                method = parts.getOrElse(0) { "" },
                path = parts.getOrElse(1) { "" },
                headers = headers,
                body = readBytes(input, length),
            )
        }

        private fun writeResponse(socket: Socket, json: String) {
            val body = json.toByteArray(StandardCharsets.UTF_8)
            val output = socket.getOutputStream()
            output.write(
                (
                    "HTTP/1.1 200 OK\r\n" +
                        "Content-Type: application/json\r\n" +
                        "Content-Length: ${body.size}\r\n" +
                        "Connection: close\r\n\r\n"
                    ).toByteArray(StandardCharsets.US_ASCII),
            )
            output.write(body)
            output.flush()
        }

        private fun readLine(input: InputStream): String? {
            val output = ByteArrayOutputStream()
            while (true) {
                val value = input.read()
                if (value < 0) return if (output.size() == 0) null else output.toString("US-ASCII")
                if (value == '\n'.code) break
                output.write(value)
            }
            return output.toString("US-ASCII").trimEnd('\r')
        }

        private fun readBytes(input: InputStream, length: Int): ByteArray {
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            var remaining = length
            while (remaining > 0) {
                val count = input.read(buffer, 0, minOf(buffer.size, remaining))
                if (count < 0) break
                output.write(buffer, 0, count)
                remaining -= count
            }
            return output.toByteArray()
        }
    }
}
