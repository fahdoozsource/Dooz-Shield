package com.dooz.shield.security

import com.dooz.shield.common.Severity
import com.dooz.shield.common.Verdict
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicReference

class ShieldBrainClientTest {
    @Test
    fun parsesServerResultAndMapsVerdictWithoutSafetyScore() {
        val json = JSONObject(
            """
            {
              "reportId":"report-1",
              "subject":"https://example.com/",
              "kind":"url",
              "verdict":"SUSPICIOUS",
              "severity":"HIGH",
              "findings":[{"key":"UNENCRYPTED_HTTP","verdict":"SUSPICIOUS","detail":"HTTP","source":"local"}],
              "recommendations":[{"ar":"تحقق","en":"Verify"}],
              "meta":{"scope":"server-local-heuristic","network":{"status":"not_requested"}},
              "sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "size":42
            }
            """.trimIndent(),
        )

        val result = DoozShieldBrainClient.parseResult(json)!!
        assertEquals("report-1", result.reportId)
        assertEquals(1, result.findings.size)
        assertEquals("UNENCRYPTED_HTTP", result.findings.single().key)
        assertEquals("server-local-heuristic", result.meta?.optString("scope"))
        assertEquals(42L, result.size ?: -1L)
        assertEquals(Verdict.SUSPICIOUS, result.toAppVerdict())
        assertEquals(Severity.HIGH, result.toAppSeverity())
        assertEquals(Verdict.DEFERRED, result.copy(verdict = "DEFERRED").toAppVerdict())
    }

    @Test
    fun rejectsUnknownVerdictAndParsesStatusAndThreats() {
        assertNull(DoozShieldBrainClient.parseResult(JSONObject("{\"verdict\":\"CLEAN\"}")))
        assertNull(DoozShieldBrainClient.parseStatus(JSONObject("{}")))
        val status = DoozShieldBrainClient.parseStatus(
            JSONObject("{\"guardian\":{\"enabled\":true},\"lastResearchAt\":\"2026-01-01T00:00:00Z\",\"rulesCount\":4,\"threatsCount\":8,\"liveProbe\":\"disabled\"}"),
        )!!
        assertTrue(status.guardianEnabled)
        assertEquals(4, status.rulesCount)
        assertEquals("disabled", status.liveProbe)
        val threat = DoozShieldBrainClient.parseThreat(
            JSONObject("{\"id\":\"t1\",\"title\":\"Test\",\"source\":\"feed\",\"severity\":\"high\"}"),
        )!!
        assertEquals(Severity.HIGH, threat.toAppSeverity())
    }

    @Test
    fun loopbackSendsAppKeyOnlyInHeaderAndParsesStatus() {
        val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        val failure = AtomicReference<Throwable?>()
        val receivedKey = AtomicReference<String?>()
        val worker = Thread {
            try {
                server.accept().use { socket ->
                    val input = socket.getInputStream()
                    while (true) {
                        val line = readLine(input) ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("x-app-key:")) {
                            receivedKey.set(line.substringAfter(':').trim())
                        }
                    }
                    val body = JSONObject(
                        "{\"guardian\":{\"enabled\":true},\"rulesCount\":2,\"threatsCount\":3,\"liveProbe\":\"disabled\"}",
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    val output = socket.getOutputStream()
                    output.write(
                        (
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" +
                                "Content-Length: ${body.size}\r\nConnection: close\r\n\r\n"
                            ).toByteArray(StandardCharsets.US_ASCII),
                    )
                    output.write(body)
                    output.flush()
                }
            } catch (error: Throwable) {
                failure.set(error)
            }
        }
        worker.start()
        try {
            val status = runBlocking {
                DoozShieldBrainClient().fetchStatus(
                    "http://127.0.0.1:${server.localPort}",
                    "secret-key",
                )
            }
            worker.join(5_000)
            assertEquals(null, failure.get())
            assertEquals("secret-key", receivedKey.get())
            assertEquals(2, status.rulesCount)
            assertEquals(3, status.threatsCount)
        } finally {
            server.close()
            worker.join(5_000)
        }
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
}
