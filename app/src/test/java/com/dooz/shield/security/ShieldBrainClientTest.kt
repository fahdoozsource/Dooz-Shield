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

    @Test
    fun loopbackApkScanSendsOnlyPartsAndParsesProductionResponse() {
        val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        val failure = AtomicReference<Throwable?>()
        val requestLine = AtomicReference<String?>()
        val receivedBody = AtomicReference<String?>()
        val worker = Thread {
            try {
                server.accept().use { socket ->
                    val input = socket.getInputStream()
                    requestLine.set(readLine(input))
                    var contentLength = 0
                    while (true) {
                        val line = readLine(input) ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("content-length:")) {
                            contentLength = line.substringAfter(':').trim().toInt()
                        }
                    }
                    val body = ByteArray(contentLength)
                    var offset = 0
                    while (offset < body.size) {
                        val count = input.read(body, offset, body.size - offset)
                        if (count < 0) break
                        offset += count
                    }
                    receivedBody.set(String(body, StandardCharsets.UTF_8))
                    val response = JSONObject(
                        "{\"reportId\":\"apk-1\",\"subject\":\"sample.apk\",\"kind\":\"file\",\"verdict\":\"suspicious\",\"severity\":\"HIGH\",\"findings\":[],\"recommendations\":[],\"meta\":{\"sampled\":true,\"partial\":true}}",
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    val output = socket.getOutputStream()
                    output.write(
                        (
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" +
                                "Content-Length: ${response.size}\r\nConnection: close\r\n\r\n"
                            ).toByteArray(StandardCharsets.US_ASCII),
                    )
                    output.write(response)
                    output.flush()
                }
            } catch (error: Throwable) {
                failure.set(error)
            }
        }
        worker.start()
        try {
            val parts = ApkScanParts(
                fileName = "sample.apk",
                sizeBytes = 20L * 1024L * 1024L,
                sha256 = "a".repeat(64),
                entries = listOf("AndroidManifest.xml", "classes.dex"),
                entryCount = 2,
                manifest = "android.permission.SEND_SMS".toByteArray(),
                dex = listOf(ApkScanPart("classes.dex", "dex sample".toByteArray())),
            )
            val result = runBlocking {
                DoozShieldBrainClient().scanApk(
                    parts = parts,
                    baseUrl = "http://127.0.0.1:${server.localPort}",
                    appKey = "secret-key",
                )
            }
            worker.join(5_000)
            assertEquals(null, failure.get())
            assertEquals("POST /api/shield/scan-apk HTTP/1.1", requestLine.get())
            val json = JSONObject(receivedBody.get())
            assertEquals(1, json.optJSONArray("dex").length())
            assertTrue(json.optString("content").isEmpty())
            assertTrue(json.optString("contentBase64").isEmpty())
            assertTrue(json.optString("apk").isEmpty())
            assertEquals(Verdict.SUSPICIOUS, result.toAppVerdict())
            assertTrue(result.sampled)
            assertTrue(result.partial)
        } finally {
            server.close()
            worker.join(5_000)
        }
    }

    @Test
    fun parsesProductionVerdictEvidenceSamplingAndVersion() {
        val result = DoozShieldBrainClient.parseResult(
            JSONObject(
                """
                {
                  "subject":"large.apk","kind":"file","verdict":"dangerous","score":80,
                  "attack_types":[{"id":"trojan","ar":"تروجان","en":"Trojan"}],
                  "evidence":[{"key":"shell-exec","weight":80,"detail":"exec","ar":"أمر","en":"command"}],
                  "recommendations":[{"ar":"لا تثبّت","en":"Do not install"}],
                  "meta":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sampled":true,"partial":true,"size":9000000},
                  "agent_text":{"threat_ar":"خطر","threat_en":"risk"}
                }
                """.trimIndent(),
            ),
        )!!
        assertEquals("MALICIOUS", result.verdict)
        assertEquals(Verdict.MALICIOUS, result.toAppVerdict())
        assertEquals(Severity.CRITICAL, result.toAppSeverity())
        assertTrue(result.sampled)
        assertTrue(result.partial)
        assertEquals(9_000_000L, result.size ?: -1L)
        assertEquals("trojan", result.attackTypes.single().id)

        val version = DoozShieldBrainClient.parseVersion(
            JSONObject(
                "{\"brain\":{\"version\":\"2.1.0\",\"updated_at\":\"2026-12-21\",\"notes_ar\":[\"تحديث\"],\"notes_en\":[\"Update\"]},\"app\":{\"version\":\"v2.0.0\",\"publishedAt\":\"2026-12-20T00:00:00Z\",\"apkUrl\":\"https://github.com/fahdoozsource/app-fix-phone/releases/download/apk-latest/app-debug.apk\"}}",
            ),
        )!!
        assertEquals("2.1.0", version.brainVersion)
        assertEquals(listOf("Update"), version.brainNotesEn)
        assertEquals("v2.0.0", version.app?.version)
    }

    @Test
    fun apkPartsContainOnlyBoundedSamplesAndNoFullFileField() {
        val parts = ApkScanParts(
            fileName = "large.apk",
            sizeBytes = 20L * 1024L * 1024L,
            sha256 = "a".repeat(64),
            entries = listOf("AndroidManifest.xml", "classes.dex"),
            entryCount = 2,
            manifest = "android.permission.SEND_SMS".toByteArray(),
            dex = listOf(ApkScanPart("classes.dex", "dex".toByteArray())),
            certs = listOf(ApkScanPart("META-INF/CERT.RSA", "cert".toByteArray())),
        )
        val json = parts.toJson()
        assertEquals("large.apk", json.optString("name"))
        assertEquals(1, json.optJSONArray("dex").length())
        assertEquals(1, json.optJSONArray("certs").length())
        assertTrue(json.optString("content").isEmpty())
        assertTrue(json.optString("contentBase64").isEmpty())
        assertTrue(json.optString("apk").isEmpty())
        assertTrue(json.optBoolean("partial"))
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
