package com.dooz.shield.security

import com.dooz.shield.common.ExternalBehaviorStatus
import com.dooz.shield.common.ExternalSandboxAnalysis
import com.dooz.shield.common.ScanDetail
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ExternalSandboxClientTest {
    private val client = VirusTotalSandboxClient()

    @Test
    fun analysisParserReturnsConcreteEngineFacts() {
        val result = client.parseAnalysis(
            """
            {
              "data": {
                "id": "analysis-1",
                "attributes": {
                  "status": "completed",
                  "stats": {
                    "malicious": 2,
                    "suspicious": 1,
                    "harmless": 3,
                    "undetected": 4,
                    "timeout": 1
                  },
                  "results": {
                    "EngineA": {"category": "malicious", "result": "Trojan.Example"},
                    "EngineB": {"category": "harmless", "result": "clean"}
                  }
                }
              }
            }
            """.trimIndent(),
        )

        assertEquals(2, result.maliciousEngines)
        assertEquals(1, result.suspiciousEngines)
        assertEquals(3, result.harmlessEngines)
        assertEquals(4, result.undetectedEngines)
        assertEquals(11, result.totalEngines)
        assertEquals("completed", result.status)
        assertEquals(2, result.findings.size)
        assertTrue(result.findings.any { it.label == "EngineA" && it.value.contains("Trojan.Example") })
        assertTrue(result.reportUrl.orEmpty().contains("analysis-1"))
    }

    @Test
    fun fileReportFallbackFieldsAreParsed() {
        val result = client.parseAnalysis(
            """
            {
              "data": {
                "id": "0123456789abcdef",
                "attributes": {
                  "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 2},
                  "last_analysis_results": {
                    "EngineC": {"category": "undetected", "result": null}
                  }
                }
              }
            }
            """.trimIndent(),
        )

        assertEquals(0, result.maliciousEngines)
        assertEquals(0, result.suspiciousEngines)
        assertEquals(2, result.harmlessEngines)
        assertEquals(1, result.findings.size)
        assertEquals("undetected", result.findings.single().value)
    }

    @Test
    fun behaviorParserKeepsAndroidObservationsAndRequestedPermissionsSeparate() {
        val result = client.parseBehaviorSummary(
            """
            {
              "data": {
                "attributes": {
                  "command_executions": ["sh -c id"],
                  "files_written": ["/data/local/tmp/example"],
                  "activities_started": ["com.example/.MainActivity"],
                  "permissions_requested": [
                    "android.permission.CAMERA",
                    "android.permission.ACCESS_FINE_LOCATION"
                  ],
                  "sigma_analysis_results": [
                    {"rule_title": "Suspicious command", "rule_level": "high"}
                  ]
                }
              }
            }
            """.trimIndent(),
        )

        assertEquals(ExternalBehaviorStatus.AVAILABLE, result.behaviorStatus)
        assertTrue(result.behavior.any { it.label == "commands" && it.value == "sh -c id" })
        assertTrue(result.behavior.any { it.label == "files_written" })
        assertEquals(
            listOf(
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.CAMERA",
            ),
            result.requestedPermissions,
        )
        assertTrue(result.suspiciousBehavior.any { it.value.contains("Suspicious command") })
    }

    @Test
    fun emptyBehaviorSummaryIsNotReportedAsUnavailableOrSafe() {
        val result = client.parseBehaviorSummary("""{"data":{"attributes":{}}}""")

        assertEquals(ExternalBehaviorStatus.AVAILABLE, result.behaviorStatus)
        assertTrue(result.behavior.isEmpty())
        assertTrue(result.requestedPermissions.isEmpty())
        assertTrue(result.suspiciousBehavior.isEmpty())
    }

    @Test
    fun malformedProviderResponseHasAStableErrorCode() {
        val error = runCatching { client.parseAnalysis("{") }.exceptionOrNull()

        assertTrue(error is ExternalSandboxException)
        assertEquals("EXTERNAL_RESPONSE_INVALID", (error as ExternalSandboxException).code)
    }

    @Test
    fun consentIsRequiredBeforeAnyClientNetworkCall() {
        val localClient = VirusTotalSandboxClient("http://127.0.0.1:1")
        val error = runCatching {
            runBlocking {
                localClient.scanLink("https://example.com", "test-key", false)
            }
        }.exceptionOrNull()

        assertTrue(error is ExternalSandboxException)
        assertEquals(
            "EXTERNAL_UPLOAD_CONSENT_REQUIRED",
            (error as ExternalSandboxException).code,
        )
    }

    @Test
    fun explicitSandboxMaliciousVerdictIsNotDowngraded() {
        val analysis = ExternalSandboxAnalysis(
            provider = "VirusTotal",
            analysisId = "analysis-1",
            status = "completed",
            suspiciousBehavior = listOf(
                ScanDetail("sandbox_verdict", "Example sandbox: malicious"),
            ),
        )

        assertTrue(ExternalAnalysisPolicy.hasMaliciousDetection(analysis))
        assertTrue(ExternalAnalysisPolicy.hasSuspiciousDetection(analysis))
    }

    @Test
    fun policyRequiresBothConsentAndKey() {
        assertEquals(
            "EXTERNAL_UPLOAD_CONSENT_REQUIRED",
            ExternalScanPolicy.validationError("", false),
        )
        assertEquals(
            "EXTERNAL_API_KEY_REQUIRED",
            ExternalScanPolicy.validationError(" ", true),
        )
        assertEquals(null, ExternalScanPolicy.validationError("key", true))
    }
}
