package com.dooz.shield.security

import com.dooz.shield.common.ExternalSandboxAnalysis

/** Conservative classification of explicit provider findings, not a local safety score. */
object ExternalAnalysisPolicy {
    fun hasMaliciousDetection(analysis: ExternalSandboxAnalysis): Boolean =
        (analysis.maliciousEngines ?: 0) > 0 ||
            analysis.findings.any { it.value.substringBefore(':') == "malicious" } ||
            analysis.suspiciousBehavior.any { finding ->
                when (finding.label) {
                    "sandbox_verdict" -> finding.value.contains(": malicious", ignoreCase = true)
                    "url_category" -> finding.value.contains("phish", ignoreCase = true) ||
                        finding.value.contains("malware", ignoreCase = true)
                    else -> false
                }
            }

    fun hasSuspiciousEngineDetection(analysis: ExternalSandboxAnalysis): Boolean =
        (analysis.suspiciousEngines ?: 0) > 0 ||
            analysis.findings.any { it.value.substringBefore(':') == "suspicious" }

    fun hasSuspiciousDetection(analysis: ExternalSandboxAnalysis): Boolean =
        hasSuspiciousEngineDetection(analysis) || analysis.suspiciousBehavior.isNotEmpty()
}
