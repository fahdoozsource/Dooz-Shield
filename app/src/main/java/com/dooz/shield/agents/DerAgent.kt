package com.dooz.shield.agents

import com.dooz.shield.common.Agent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.Severity
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import java.net.URI
import javax.inject.Inject
import javax.inject.Singleton

/** Checks URL syntax and an optional local denylist without opening the link. */
@Singleton
class DerAgent @Inject constructor() : Agent {
    private var phishingDomains: Set<String> = emptySet()

    fun setPhishingDomains(domains: Set<String>) {
        phishingDomains = domains.map { it.lowercase() }.toSet()
    }
    override val id: AgentId = AgentId.DER3
    override val handles: Set<EventType> = setOf(EventType.LINK_CLICKED)

    override suspend fun process(event: ShieldEvent): AgentReport {
        val value = event.payload["url"]?.trim().orEmpty()
        val uri = runCatching { URI(value) }.getOrNull()
        val host = uri?.host?.trim()?.lowercase().orEmpty()
        if (uri == null || host.isBlank() || uri.scheme !in setOf("https", "http")) {
            return report(Verdict.SUSPICIOUS, "GUIDE", listOf("INVALID_LINK_SYNTAX"), Severity.MEDIUM)
        }
        val normalizedHost = host.removePrefix("www.").trimEnd('.')
        val blocked = phishingDomains.any { domain ->
            val normalizedDomain = domain.lowercase().removePrefix("www.").trimEnd('.')
            normalizedHost == normalizedDomain || normalizedHost.endsWith(".$normalizedDomain")
        }
        if (blocked) {
            return report(
                Verdict.SUSPICIOUS,
                "WARN",
                listOf("LOCAL_DOMAIN_DENYLIST_MATCH"),
                Severity.HIGH,
                1f,
            )
        }
        return report(
            Verdict.SAFE,
            "NONE",
            listOf("URL_SYNTAX_ONLY"),
            confidence = 0.25f,
        )
    }

    private fun report(
        verdict: Verdict,
        action: String,
        evidence: List<String>,
        severity: Severity = Severity.INFO,
        confidence: Float = 0f,
    ) = AgentReport(
        agentId = id,
        verdict = verdict,
        severity = severity,
        action = action,
        confidence = confidence,
        evidence = evidence,
    )
}
