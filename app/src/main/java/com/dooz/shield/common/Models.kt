package com.dooz.shield.common

enum class AgentId {
    MANAGER,
    KASHEF,
    DER3,
    SAQR,
    PURIFIER,
    BAHETH,
}

enum class EventType {
    BASELINE,
    PACKAGE_CHANGED,
    FILE_SCAN,
    DOWNLOAD_STARTED,
    LINK_CLICKED,
    PERMISSION_ACCESSED,
    DELTA_REFRESH,
    PURIFIER_ESCALATION,
    SCREEN_OFF,
}

enum class LifecycleState {
    SLEEPING,
    WAKING,
    ACTIVE,
    REPORTING,
}

enum class Verdict {
    SAFE,
    SUSPICIOUS,
    MALICIOUS,
    CLEAN,
    REMEDIATED,
    DEFERRED,
    ERROR,
}

enum class Severity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL,
}

enum class PolicyFlag {
    QUARANTINED,
    THROTTLED,
}

data class ShieldEvent(
    val type: EventType,
    val source: String,
    val dedupKey: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val payload: Map<String, String> = emptyMap(),
) {
    init {
        require(dedupKey.isNotBlank()) { "A deduplication key is required" }
    }
}

data class AgentReport(
    val agentId: AgentId,
    val verdict: Verdict = Verdict.SAFE,
    val severity: Severity = Severity.INFO,
    val action: String = "NONE",
    val confidence: Float = 0f,
    val evidence: List<String> = emptyList(),
    val policyFlags: Set<PolicyFlag> = emptySet(),
) {
    init {
        require(confidence in 0f..1f) { "Confidence must be between zero and one" }
    }
}

data class TimelineEntry(
    val id: Long = 0L,
    val eventId: String,
    val eventType: EventType,
    val agentId: AgentId,
    val verdict: Verdict,
    val severity: Severity = Severity.INFO,
    val action: String,
    val durationMs: Long,
    val timestampMs: Long,
    val source: String,
    val evidence: List<String> = emptyList(),
)

data class ManagerDebugState(
    val wakeCount: Int = 0,
    val activeTimeMs: Long = 0L,
    val lastWakeAtMs: Long = 0L,
    val screenOffCount: Int = 0,
)

enum class ScanKind {
    LINK,
    APK,
}

/** A user-facing result. Internal agent names and raw diagnostics stay out of the UI. */
data class ScanDetail(
    val label: String,
    val value: String,
)

enum class ScanSource {
    LOCAL,
    EXTERNAL_PROVIDER,
    EXTERNAL_SANDBOX,
    ADB_EMULATOR,
    SERVER_BRAIN,
}

enum class ExternalBehaviorStatus {
    NOT_APPLICABLE,
    AVAILABLE,
    UNAVAILABLE,
}

/**
 * Facts returned by an external isolated analysis provider. Empty behavior means that the
 * provider returned an empty summary; UNAVAILABLE means that no behavioral conclusion was made.
 */
data class ExternalSandboxAnalysis(
    val provider: String,
    val analysisId: String,
    val status: String,
    val maliciousEngines: Int? = null,
    val suspiciousEngines: Int? = null,
    val harmlessEngines: Int? = null,
    val undetectedEngines: Int? = null,
    val totalEngines: Int? = null,
    val reportUrl: String? = null,
    val findings: List<ScanDetail> = emptyList(),
    val behavior: List<ScanDetail> = emptyList(),
    val behaviorStatus: ExternalBehaviorStatus = ExternalBehaviorStatus.NOT_APPLICABLE,
    val requestedPermissions: List<String> = emptyList(),
    val suspiciousBehavior: List<ScanDetail> = emptyList(),
    /** A stable, localizable note code; never a raw provider response. */
    val providerNote: String? = null,
    val error: String? = null,
)

data class ServerBrainAnalysis(
    val reportId: String,
    val status: String = "completed",
    val findings: List<ScanDetail> = emptyList(),
    val recommendations: List<ScanDetail> = emptyList(),
    val network: ScanDetail? = null,
    val sha256: String? = null,
    val size: Long? = null,
    val scope: String? = null,
    val error: String? = null,
)

data class SecurityScanResult(
    val kind: ScanKind,
    val subject: String,
    val report: AgentReport,
    val timestampMs: Long = System.currentTimeMillis(),
    val details: List<ScanDetail> = emptyList(),
    val permissionReviews: List<PermissionReview> = emptyList(),
    val otherPermissions: List<PermissionReview> = emptyList(),
    val source: ScanSource = ScanSource.LOCAL,
    val externalAnalysis: ExternalSandboxAnalysis? = null,
    val serverAnalysis: ServerBrainAnalysis? = null,
)

enum class PermissionAssessment {
    EXPECTED,
    REVIEW,
    EXTRA_RISK,
    NORMAL,
}

data class PermissionReview(
    val permission: String,
    val assessment: PermissionAssessment,
    val granted: Boolean? = null,
)

enum class AppOrigin {
    SYSTEM,
    USER,
    UNKNOWN,
}

data class AppRiskItem(
    val packageName: String,
    val label: String,
    val permissions: List<String>,
    val reviews: List<PermissionReview> = emptyList(),
    val otherPermissions: List<PermissionReview> = emptyList(),
    val origin: AppOrigin = AppOrigin.UNKNOWN,
    val installSource: String? = null,
    val grantedPermissions: List<String> = emptyList(),
)

data class AppPermissionScan(
    val scannedCount: Int,
    val risks: List<AppRiskItem>,
    val error: String? = null,
    val apps: List<AppRiskItem> = emptyList(),
)

interface Agent {
    val id: AgentId
    val handles: Set<EventType>
    suspend fun process(event: ShieldEvent): AgentReport
}

interface TimelineSink {
    suspend fun append(entry: TimelineEntry)
    suspend fun recent(limit: Int = 200): List<TimelineEntry>
    suspend fun flush() = Unit
}
