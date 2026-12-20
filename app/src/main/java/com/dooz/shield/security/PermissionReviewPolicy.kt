package com.dooz.shield.security

import com.dooz.shield.common.PermissionAssessment
import com.dooz.shield.common.PermissionReview

/** A conservative, explainable permission review; it does not prove app behaviour. */
enum class AppCategory {
    UNDEFINED,
    GAME,
    MEDIA,
    SOCIAL,
    NEWS,
    MAPS,
    PRODUCTIVITY,
    ACCESSIBILITY,
}

/**
 * Converts Android's requested permission names into user-facing review states.
 * EXPECTED means plausible for the declared app category, not verified or granted.
 * EXTRA_RISK means unusual or broad access that deserves manual review.
 */
object PermissionReviewPolicy {
    private val location = setOf(
        "ACCESS_COARSE_LOCATION",
        "ACCESS_FINE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION",
    )
    private val cameraAndMicrophone = setOf("CAMERA", "RECORD_AUDIO")
    private val contacts = setOf("READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS")
    private val messagesAndCalls = setOf(
        "READ_SMS",
        "SEND_SMS",
        "RECEIVE_SMS",
        "READ_CELL_BROADCASTS",
        "READ_CALL_LOG",
        "WRITE_CALL_LOG",
        "READ_PHONE_STATE",
        "CALL_PHONE",
        "ANSWER_PHONE_CALLS",
    )
    private val storage = setOf(
        "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE",
        "MANAGE_EXTERNAL_STORAGE",
        "READ_MEDIA_IMAGES",
        "READ_MEDIA_VIDEO",
        "READ_MEDIA_AUDIO",
        "ACCESS_MEDIA_LOCATION",
    )
    private val privileged = setOf(
        "ACCESSIBILITY",
        "BIND_ACCESSIBILITY_SERVICE",
        "BIND_NOTIFICATION_LISTENER_SERVICE",
        "SYSTEM_ALERT_WINDOW",
        "REQUEST_INSTALL_PACKAGES",
        "REQUEST_DELETE_PACKAGES",
        "QUERY_ALL_PACKAGES",
    )
    private val otherSensitive = setOf(
        "POST_NOTIFICATIONS",
        "ACTIVITY_RECOGNITION",
        "BLUETOOTH_SCAN",
        "BLUETOOTH_CONNECT",
        "NEARBY_WIFI_DEVICES",
    )

    private val sensitivePermissions = location + cameraAndMicrophone + contacts +
        messagesAndCalls + storage + privileged + otherSensitive

    fun isSensitive(permission: String): Boolean = shortName(permission) in sensitivePermissions

    fun review(permission: String, category: AppCategory): PermissionReview {
        val value = permission.trim()
        val shortName = shortName(value)
        if (shortName !in sensitivePermissions) {
            return PermissionReview(value, PermissionAssessment.NORMAL)
        }

        val assessment = when {
            shortName == "ACCESS_BACKGROUND_LOCATION" && category != AppCategory.MAPS ->
                PermissionAssessment.EXTRA_RISK
            shortName in setOf(
                "MANAGE_EXTERNAL_STORAGE",
                "QUERY_ALL_PACKAGES",
                "REQUEST_DELETE_PACKAGES",
            ) -> PermissionAssessment.EXTRA_RISK
            shortName in setOf("ACCESSIBILITY", "BIND_ACCESSIBILITY_SERVICE") &&
                category != AppCategory.ACCESSIBILITY -> PermissionAssessment.EXTRA_RISK
            shortName == "WRITE_EXTERNAL_STORAGE" &&
                category !in setOf(AppCategory.MEDIA, AppCategory.PRODUCTIVITY) ->
                PermissionAssessment.EXTRA_RISK
            shortName in expectedFor(category) -> PermissionAssessment.EXPECTED
            else -> PermissionAssessment.REVIEW
        }
        return PermissionReview(value, assessment)
    }

    private fun expectedFor(category: AppCategory): Set<String> = when (category) {
        AppCategory.MAPS -> location - "ACCESS_BACKGROUND_LOCATION"
        AppCategory.SOCIAL -> cameraAndMicrophone + contacts + messagesAndCalls
        AppCategory.MEDIA -> cameraAndMicrophone + storage - "MANAGE_EXTERNAL_STORAGE"
        AppCategory.PRODUCTIVITY -> storage - "MANAGE_EXTERNAL_STORAGE"
        AppCategory.ACCESSIBILITY -> setOf(
            "ACCESSIBILITY",
            "BIND_ACCESSIBILITY_SERVICE",
            "SYSTEM_ALERT_WINDOW",
        )
        AppCategory.GAME -> setOf("SYSTEM_ALERT_WINDOW", "RECORD_AUDIO")
        else -> emptySet()
    }

    private fun shortName(permission: String): String =
        permission.trim().substringAfterLast('.').uppercase()
}
