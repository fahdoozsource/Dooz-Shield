package com.dooz.shield.security

import com.dooz.shield.R

/** Maps stable client error codes to localized user-facing messages. */
object ExternalErrorPolicy {
    fun messageResource(code: String): Int = when (code) {
        "EXTERNAL_UPLOAD_CONSENT_REQUIRED" -> R.string.error_external_consent
        "EXTERNAL_API_KEY_REQUIRED" -> R.string.error_external_api_key
        "EXTERNAL_HTTP_ERROR" -> R.string.error_external_http
        "EXTERNAL_NETWORK_ERROR" -> R.string.error_external_network
        "APK_READ_ERROR" -> R.string.error_external_apk_read
        "EXTERNAL_ANALYSIS_TIMEOUT", "EXTERNAL_TIMEOUT" -> R.string.error_external_timeout
        "EXTERNAL_ANALYSIS_FAILED" -> R.string.error_external_failed
        "EXTERNAL_RESPONSE_INVALID", "EXTERNAL_RESPONSE_TOO_LARGE" ->
            R.string.error_external_response
        "EXTERNAL_APK_SIZE_INVALID" -> R.string.error_external_apk_size
        "EXTERNAL_AUTH_ERROR" -> R.string.error_external_auth
        "EXTERNAL_RATE_LIMIT" -> R.string.error_external_rate_limit
        "EXTERNAL_NOT_FOUND" -> R.string.error_external_not_found
        "EXTERNAL_LINK_INVALID", "EXTERNAL_NOT_ATTEMPTED_INVALID" ->
            R.string.error_external_invalid_input
        else -> R.string.error_external_generic
    }
}
