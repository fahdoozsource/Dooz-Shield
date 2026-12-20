package com.dooz.shield.security

/** Validates explicit external-scan consent before any client or network call is made. */
object ExternalScanPolicy {
    fun validationError(
        apiKey: String,
        allowExternalUpload: Boolean,
    ): String? = when {
        !allowExternalUpload -> "EXTERNAL_UPLOAD_CONSENT_REQUIRED"
        apiKey.isBlank() -> "EXTERNAL_API_KEY_REQUIRED"
        else -> null
    }
}
