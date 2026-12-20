package com.dooz.shield.security

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream
import javax.inject.Inject
import javax.inject.Singleton

data class ApkInspection(
    val fileName: String,
    val sizeBytes: Long = 0L,
    val sha256: String = "",
    val structureValid: Boolean = false,
    val error: String? = null,
    val entryCount: Int = 0,
    val hasManifest: Boolean = false,
)

/**
 * Reads a user-selected APK without granting broad storage access.
 * This is a structural check, not a malware database or a safety guarantee.
 */
@Singleton
class ApkInspector @Inject constructor() {
    fun inspect(
        input: InputStream,
        fileName: String,
        maxBytes: Long = DEFAULT_MAX_BYTES,
    ): ApkInspection {
        val bytes = try {
            readLimited(input, maxBytes)
        } catch (_: Exception) {
            return ApkInspection(fileName = fileName, error = "APK_READ_ERROR")
        } ?: return ApkInspection(fileName = fileName, error = "APK_FILE_TOO_LARGE")

        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val hash = digest.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val isZip = bytes.size >= 4 &&
            bytes[0] == 0x50.toByte() && bytes[1] == 0x4b.toByte() &&
            bytes[2] == 0x03.toByte() && bytes[3] == 0x04.toByte()
        val summary = inspectZipEntries(bytes)
        return ApkInspection(
            fileName = fileName,
            sizeBytes = bytes.size.toLong(),
            sha256 = hash,
            structureValid = isZip && summary.hasManifest && summary.entryCount > 0,
            entryCount = summary.entryCount,
            hasManifest = summary.hasManifest,
        )
    }

    private fun readLimited(input: InputStream, maxBytes: Long): ByteArray? {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            total += count
            if (total > maxBytes) return null
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    private fun inspectZipEntries(bytes: ByteArray): ZipSummary {
        var hasManifest = false
        var entries = 0
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                while (entries < MAX_ZIP_ENTRIES) {
                    val entry = zip.nextEntry ?: break
                    entries += 1
                    if (entry.name == "AndroidManifest.xml") hasManifest = true
                    zip.closeEntry()
                }
            }
        } catch (_: Exception) {
            return ZipSummary(hasManifest = false, entryCount = entries)
        }
        return ZipSummary(hasManifest = hasManifest, entryCount = entries)
    }

    private data class ZipSummary(
        val hasManifest: Boolean,
        val entryCount: Int,
    )

    companion object {
        const val DEFAULT_MAX_BYTES: Long = 50L * 1024L * 1024L
        private const val MAX_ZIP_ENTRIES = 10_000
    }
}
