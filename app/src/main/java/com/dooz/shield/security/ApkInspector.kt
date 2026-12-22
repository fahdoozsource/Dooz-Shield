package com.dooz.shield.security

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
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
    val dexEntryCount: Int = 0,
    val signatureEntryCount: Int = 0,
    val staticIndicators: List<String> = emptyList(),
    val zipError: Boolean = false,
)

/**
 * Reads a user-selected APK without granting broad storage access or executing it.
 * Static indicators are review hints, not a malware database or a safety guarantee.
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

        return inspect(bytes, fileName)
    }

    /** Inspect an already bounded snapshot without reading a content URI again. */
    fun inspect(bytes: ByteArray, fileName: String): ApkInspection {
        if (bytes.size.toLong() > DEFAULT_MAX_BYTES) {
            return ApkInspection(fileName = fileName, error = "APK_FILE_TOO_LARGE")
        }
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
            structureValid = isZip && !summary.zipError && summary.hasManifest && summary.entryCount > 0,
            entryCount = summary.entryCount,
            hasManifest = summary.hasManifest,
            dexEntryCount = summary.dexEntryCount,
            signatureEntryCount = summary.signatureEntryCount,
            staticIndicators = summary.staticIndicators,
            zipError = summary.zipError,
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
        var dexEntries = 0
        var signatureEntries = 0
        var zipError = false
        val indicators = mutableSetOf<String>()
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                while (entries < MAX_ZIP_ENTRIES) {
                    val entry = zip.nextEntry ?: break
                    entries += 1
                    val name = entry.name
                    if (name == "AndroidManifest.xml") hasManifest = true
                    if (isSignatureEntry(name)) signatureEntries += 1
                    if (isDexEntry(name) && dexEntries < MAX_DEX_FILES) {
                        dexEntries += 1
                        if (entry.size < 0 || entry.size <= MAX_DEX_BYTES) {
                            val dexBytes = readEntry(zip, MAX_DEX_BYTES)
                            if (dexBytes != null) indicators += findStaticIndicators(dexBytes)
                        }
                    }
                    zip.closeEntry()
                }
            }
        } catch (_: Exception) {
            zipError = true
        }
        return ZipSummary(
            hasManifest = hasManifest,
            entryCount = entries,
            dexEntryCount = dexEntries,
            signatureEntryCount = signatureEntries,
            staticIndicators = indicators.sorted(),
            zipError = zipError,
        )
    }

    private fun readEntry(zip: ZipInputStream, maxBytes: Int): ByteArray? {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val count = zip.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            total += count
            if (total > maxBytes) return null
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    private fun findStaticIndicators(bytes: ByteArray): Set<String> {
        // DEX descriptors and permission names are ASCII; binary bytes are harmless to this search.
        val text = String(bytes, StandardCharsets.ISO_8859_1).lowercase()
        val indicators = mutableSetOf<String>()
        if ("accessibilityservice" in text) indicators += "APK_DEX_ACCESSIBILITY_REFERENCE"
        if ("dexclassloader" in text) indicators += "APK_DEX_DYNAMIC_CODE_LOADING"
        if ("java/lang/runtime" in text && "->exec" in text) {
            indicators += "APK_DEX_COMMAND_EXECUTION"
        }
        if ("boot_completed" in text) indicators += "APK_DEX_BOOT_RECEIVER"
        if ("devicepolicymanager" in text) indicators += "APK_DEX_DEVICE_ADMIN_REFERENCE"
        if ("query_all_packages" in text) indicators += "APK_PRIVILEGED_PACKAGE_VISIBILITY"
        if ("manage_external_storage" in text) indicators += "APK_BROAD_STORAGE_PERMISSION"
        if ("request_install_packages" in text) indicators += "APK_INSTALL_PACKAGES_PERMISSION"
        return indicators
    }

    private fun isDexEntry(name: String): Boolean =
        name == "classes.dex" || DEX_ENTRY_PATTERN.matches(name)

    private fun isSignatureEntry(name: String): Boolean {
        val lower = name.lowercase()
        return lower.startsWith("meta-inf/") &&
            (lower.endsWith(".sf") || lower.endsWith(".rsa") ||
                lower.endsWith(".dsa") || lower.endsWith(".ec"))
    }

    private data class ZipSummary(
        val hasManifest: Boolean,
        val entryCount: Int,
        val dexEntryCount: Int,
        val signatureEntryCount: Int,
        val staticIndicators: List<String>,
        val zipError: Boolean,
    )

    companion object {
        const val DEFAULT_MAX_BYTES: Long = 50L * 1024L * 1024L
        private const val MAX_ZIP_ENTRIES = 10_000
        private const val MAX_DEX_FILES = 8
        private const val MAX_DEX_BYTES = 4 * 1024 * 1024
        private val DEX_ENTRY_PATTERN = Regex("^classes[0-9]+\\.dex$")
    }
}
