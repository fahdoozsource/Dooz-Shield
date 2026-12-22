package com.dooz.shield.security

import java.io.ByteArrayOutputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream
import javax.inject.Inject
import javax.inject.Singleton

class ApkExtractionException(val code: String) : Exception(code)

/**
 * Streams a selected APK/ZIP once. Only bounded analysis parts are retained;
 * the complete APK is never placed in a byte array, temporary file, or upload.
 */
@Singleton
class ApkPartExtractor @Inject constructor() {
    fun extract(input: InputStream, fileName: String): ApkScanParts {
        val hashing = HashingInputStream(input)
        val zip = ZipInputStream(hashing)
        val entries = mutableListOf<String>()
        val dex = mutableListOf<ApkScanPart>()
        val certs = mutableListOf<ApkScanPart>()
        var manifest: ByteArray? = null
        var manifestTruncated = false
        var hasLib = false
        var entryCount = 0L
        var invalid = false
        try {
            while (true) {
                val entry = try {
                    zip.nextEntry
                } catch (_: Exception) {
                    invalid = true
                    break
                } ?: break
                entryCount += 1
                if (entries.size < ApkScanParts.MAX_ZIP_ENTRIES) entries += entry.name.take(200)
                if (entry.name.startsWith("lib/")) hasLib = true
                val isManifest = entry.name == "AndroidManifest.xml" && manifest == null
                val isDex = DEX_ENTRY.matches(entry.name) && dex.size < ApkScanParts.MAX_DEX_SAMPLES
                val isCert = CERTIFICATE_ENTRY.matches(entry.name) && certs.size < ApkScanParts.MAX_CERT_SAMPLES
                when {
                    isManifest -> {
                        val sample = readSample(zip, ApkScanParts.MAX_MANIFEST_BYTES)
                        manifest = sample.bytes
                        manifestTruncated = sample.truncated || (entry.size > ApkScanParts.MAX_MANIFEST_BYTES.toLong())
                    }
                    isDex -> {
                        val sample = readSample(zip, ApkScanParts.MAX_DEX_BYTES)
                        dex += ApkScanPart(entry.name.take(60), sample.bytes, sample.truncated)
                    }
                    isCert -> {
                        val sample = readSample(zip, ApkScanParts.MAX_CERT_BYTES)
                        certs += ApkScanPart(entry.name.take(80), sample.bytes, sample.truncated)
                    }
                    else -> drain(zip)
                }
                try {
                    zip.closeEntry()
                } catch (_: Exception) {
                    invalid = true
                    break
                }
            }
            // ZipInputStream may read ahead. Drain the raw stream so the digest
            // covers every byte, including trailing central-directory data.
            drain(hashing)
        } catch (error: ApkExtractionException) {
            throw error
        } catch (_: Exception) {
            throw ApkExtractionException("APK_READ_ERROR")
        } finally {
            try {
                zip.close()
            } catch (_: Exception) {
                // The original parsing result is more useful than a close error.
            }
        }
        if (invalid || entryCount == 0L || (manifest == null && dex.isEmpty() && entries.isEmpty())) {
            throw ApkExtractionException("APK_INVALID_STRUCTURE")
        }
        val hash = hashing.digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return ApkScanParts(
            fileName = fileName,
            sizeBytes = hashing.bytesRead,
            sha256 = hash,
            entries = entries,
            entryCount = entryCount.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
            hasLib = hasLib,
            manifest = manifest,
            dex = dex,
            certs = certs,
            partial = true,
            manifestTruncated = manifestTruncated,
            entriesTruncated = entryCount > ApkScanParts.MAX_ZIP_ENTRIES,
        )
    }

    private fun readSample(input: InputStream, cap: Int): Sample {
        val output = ByteArrayOutputStream(minOf(cap, 8192))
        val buffer = ByteArray(8192)
        var remainingToCap = cap
        var truncated = false
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            if (!truncated) {
                if (count > remainingToCap) {
                    output.write(buffer, 0, remainingToCap)
                    remainingToCap = 0
                    truncated = true
                } else {
                    output.write(buffer, 0, count)
                    remainingToCap -= count
                }
            }
            // Continue draining without retaining bytes beyond the sample cap.
        }
        return Sample(output.toByteArray(), truncated)
    }

    private fun drain(input: InputStream) {
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) return
        }
    }

    private data class Sample(val bytes: ByteArray, val truncated: Boolean)

    private class HashingInputStream(input: InputStream) : FilterInputStream(input) {
        val digest: MessageDigest = MessageDigest.getInstance("SHA-256")
        var bytesRead: Long = 0L
            private set

        override fun read(): Int {
            val value = super.read()
            if (value >= 0) {
                digest.update(value.toByte())
                bytesRead += 1
            }
            return value
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            val count = super.read(buffer, offset, length)
            if (count > 0) {
                digest.update(buffer, offset, count)
                bytesRead += count
            }
            return count
        }

        override fun skip(count: Long): Long {
            // Never skip without hashing: ZipInputStream may use skip internally.
            val buffer = ByteArray(8192)
            var remaining = count
            var total = 0L
            while (remaining > 0) {
                val read = read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                if (read < 0) break
                total += read
                remaining -= read
            }
            return total
        }
    }

    companion object {
        private val DEX_ENTRY = Regex("^classes[0-9]*\\.dex$")
        private val CERTIFICATE_ENTRY = Regex("^META-INF/.+\\.(RSA|DSA|EC)$", RegexOption.IGNORE_CASE)
    }
}
