package com.dooz.shield.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkPartExtractorTest {
    @Test
    fun streamsHashAndRetainsOnlyBoundedSamples() {
        val raw = makeApk()
        val parts = ApkPartExtractor().extract(ByteArrayInputStream(raw), "large.apk")
        val expectedHash = MessageDigest.getInstance("SHA-256").digest(raw)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        assertEquals(raw.size.toLong(), parts.sizeBytes)
        assertEquals(expectedHash, parts.sha256)
        assertEquals(2, parts.dex.size)
        assertTrue(parts.dex[0].truncated)
        assertEquals(ApkScanParts.MAX_DEX_BYTES, parts.dex[0].data.size)
        assertEquals(1, parts.certs.size)
        assertTrue(parts.entries.contains("classes3.dex"))
        assertTrue(parts.hasLib)
        assertTrue(parts.partial)
        val json = parts.toJson()
        assertTrue(json.optString("content").isEmpty())
        assertTrue(json.optString("contentBase64").isEmpty())
    }

    @Test
    fun rejectsNonZipInputWithoutExecutingIt() {
        try {
            ApkPartExtractor().extract(ByteArrayInputStream("not an apk".toByteArray()), "bad.apk")
            fail("Non-ZIP input must be rejected")
        } catch (expected: ApkExtractionException) {
            assertEquals("APK_INVALID_STRUCTURE", expected.code)
        }
    }

    private fun makeApk(): ByteArray {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { zip ->
            fun entry(name: String, bytes: ByteArray) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
            entry("AndroidManifest.xml", "android.permission.SEND_SMS".toByteArray())
            entry("classes.dex", ByteArray(ApkScanParts.MAX_DEX_BYTES + 10) { 1 })
            entry("classes2.dex", "second dex".toByteArray())
            entry("classes3.dex", "third dex is only listed".toByteArray())
            entry("META-INF/CERT.RSA", "certificate sample".toByteArray())
            entry("lib/arm64-v8a/libsample.so", byteArrayOf(1, 2, 3))
            // This entry is deliberately larger than the old 5 MiB server-file
            // snapshot limit; it is drained locally and never retained.
            entry("assets/large.bin", ByteArray(6 * 1024 * 1024) { 7 })
        }
        return output.toByteArray()
    }
}
