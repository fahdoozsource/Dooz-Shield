package com.dooz.shield.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkInspectorTest {
    @Test
    fun validApkStructureIsDetected() {
        val bytes = ByteArrayOutputStream().also { output ->
            ZipOutputStream(output).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(byteArrayOf(1))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(byteArrayOf(2))
                zip.closeEntry()
            }
        }.toByteArray()

        val result = ApkInspector().inspect(ByteArrayInputStream(bytes), "demo.apk")

        assertTrue(result.structureValid)
        assertTrue(result.hasManifest)
        assertEquals(2, result.entryCount)
        assertEquals(bytes.size.toLong(), result.sizeBytes)
        assertEquals(64, result.sha256.length)
    }

    @Test
    fun plainTextIsNotAnApk() {
        val result = ApkInspector().inspect(
            ByteArrayInputStream("not an apk".toByteArray()),
            "notes.txt",
        )

        assertFalse(result.structureValid)
    }

    @Test
    fun oversizedInputIsReportedWithoutReadingItAll() {
        val result = ApkInspector().inspect(
            ByteArrayInputStream(byteArrayOf(1, 2, 3, 4, 5)),
            "large.apk",
            maxBytes = 4,
        )

        assertEquals("APK_FILE_TOO_LARGE", result.error)
    }

    @Test
    fun staticDexAndSignatureFactsAreReportedForReview() {
        val bytes = ByteArrayOutputStream().also { output ->
            ZipOutputStream(output).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(byteArrayOf(1))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(
                    (
                        "Landroid/accessibilityservice/AccessibilityService; " +
                            "Ljava/lang/Runtime;->exec"
                        ).toByteArray(),
                )
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("META-INF/CERT.SF"))
                zip.write(byteArrayOf(2))
                zip.closeEntry()
            }
        }.toByteArray()

        val result = ApkInspector().inspect(ByteArrayInputStream(bytes), "review.apk")

        assertTrue(result.structureValid)
        assertEquals(1, result.dexEntryCount)
        assertEquals(1, result.signatureEntryCount)
        assertTrue(result.staticIndicators.contains("APK_DEX_ACCESSIBILITY_REFERENCE"))
        assertTrue(result.staticIndicators.contains("APK_DEX_COMMAND_EXECUTION"))
    }
}
