package com.dooz.shield.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets

class LinkNetworkInspectorTest {
    @Test
    fun contentIndicatorsAreReviewHintsNotVerdicts() {
        val inspector = LinkNetworkInspector()

        val indicators = inspector.analyzeContent(
            "<script>eval('x')</script><input type='password'><a href='demo.apk'>download</a>",
        )

        assertTrue(indicators.contains("LINK_SCRIPT_CONTENT"))
        assertTrue(indicators.contains("LINK_CREDENTIAL_FIELDS"))
        assertTrue(indicators.contains("LINK_EXECUTABLE_DOWNLOAD"))
    }

    @Test
    fun ordinaryContentDoesNotInventAnIndicator() {
        val indicators = LinkNetworkInspector().analyzeContent(
            "<html><body><h1>Welcome</h1><p>Contact us</p></body></html>",
        )

        assertTrue(indicators.isEmpty())
    }

    @Test
    fun invalidLinkIsRejectedWithoutAttemptingNetwork() {
        val result = LinkNetworkInspector().inspect("not a valid URL")

        assertFalse(result.attempted)
        assertEquals("LINK_INVALID_URL", result.error)
    }

    @Test
    fun localHttpRedirectAndContentAreInspected() {
        val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        val body = "<html><script>eval('x')</script><p>review</p></html>"
            .toByteArray(StandardCharsets.UTF_8)
        val worker = Thread {
            try {
                repeat(2) { request ->
                    server.accept().use { socket ->
                        val input = socket.getInputStream().bufferedReader()
                        val requestLine = input.readLine().orEmpty()
                        while (true) {
                            val line = input.readLine() ?: break
                            if (line.isEmpty()) break
                        }
                        val output = socket.getOutputStream()
                        if (request == 0 && requestLine.startsWith("GET /start ")) {
                            output.write(
                                (
                                    "HTTP/1.1 302 Found\r\nLocation: /final\r\n" +
                                        "Content-Length: 0\r\nConnection: close\r\n\r\n"
                                    ).toByteArray(StandardCharsets.US_ASCII),
                            )
                        } else {
                            output.write(
                                (
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\n" +
                                        "Content-Length: ${body.size}\r\nConnection: close\r\n\r\n"
                                    ).toByteArray(StandardCharsets.US_ASCII),
                            )
                            output.write(body)
                        }
                        output.flush()
                    }
                }
            } finally {
                server.close()
            }
        }
        worker.start()
        try {
            val result = LinkNetworkInspector().inspect(
                "http://127.0.0.1:${server.localPort}/start",
            )

            assertEquals(200, result.statusCode)
            assertEquals(1, result.redirectCount)
            assertTrue(result.finalUrl.orEmpty().endsWith("/final"))
            assertTrue(result.indicators.contains("LINK_REDIRECT_CHAIN"))
            assertTrue(result.indicators.contains("LINK_SCRIPT_CONTENT"))
            assertTrue(result.indicators.contains("LINK_INSECURE_HTTP"))
            assertTrue(result.contentBytesRead > 0)
        } finally {
            server.close()
            worker.join(5000)
        }
    }
}
