package com.dooz.shield.security

import com.sun.net.httpserver.HttpServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress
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
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            if (exchange.requestURI.path == "/start") {
                exchange.responseHeaders.add("Location", "/final")
                exchange.sendResponseHeaders(302, -1)
            } else {
                val body = "<html><script>eval('x')</script><p>review</p></html>"
                    .toByteArray(StandardCharsets.UTF_8)
                exchange.responseHeaders.add("Content-Type", "text/html; charset=UTF-8")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            exchange.close()
        }
        server.start()
        try {
            val result = LinkNetworkInspector().inspect(
                "http://127.0.0.1:${server.address.port}/start",
            )

            assertEquals(200, result.statusCode)
            assertEquals(1, result.redirectCount)
            assertTrue(result.finalUrl.orEmpty().endsWith("/final"))
            assertTrue(result.indicators.contains("LINK_REDIRECT_CHAIN"))
            assertTrue(result.indicators.contains("LINK_SCRIPT_CONTENT"))
            assertTrue(result.indicators.contains("LINK_INSECURE_HTTP"))
            assertTrue(result.contentBytesRead > 0)
        } finally {
            server.stop(0)
        }
    }
}
