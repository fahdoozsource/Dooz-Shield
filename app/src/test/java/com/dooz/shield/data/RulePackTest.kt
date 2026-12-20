package com.dooz.shield.data

import com.dooz.shield.agents.BahethAgent
import com.dooz.shield.common.EventType
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class RulePackTest {
    private val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    @Test
    fun validSignedDataOnlyPackIsVerified() {
        val envelope = RulePackVerifier.createEnvelope(2, "{\"rules\":[]}".toByteArray())
        val signature = Signature.getInstance("SHA256withRSA").run {
            initSign(keyPair.private)
            update(envelope)
            sign()
        }

        val verified = RulePackVerifier(keyPair.public).verify(envelope, signature)

        assertEquals(2, verified.version)
        assertEquals(envelope.size - 24, verified.payloadSize)
    }

    @Test
    fun tamperedPackIsRejected() {
        val envelope = RulePackVerifier.createEnvelope(2, "{}".toByteArray())
        val signature = Signature.getInstance("SHA256withRSA").run {
            initSign(keyPair.private)
            update(envelope)
            sign()
        }
        envelope[envelope.lastIndex] = (envelope.last().toInt() xor 1).toByte()

        assertThrows(IllegalArgumentException::class.java) {
            RulePackVerifier(keyPair.public).verify(envelope, signature)
        }
    }

    @Test
    fun bahethStoresOnlyAfterSignatureVerification() = runTest {
        val envelope = RulePackVerifier.createEnvelope(3, "{\"rules\":[]}".toByteArray())
        val signature = Signature.getInstance("SHA256withRSA").run {
            initSign(keyPair.private)
            update(envelope)
            sign()
        }
        val store = FakeRulePackStore()
        val agent = BahethAgent(
            verifierProvider = { keyPair.public },
            store = store,
        )
        val event = ShieldEvent(
            EventType.DELTA_REFRESH,
            "test",
            "delta",
            payload = mapOf(
                "envelopeBase64" to Base64.getEncoder().encodeToString(envelope),
                "signatureBase64" to Base64.getEncoder().encodeToString(signature),
            ),
        )

        val report = agent.process(event)

        assertEquals(Verdict.CLEAN, report.verdict)
        assertEquals(3, store.appliedVersion)
        assertTrue(store.applied)
    }

    private class FakeRulePackStore : RulePackStore {
        var applied = false
        var appliedVersion = 0

        override suspend fun currentVersion(): Int = appliedVersion

        override suspend fun apply(pack: VerifiedRulePack, signature: ByteArray) {
            applied = true
            appliedVersion = pack.version
        }
    }
}
