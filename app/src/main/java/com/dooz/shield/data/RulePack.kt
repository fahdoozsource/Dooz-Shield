package com.dooz.shield.data

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.PublicKey
import java.security.Signature

/** A verified, data-only rule-pack envelope. No executable content is accepted. */
data class VerifiedRulePack(
    val version: Int,
    val payloadSize: Int,
    val envelope: ByteArray,
)

class RulePackVerifier(
    private val publicKey: PublicKey,
) {
    companion object {
        private val magic = "DOOZ-RULE-PACK\n".toByteArray(Charsets.US_ASCII)
        private const val headerSize = 24
        const val maxPayloadSize = 1_048_576

        /** Creates the unsigned envelope; signing is an offline/private-key operation. */
        fun createEnvelope(version: Int, payload: ByteArray): ByteArray {
            require(version > 0) { "Rule-pack version must be positive" }
            require(payload.size <= maxPayloadSize) { "Rule pack is too large" }
            return ByteBuffer.allocate(headerSize + payload.size)
                .order(ByteOrder.BIG_ENDIAN)
                .put(magic)
                .putInt(version)
                .putInt(payload.size)
                .put(0)
                .put(payload)
                .array()
        }
    }

    fun verify(envelope: ByteArray, signatureBytes: ByteArray): VerifiedRulePack {
        require(envelope.size >= headerSize) { "Rule-pack envelope is truncated" }
        val buffer = ByteBuffer.wrap(envelope).order(ByteOrder.BIG_ENDIAN)
        val actualMagic = ByteArray(magic.size)
        buffer.get(actualMagic)
        require(actualMagic.contentEquals(magic)) { "Rule-pack magic is invalid" }
        val version = buffer.int
        val payloadSize = buffer.int
        val reserved = buffer.get()
        require(reserved == 0.toByte()) { "Rule-pack header is invalid" }
        require(version > 0) { "Rule-pack version must be positive" }
        require(payloadSize in 0..maxPayloadSize) { "Rule-pack payload size is invalid" }
        require(envelope.size == headerSize + payloadSize) { "Rule-pack size does not match" }
        val verifier = Signature.getInstance("SHA256withRSA")
        verifier.initVerify(publicKey)
        verifier.update(envelope)
        require(verifier.verify(signatureBytes)) { "Rule-pack signature is invalid" }
        return VerifiedRulePack(version, payloadSize, envelope)
    }
}

interface RulePackStore {
    suspend fun currentVersion(): Int
    suspend fun apply(pack: VerifiedRulePack, signature: ByteArray)
}
