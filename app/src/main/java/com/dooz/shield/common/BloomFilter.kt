package com.dooz.shield.common

import java.util.BitSet

/**
 * A small probabilistic set for local hash/domain pre-checks.
 * False positives are possible; a positive result must be confirmed by an exact check.
 */
class BloomFilter(
    expectedInsertions: Int,
    falsePositiveRate: Double = 0.01,
) {
    val bitSize: Int
    val hashCount: Int
    private val bitSet: BitSet

    init {
        require(expectedInsertions > 0) { "expectedInsertions must be positive" }
        require(falsePositiveRate > 0.0 && falsePositiveRate < 1.0) {
            "falsePositiveRate must be between 0 and 1"
        }
        val ln2 = kotlin.math.ln(2.0)
        bitSize = kotlin.math.ceil(
            -expectedInsertions * kotlin.math.ln(falsePositiveRate) / (ln2 * ln2),
        ).toInt().coerceAtLeast(8)
        hashCount = kotlin.math.max(
            1,
            kotlin.math.round((bitSize.toDouble() / expectedInsertions) * ln2).toInt(),
        )
        bitSet = BitSet(bitSize)
    }

    fun put(value: String) {
        indices(value).forEach(bitSet::set)
    }

    fun contains(value: String): Boolean = indices(value).all(bitSet::get)

    fun clear() = bitSet.clear()

    private fun indices(value: String): List<Int> {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(value.toByteArray(Charsets.UTF_8))
        val first = digest.take(4).fold(0) { acc, byte ->
            (acc shl 8) or (byte.toInt() and 0xff)
        }
        val second = digest.drop(4).take(4).fold(0) { acc, byte ->
            (acc shl 8) or (byte.toInt() and 0xff)
        }
        return List(hashCount) { index ->
            val combined = first.toLong() + index.toLong() * second.toLong()
            java.lang.Math.floorMod(combined, bitSize.toLong()).toInt()
        }
    }
}
