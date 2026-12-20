package com.dooz.shield.common

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BloomFilterTest {
    @Test
    fun insertedValuesAreFoundAndUnknownValueCanMiss() {
        val filter = BloomFilter(expectedInsertions = 100, falsePositiveRate = 0.01)
        filter.put("known-value")

        assertTrue(filter.contains("known-value"))
        assertFalse(filter.contains("a-value-that-was-never-inserted"))
    }
}
