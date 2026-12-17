package com.traceguard.inboxshield

import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.rules.Deduplicator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class DeduplicatorTest {

    @Test
    fun sameMessageWithinWindowProducesSameHash() {
        val h1 = Deduplicator.computeHash(MessageSource.SMS, "VK-BANK", "Your OTP is 123456", 60_000L)
        val h2 = Deduplicator.computeHash(MessageSource.SMS, "vk-bank", "Your  OTP is 123456", 90_000L)
        assertEquals(h1, h2)
    }

    @Test
    fun differentWindowOrBodyProducesDifferentHash() {
        val h1 = Deduplicator.computeHash(MessageSource.SMS, "VK-BANK", "Your OTP is 123456", 60_000L)
        val h2 = Deduplicator.computeHash(MessageSource.SMS, "VK-BANK", "Your OTP is 123456", 120_000L)
        val h3 = Deduplicator.computeHash(MessageSource.SMS, "VK-BANK", "Your OTP is 654321", 60_000L)
        assertNotEquals(h1, h2)
        assertNotEquals(h1, h3)
    }
}
