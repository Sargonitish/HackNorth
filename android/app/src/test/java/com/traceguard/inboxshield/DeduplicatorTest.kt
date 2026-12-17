package com.traceguard.inboxshield

import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.rules.Deduplicator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeduplicatorTest {

    @Test
    fun crossChannelAndMinuteBoundaryProduceSameExactHash() {
        // :59s and :01s across SMS and NOTIFICATION must match in 15-min sliding window
        val h1 = Deduplicator.computeHash(MessageSource.SMS, "VK-BANK", "Your OTP is 123456", 59_000L)
        val h2 = Deduplicator.computeHash(MessageSource.NOTIFICATION, "vk-bank", "Your OTP is 123456", 61_000L)
        assertEquals(h1, h2)
    }

    @Test
    fun differentBodyProducesDifferentHash() {
        val h1 = Deduplicator.computeHash(MessageSource.SMS, "VK-BANK", "Your OTP is 123456", 60_000L)
        val h3 = Deduplicator.computeHash(MessageSource.SMS, "VK-BANK", "Your OTP is 654321", 60_000L)
        assertNotEquals(h1, h3)
    }

    @Test
    fun simHashClustersRotatingOtpSpamBlasts() {
        val s1 = Deduplicator.simHash("Claim prize now at https://bit.ly/a?id=101 code 4829")
        val s2 = Deduplicator.simHash("Claim prize now at https://bit.ly/a?id=999 code 7310")
        assertTrue(Deduplicator.hammingDistance(s1, s2) <= 2)
    }
}
