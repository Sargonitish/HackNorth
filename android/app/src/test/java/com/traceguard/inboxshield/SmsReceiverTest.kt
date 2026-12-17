package com.traceguard.inboxshield

import com.traceguard.inboxshield.capture.SmsReceiver
import com.traceguard.inboxshield.domain.model.MessageSource
import org.junit.Assert.assertEquals
import org.junit.Test

class SmsReceiverTest {

    @Test
    fun mergesMultipartSmsFromSameSender() {
        val parts = listOf(
            SmsReceiver.SmsPart("VK-BANK", "Your OTP is ", 1_000L),
            SmsReceiver.SmsPart("VK-BANK", "481920. Do not share.", 1_005L)
        )
        val merged = SmsReceiver.mergeParts(parts)
        assertEquals(1, merged.size)
        assertEquals(MessageSource.SMS, merged.first().source)
        assertEquals("VK-BANK", merged.first().sender)
        assertEquals("Your OTP is 481920. Do not share.", merged.first().body)
        assertEquals(1_005L, merged.first().timestampMillis)
    }
}
