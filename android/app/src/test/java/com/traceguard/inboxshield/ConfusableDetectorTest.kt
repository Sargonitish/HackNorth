package com.traceguard.inboxshield

import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.rules.ConfusableDetector
import com.traceguard.inboxshield.domain.rules.MessageNormalizer
import com.traceguard.inboxshield.domain.rules.OnDevicePreChecker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfusableDetectorTest {

    @Test
    fun detectsCyrillicHomoglyphDomainAndSender() {
        assertTrue(ConfusableDetector.hasMixedScript("аррlе.com"))
        assertEquals("paypal", ConfusableDetector.skeleton("рaypa1"))
        val norm = MessageNormalizer.normalize(
            RawIncomingMessage(
                source = MessageSource.EMAIL,
                app = "Gmail",
                sender = "support@рaypal.com",
                title = "Verify",
                body = "Sign in at https://аррlе.com/login",
                timestampMillis = 1_000L
            )
        )
        assertTrue("MIXED_SCRIPT_SENDER" in norm.obfuscationFlags)
        val res = OnDevicePreChecker.evaluate(norm)
        assertEquals(RiskVerdict.BLOCKED, res.verdict)
    }

    @Test
    fun allowsLegitimateTamilAndEnglishMixedText() {
        assertFalse(ConfusableDetector.hasMixedScript("வணக்கம் hello"))
        val norm = MessageNormalizer.normalize(
            RawIncomingMessage(
                source = MessageSource.NOTIFICATION,
                app = "WhatsApp",
                sender = "Priya",
                title = "Schedule",
                body = "வணக்கம், today 10am meeting in Ward B.",
                timestampMillis = 1_000L
            )
        )
        val res = OnDevicePreChecker.evaluate(norm)
        assertEquals(RiskVerdict.SAFE, res.verdict)
    }
}
