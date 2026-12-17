package com.traceguard.inboxshield

import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.rules.MessageNormalizer
import com.traceguard.inboxshield.domain.rules.OnDevicePreChecker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IndiaDltAnalyzerTest {

    @Test
    fun genuineBankTransactionalOtpIsSafe() {
        val norm = MessageNormalizer.normalize(
            RawIncomingMessage(
                source = MessageSource.SMS,
                app = "Messages",
                sender = "AD-ICICIB-T",
                title = "",
                body = "481920 is your OTP for INR 1250 at MedPlus. Never share this OTP.",
                timestampMillis = 1_000L
            )
        )
        val res = OnDevicePreChecker.evaluate(norm)
        assertEquals(RiskVerdict.SAFE, res.verdict)
    }

    @Test
    fun promoHeaderOrMobileSendingBankKycIsFlagged() {
        val promo = MessageNormalizer.normalize(
            RawIncomingMessage(
                source = MessageSource.SMS,
                app = "Messages",
                sender = "JM-HDFCBK-P",
                title = "",
                body = "Your HDFC KYC is suspended. Verify at https://hdfc-kyc.example.test",
                timestampMillis = 1_000L
            )
        )
        assertEquals(RiskVerdict.BLOCKED, OnDevicePreChecker.evaluate(promo).verdict)
        assertTrue("DLT_PROMO_SPOOF" in OnDevicePreChecker.evaluate(promo).matchedRules)

        val mobile = MessageNormalizer.normalize(
            RawIncomingMessage(
                source = MessageSource.SMS,
                app = "Messages",
                sender = "+919876543210",
                title = "",
                body = "SBI account blocked due to pending KYC. Update now.",
                timestampMillis = 1_000L
            )
        )
        assertEquals(RiskVerdict.BLOCKED, OnDevicePreChecker.evaluate(mobile).verdict)
        assertTrue("DLT_MOBILE_SPOOF" in OnDevicePreChecker.evaluate(mobile).matchedRules)
    }

    @Test
    fun upiCollectRefundScamIsBlocked() {
        val norm = MessageNormalizer.normalize(
            RawIncomingMessage(
                source = MessageSource.NOTIFICATION,
                app = "WhatsApp",
                sender = "Refund Desk",
                title = "Cashback",
                body = "Receive INR 2500 cashback: enter UPI PIN on upi://pay?pa=scam@upi",
                timestampMillis = 1_000L
            )
        )
        val res = OnDevicePreChecker.evaluate(norm)
        assertEquals(RiskVerdict.BLOCKED, res.verdict)
        assertTrue("INDIA_UPI_COLLECT_SCAM" in res.matchedRules)
    }
}
