package com.traceguard.inboxshield

import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.rules.MessageNormalizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MessageNormalizerTest {

    @Test
    fun stripsControlAndZeroWidthCharacters() {
        val dirty = "He\u200Bllo\u0007 \uFEFFWorld\r\nNext   line"
        val cleaned = MessageNormalizer.cleanText(dirty)
        assertFalse(cleaned.contains('\u200B'))
        assertFalse(cleaned.contains('\u0007'))
        assertFalse(cleaned.contains('\uFEFF'))
        assertEquals("Hello World\nNext line", cleaned)
    }

    @Test
    fun detectsUnicodeTagCharsAndBidiOverride() {
        val hiddenTag = "\uDB40\uDC49\uDB40\uDC67" // U+E0049, U+E0067
        val bidi = "\u202Egpj.exe"
        val norm = MessageNormalizer.normalize(
            RawIncomingMessage(
                source = MessageSource.EMAIL,
                app = "Gmail",
                sender = "attacker@evil.test",
                title = "Note",
                body = "Hello $hiddenTag $bidi",
                timestampMillis = 1_000L
            )
        )
        assertTrue("HIDDEN_UNICODE_TAGS" in norm.obfuscationFlags)
        assertTrue("BIDI_OVERRIDE" in norm.obfuscationFlags)
    }

    @Test
    fun extractsDistinctUrlsWithoutTrailingPunctuation() {
        val raw = RawIncomingMessage(
            source = MessageSource.SMS,
            app = "Messages",
            sender = "Test",
            title = "Check https://example.test/a.",
            body = "Also visit https://bit.ly/demo, or https://example.test/a!",
            timestampMillis = 1_000L
        )
        val normalized = MessageNormalizer.normalize(raw)
        assertEquals(
            listOf("https://example.test/a", "https://bit.ly/demo"),
            normalized.extractedUrls
        )
    }
}
