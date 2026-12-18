package com.traceguard.inboxshield

import com.traceguard.inboxshield.domain.rules.IntentUrlExtractor
import com.traceguard.inboxshield.domain.rules.UrlAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkGuardTest {

    @Test
    fun rejectsDangerousSchemesAndOversizedUrls() {
        assertNull(IntentUrlExtractor.validateHttpUrl("javascript:alert(1)"))
        assertNull(IntentUrlExtractor.validateHttpUrl("intent://scan/#Intent;end"))
        assertNull(IntentUrlExtractor.validateHttpUrl("file:///etc/passwd"))
        assertNull(IntentUrlExtractor.validateHttpUrl("content://media/external/1"))
        assertNull(IntentUrlExtractor.validateHttpUrl("https://example.com/" + "a".repeat(2050)))
    }

    @Test
    fun extractsMultipleUrlsAndStripsSensitiveQueryAndFragment() {
        val shared = "Check https://example.com/reset?token=secret123#frag and http://hdfcbnak.com/login"
        val urls = IntentUrlExtractor.extractAllFromText(shared)
        assertEquals(2, urls.size)
        assertEquals("https://example.com/reset", IntentUrlExtractor.stripQueryAndFragment(urls[0]))
    }

    @Test
    fun urlAnalyzerFlagsUserinfoPunycodeAndBareIp() {
        assertTrue("USERINFO_TRAP" in UrlAnalyzer.analyze("https://google.com@evil.com/login").flags)
        assertTrue("PUNYCODE_IDN" in UrlAnalyzer.analyze("https://xn--pple-43d.com/").flags)
        assertTrue("RAW_OR_ENCODED_IP" in UrlAnalyzer.analyze("http://192.0.2.44/verify").flags)
    }
}
