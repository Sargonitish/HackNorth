package com.traceguard.inboxshield

import com.traceguard.inboxshield.alerts.ThreatAlertNotifier
import org.junit.Assert.assertEquals
import org.junit.Test

class ThreatAlertNotifierTest {

    @Test
    fun defangsUrlsSoNotificationsNeverExposeClickablePhishingLinks() {
        assertEquals(
            "hxxps://evil[.]example/login",
            ThreatAlertNotifier.defangUrl("https://evil.example/login")
        )
        assertEquals(
            "hxxp://192[.]0[.]2[.]1/apk",
            ThreatAlertNotifier.defangUrl("http://192.0.2.1/apk")
        )
    }
}
