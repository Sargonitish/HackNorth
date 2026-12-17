package com.traceguard.inboxshield

import com.traceguard.inboxshield.data.remote.GmailBodyDto
import com.traceguard.inboxshield.data.remote.GmailHeaderDto
import com.traceguard.inboxshield.data.remote.GmailMessageDto
import com.traceguard.inboxshield.data.remote.GmailPayloadDto
import com.traceguard.inboxshield.data.remote.GmailPayloadParser
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Base64

class GmailParserTest {

    @Test
    fun extractsPlainTextPartAndHeaders() {
        val encoded = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("Please review the ward schedule.".toByteArray(Charsets.UTF_8))

        val dto = GmailMessageDto(
            id = "msg_1",
            internalDate = "1700000000000",
            snippet = "fallback snippet",
            payload = GmailPayloadDto(
                mimeType = "multipart/alternative",
                headers = listOf(
                    GmailHeaderDto("From", "priya@hospital.test"),
                    GmailHeaderDto("Subject", "Ward Schedule")
                ),
                parts = listOf(
                    GmailPayloadDto(
                        mimeType = "text/plain",
                        body = GmailBodyDto(data = encoded)
                    )
                )
            )
        )

        assertEquals("priya@hospital.test", GmailPayloadParser.header(dto.payload, "from"))
        assertEquals("Ward Schedule", GmailPayloadParser.header(dto.payload, "subject"))
        assertEquals("Please review the ward schedule.", GmailPayloadParser.extractPlainBody(dto))
    }
}
