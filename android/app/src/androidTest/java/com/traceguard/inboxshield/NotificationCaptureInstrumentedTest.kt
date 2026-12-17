package com.traceguard.inboxshield

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.traceguard.inboxshield.data.local.AppDatabase
import com.traceguard.inboxshield.data.repository.MessageRepository
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.usecase.IngestMessageUseCase
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NotificationCaptureInstrumentedTest {

    private lateinit var db: AppDatabase
    private lateinit var repository: MessageRepository
    private lateinit var ingest: IngestMessageUseCase

    @Before
    fun setup() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        repository = MessageRepository(db.messageDao())
        ingest = IngestMessageUseCase(repository)
    }

    @After
    fun teardown() {
        db.close()
    }

    @Test
    fun fakeNotificationReachesFeedWithRiskVerdict() = runBlocking {
        val fakeNotification = RawIncomingMessage(
            source = MessageSource.NOTIFICATION,
            app = "WhatsApp",
            sender = "Bank Alert",
            title = "KYC Suspended",
            body = "Your account is suspended due to pending KYC. Verify at https://bit.ly/fake-kyc",
            timestampMillis = System.currentTimeMillis()
        )

        val saved = ingest(fakeNotification)
        assertNotNull(saved)

        val feed = repository.observeActiveMessages().first()
        assertEquals(1, feed.size)
        assertEquals("Bank Alert", feed.first().sender)
        assertEquals(MessageSource.NOTIFICATION, feed.first().source)
        assertEquals(RiskVerdict.BLOCKED, feed.first().verdict)
    }
}
