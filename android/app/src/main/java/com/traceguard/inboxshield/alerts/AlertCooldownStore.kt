package com.traceguard.inboxshield.alerts

import android.content.Context
import com.traceguard.inboxshield.domain.model.RiskVerdict
import dagger.hilt.android.qualifiers.ApplicationContext
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

data class AlertDecision(
    val shouldNotify: Boolean,
    val shouldBuzz: Boolean,
    val hitCount: Int,
    val isEscalation: Boolean
)

@Singleton
class AlertCooldownStore @Inject constructor(
    @ApplicationContext context: Context
) {
    private val prefs = context.getSharedPreferences("inbox_shield_alert_state", Context.MODE_PRIVATE)
    private val recentBuckets = ConcurrentHashMap<String, BucketState>()

    private data class BucketState(
        val firstSeenMs: Long,
        val lastAlertMs: Long,
        val count: Int,
        val highestVerdict: RiskVerdict,
        val primaryCategory: String
    )

    fun isSenderMuted(canonicalSender: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val expiry = prefs.getLong("mute_${canonicalSender.lowercase()}", 0L)
        if (expiry <= 0L) return false
        if (nowMs >= expiry) {
            prefs.edit().remove("mute_${canonicalSender.lowercase()}").apply()
            return false
        }
        return true
    }

    fun muteSender24h(canonicalSender: String, nowMs: Long = System.currentTimeMillis()) {
        val expiry = nowMs + 86_400_000L
        prefs.edit().putLong("mute_${canonicalSender.lowercase()}", expiry).apply()
    }

    fun isAllowlisted(packageName: String, senderDomain: String): Boolean {
        val key = "${packageName.lowercase()}|${senderDomain.lowercase()}"
        val set = prefs.getStringSet(KEY_ALLOWLIST, emptySet()) ?: emptySet()
        return key in set
    }

    fun allowlistSender(packageName: String, senderDomain: String) {
        val key = "${packageName.lowercase()}|${senderDomain.lowercase()}"
        val current = (prefs.getStringSet(KEY_ALLOWLIST, emptySet()) ?: emptySet()).toMutableSet()
        current.add(key)
        prefs.edit().putStringSet(KEY_ALLOWLIST, current).apply()
    }

    fun evaluate(
        canonicalSender: String,
        primaryCategory: String,
        verdict: RiskVerdict,
        cooldownMs: Long = 600_000L,
        nowMs: Long = System.currentTimeMillis()
    ): AlertDecision {
        if (verdict == RiskVerdict.SAFE) {
            return AlertDecision(shouldNotify = false, shouldBuzz = false, hitCount = 0, isEscalation = false)
        }
        if (isSenderMuted(canonicalSender, nowMs)) {
            return AlertDecision(shouldNotify = false, shouldBuzz = false, hitCount = 0, isEscalation = false)
        }

        val key = "${canonicalSender.lowercase()}|$primaryCategory"
        val prev = recentBuckets[key]
        if (prev == null || nowMs - prev.firstSeenMs > cooldownMs) {
            recentBuckets[key] = BucketState(
                firstSeenMs = nowMs,
                lastAlertMs = nowMs,
                count = 1,
                highestVerdict = verdict,
                primaryCategory = primaryCategory
            )
            return AlertDecision(shouldNotify = true, shouldBuzz = true, hitCount = 1, isEscalation = false)
        }

        val escalated = (verdict == RiskVerdict.BLOCKED && prev.highestVerdict != RiskVerdict.BLOCKED) ||
            (primaryCategory in HIGH_ESCALATION_CATEGORIES && prev.primaryCategory != primaryCategory)
        val newCount = prev.count + 1
        recentBuckets[key] = prev.copy(
            lastAlertMs = if (escalated) nowMs else prev.lastAlertMs,
            count = newCount,
            highestVerdict = if (verdict == RiskVerdict.BLOCKED) RiskVerdict.BLOCKED else prev.highestVerdict
        )

        return AlertDecision(
            shouldNotify = true,
            shouldBuzz = escalated,
            hitCount = newCount,
            isEscalation = escalated
        )
    }

    fun resetForTest() {
        recentBuckets.clear()
        prefs.edit().clear().apply()
    }

    companion object {
        private const val KEY_ALLOWLIST = "allowlisted_senders"
        private val HIGH_ESCALATION_CATEGORIES = setOf("PROMPT_INJECTION", "OTP_THEFT")
    }
}
