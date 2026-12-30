package com.vento.vpn.ui

/** Local metadata only. Untrusted counters cannot wrap around or hide expiry. */
internal object SubscriptionWarningPolicy {
    val choices = listOf(1, 3, 5, 7)
    const val DEFAULT_DAYS = 7
    const val KEY = "subscription_warning_days"
    fun days(value: Int): Int = value.takeIf { it in choices } ?: DEFAULT_DAYS

    data class Warning(val expired: Boolean, val remainingSeconds: Long?, val quotaExhausted: Boolean, val quotaLow: Boolean) {
        val present: Boolean get() = expired || remainingSeconds != null || quotaExhausted || quotaLow
    }

    fun evaluate(nowSeconds: Long, expireSeconds: Long, total: Long, upload: Long, download: Long, leadDays: Int): Warning {
        val now = nowSeconds.coerceAtLeast(0)
        val expired = expireSeconds > 0 && expireSeconds <= now
        // Difference is safe because both operands are nonnegative and expire > now.
        val upcoming = if (expireSeconds > now && expireSeconds - now <= days(leadDays) * 86_400L)
            expireSeconds - now else null
        // Subtract bounded nonnegative counters separately; never add two Longs.
        val afterUpload = if (total > 0) total - upload.coerceIn(0, total) else 0
        val remaining = afterUpload - download.coerceIn(0, afterUpload)
        val exhausted = total > 0 && remaining == 0L
        val low = total > 0 && remaining > 0 && remaining <= total / 10
        return Warning(expired, upcoming, exhausted, low)
    }
}
