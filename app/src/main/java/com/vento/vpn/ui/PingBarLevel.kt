package com.vento.vpn.ui

/** Keep signal tiers independent of Compose layout and drawing. */
internal fun pingBarLevel(value: String?): Int {
    val latency = value?.substringBefore(" ")?.toLongOrNull()
    return when {
        value.isNullOrBlank() || value.startsWith("UDP", ignoreCase = true) -> 0
        value.startsWith("Ошибка", ignoreCase = true) || latency == null -> 1
        latency <= 80L -> 4
        latency <= 150L -> 3
        latency <= 250L -> 2
        else -> 1
    }
}
