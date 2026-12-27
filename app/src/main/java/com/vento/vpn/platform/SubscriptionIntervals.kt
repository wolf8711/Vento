package com.vento.vpn.platform

import android.content.SharedPreferences

internal fun refreshIntervalHours(provider: Long?, custom: Boolean, saved: Long): Long =
    (if (custom) saved else provider?.takeIf { it > 0 } ?: 6L).coerceIn(1L, 720L)

/** Every import path updates provider metadata, including when a manual override is in use. */
internal fun recordProviderInterval(
    prefs: SharedPreferences, editor: SharedPreferences.Editor, key: String, hours: Long?
) {
    val provider = hours?.takeIf { it > 0 }?.coerceAtMost(720L)
    if (provider == null) editor.remove("provider_interval_hours_$key")
    else editor.putLong("provider_interval_hours_$key", provider)
    val custom = prefs.getBoolean("custom_interval_hours_$key", false)
    editor.putLong("interval_hours_$key", refreshIntervalHours(provider, custom, prefs.getLong("interval_hours_$key", 6L)))
}

/** Periodic work can run immediately after enqueue/update. Never redownload a
 * just-imported source before its configured interval, including on app launch. */
internal fun refreshDelayMillis(now: Long, lastUpdated: Long, intervalHours: Long): Long {
    if (lastUpdated <= 0L || lastUpdated > now) return 0L
    val intervalMillis = intervalHours.coerceIn(1L, 720L) * 3_600_000L
    return (intervalMillis - (now - lastUpdated)).coerceAtLeast(0L)
}
