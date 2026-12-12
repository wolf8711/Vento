package com.vento.vpn.platform

import android.content.Context
import android.os.Build
import com.vento.vpn.BuildConfig
import java.util.UUID

/**
 * LxBox-compatible subscription fetch identity.
 *
 * Subscription panels commonly gate the real node list by User-Agent and
 * Remnawave-style HWID headers. Keep one stable UUIDv4 per app installation.
 * This is not an IMEI, serial number, Android ID, or hardware fingerprint.
 */
object SubscriptionRequestIdentity {
    private const val PREFS = "vento_subscription_identity"
    private const val KEY_HWID = "hwid"

    fun userAgent(): String = "LxBox-android/${BuildConfig.VERSION_NAME}"

    fun headers(context: Context): Map<String, String> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val hwid = prefs.getString(KEY_HWID, null)
            ?.takeIf { runCatching { UUID.fromString(it).toString() == it }.getOrDefault(false) }
            ?: UUID.randomUUID().toString().lowercase().also {
                prefs.edit().putString(KEY_HWID, it).apply()
            }
        return mapOf(
            "User-Agent" to userAgent(),
            "x-hwid" to hwid,
            "x-device-os" to "android",
            "x-ver-os" to Build.VERSION.RELEASE.orEmpty().take(100),
            "x-device-model" to Build.MODEL.orEmpty().take(100)
        )
    }
}
