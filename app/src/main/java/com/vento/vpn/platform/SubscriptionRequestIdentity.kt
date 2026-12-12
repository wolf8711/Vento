package com.vento.vpn.platform

import android.content.Context
import android.os.Build
import java.util.UUID

/**
 * Stable per-install identity used only for subscription HTTP requests.
 * It is not an IMEI, serial number, Android ID, or hardware fingerprint.
 */
object SubscriptionRequestIdentity {
    private const val PREFS = "vento_subscription_identity"
    private const val KEY_HWID = "hwid"

    fun headers(context: Context): Map<String, String> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val hwid = prefs.getString(KEY_HWID, null)?.takeIf { it.matches(Regex("[0-9a-f]{32}")) }
            ?: UUID.randomUUID().toString().replace("-", "").lowercase().also {
                prefs.edit().putString(KEY_HWID, it).apply()
            }
        return mapOf(
            "x-hwid" to hwid,
            "x-device-os" to "Android",
            "x-ver-os" to Build.VERSION.RELEASE.orEmpty().take(100),
            "x-device-model" to Build.MODEL.orEmpty().take(100)
        )
    }
}
