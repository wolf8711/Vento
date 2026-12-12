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

    fun userAgent(): String = "Vento-android/${BuildConfig.VERSION_NAME}"

    fun headers(context: Context): Map<String, String> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val hwid = prefs.getString(KEY_HWID, null)
            ?.takeIf { runCatching { UUID.fromString(it).toString() == it }.getOrDefault(false) }
            ?: UUID.randomUUID().toString().lowercase().also {
                prefs.edit().putString(KEY_HWID, it).apply()
            }
        val result = linkedMapOf("User-Agent" to userAgent())
        // Match current LxBox behavior: an unset preference enables the
        // stable install UUID and Android device metadata. An explicit false
        // remains an opt-out for providers that do not require device identity.
        if (prefs.getBoolean("send_hwid", true)) {
            result["x-hwid"] = hwid
            result["x-device-os"] = "android"
            result["x-ver-os"] = Build.VERSION.RELEASE.orEmpty().take(100)
            result["x-device-model"] = Build.MODEL.orEmpty().take(100)
        }
        return result
    }
}
