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

    data class UserAgentOption(val label: String, val value: String)

    fun userAgentOptions(): List<UserAgentOption> = listOf(
        UserAgentOption("Vento (по умолчанию)", "Vento-android/${BuildConfig.VERSION_NAME}"),
        UserAgentOption("LxBox (проверка совместимости)", "LxBox-android/${BuildConfig.VERSION_NAME}"),
        UserAgentOption("v2rayNG", "v2rayNG/1.10.0"),
        UserAgentOption("Happ", "Happ/3.5.0"),
        UserAgentOption("Hiddify", "Hiddify/2.5.7"),
        UserAgentOption("Karing", "Karing/1.1"),
        UserAgentOption("Streisand", "Streisand"),
        UserAgentOption("sing-box", "sing-box/1.12.0")
    )

    fun userAgent(context: Context): String {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val selected = prefs.getString("user_agent", null)
        return userAgentOptions().firstOrNull { it.value == selected }?.value
            ?: userAgentOptions().first().value
    }

    fun userAgentLabel(context: Context): String {
        val value = userAgent(context)
        return userAgentOptions().firstOrNull { it.value == value }?.label ?: "Vento"
    }

    fun setUserAgent(context: Context, value: String) {
        val allowed = userAgentOptions().any { it.value == value }
        require(allowed) { "Неизвестный User-Agent" }
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString("user_agent", value).apply()
    }

    fun headers(context: Context): Map<String, String> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val hwid = prefs.getString(KEY_HWID, null)
            ?.takeIf { runCatching { UUID.fromString(it).toString() == it }.getOrDefault(false) }
            ?: UUID.randomUUID().toString().lowercase().also {
                prefs.edit().putString(KEY_HWID, it).apply()
            }
        val result = linkedMapOf("User-Agent" to userAgent(context))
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
