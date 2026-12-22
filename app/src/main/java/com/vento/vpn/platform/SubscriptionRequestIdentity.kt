package com.vento.vpn.platform

import android.content.Context
import android.os.Build
import com.vento.vpn.BuildConfig
import java.util.Locale
import java.util.UUID

/**
 * Vento subscription request identity.
 *
 * Keep one stable random UUIDv4 per app installation for providers that
 * support device identification. It is not derived from hardware identifiers.
 */
object SubscriptionRequestIdentity {
    private const val PREFS = "vento_subscription_identity"
    private const val KEY_HWID = "hwid"
    private const val INCY_COMPAT_VERSION = "4.0.8"

    data class UserAgentOption(val label: String, val value: String)

    fun userAgentOptions(): List<UserAgentOption> = listOf(
        UserAgentOption("Vento (по умолчанию)", "Vento-android/${BuildConfig.VERSION_NAME}"),
        UserAgentOption("v2rayNG", "v2rayNG/1.10.0"),
        UserAgentOption("Happ (совместимость)", "Happ/4.13.0"),
        UserAgentOption("INCY (совместимость)", "INCY/$INCY_COMPAT_VERSION/android"),
        UserAgentOption("Hiddify", "Hiddify/2.5.7"),
        UserAgentOption("Karing", "Karing/1.1"),
        UserAgentOption("Streisand", "Streisand"),
        UserAgentOption("sing-box", "sing-box/1.12.0"),
        UserAgentOption("Mihomo / Clash", "mihomo/1.19.35")
    )

    fun userAgent(context: Context): String {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val selected = prefs.getString("user_agent", null)
        val options = userAgentOptions()
        // Preserve the user's INCY compatibility choice across the UA format/version update.
        val migratedSelection = if (selected == "INCY/3.3.1") {
            options.first { it.label.startsWith("INCY") }.value
        } else selected
        return options.firstOrNull { it.value == migratedSelection }?.value
            ?: options.first().value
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
        val selectedAgent = userAgent(context)
        val result = linkedMapOf("User-Agent" to selectedAgent)
        // Device metadata is opt-out and uses only a random install UUID plus
        // non-unique Android model/version fields. Locale is device metadata too.
        val sendDeviceMetadata = prefs.getBoolean("send_hwid", true)
        if (sendDeviceMetadata) {
            result["x-hwid"] = hwid
            result["x-device-os"] = "android"
            result["x-ver-os"] = Build.VERSION.RELEASE.orEmpty().take(100)
            result["x-device-model"] = Build.MODEL.orEmpty().take(100)
            if (selectedAgent.startsWith("INCY/", ignoreCase = true)) {
                // INCY documents X-Device-ID as an Android alias for x-hwid.
                result["X-Device-ID"] = hwid
            }
        }
        if (selectedAgent.startsWith("INCY/", ignoreCase = true)) {
            result["x-app-version"] = INCY_COMPAT_VERSION
            result["x-client"] = "INCY"
            // Locale is device metadata too; honor the same opt-out as HWID/model headers.
            if (sendDeviceMetadata) {
                val locale = Locale.getDefault().toLanguageTag().take(35)
                result["Accept-Language"] = locale
                result["x-device-locale"] = locale
            }
        }
        return result
    }
}
