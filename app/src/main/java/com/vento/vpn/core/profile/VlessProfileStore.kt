package com.vento.vpn.core.profile

import android.content.Context

/**
 * Small persistent store for the currently selected VLESS share link.
 * The raw link stays in private app preferences and is never logged.
 */
class VlessProfileStore(context: Context) {
    private val preferences = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)

    @Synchronized
    fun save(link: String): VlessProfile {
        val profile = VlessUriParser.parse(link)
        check(preferences.edit().putString(KEY_LINK, link.trim()).commit()) {
            "Не удалось сохранить VLESS-профиль"
        }
        return profile
    }

    @Synchronized
    fun selected(): VlessProfile? {
        val link = preferences.getString(KEY_LINK, null) ?: return null
        return try {
            VlessUriParser.parse(link)
        } catch (_: VlessParseException) {
            null
        }
    }

    @Synchronized
    fun clear() {
        preferences.edit().remove(KEY_LINK).commit()
    }

    companion object {
        private const val PREFERENCES = "vento_profiles"
        private const val KEY_LINK = "selected_vless_link"
    }
}
