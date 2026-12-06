package com.vento.vpn.core.routing

import android.content.Context

enum class AppRoutingMode {
    ALL, INCLUDE, EXCLUDE
}

data class AppRoutingSettings(
    val mode: AppRoutingMode = AppRoutingMode.ALL,
    val packages: Set<String> = emptySet()
)

class AppRoutingStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun load(): AppRoutingSettings {
        val mode = runCatching {
            AppRoutingMode.valueOf(prefs.getString(KEY_MODE, AppRoutingMode.ALL.name) ?: AppRoutingMode.ALL.name)
        }.getOrDefault(AppRoutingMode.ALL)
        return AppRoutingSettings(mode, prefs.getStringSet(KEY_PACKAGES, emptySet())?.toSet().orEmpty())
    }

    fun save(settings: AppRoutingSettings) {
        prefs.edit()
            .putString(KEY_MODE, settings.mode.name)
            .putStringSet(KEY_PACKAGES, settings.packages.toSet())
            .apply()
    }

    companion object {
        private const val PREFS = "vento_app_routing"
        private const val KEY_MODE = "mode"
        private const val KEY_PACKAGES = "packages"
    }
}
