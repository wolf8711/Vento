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
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun load(): AppRoutingSettings {
        val mode = runCatching {
            AppRoutingMode.valueOf(prefs.getString(KEY_MODE, AppRoutingMode.ALL.name) ?: AppRoutingMode.ALL.name)
        }.getOrDefault(AppRoutingMode.ALL)
        val installed = prefs.getStringSet(KEY_PACKAGES, emptySet())?.filter { packageName ->
            runCatching { appContext.packageManager.getApplicationInfo(packageName, 0) }.isSuccess
        }?.toSet().orEmpty()
        return AppRoutingSettings(mode, installed)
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
