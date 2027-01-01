package com.vento.vpn.core.routing

import android.content.Context

enum class AppRoutingMode {
    ALL, INCLUDE, EXCLUDE
}

data class AppRoutingSettings(
    val mode: AppRoutingMode = AppRoutingMode.ALL,
    val packages: Set<String> = emptySet(),
    val directCidrs: List<String> = emptyList(),
    val proxyCidrs: List<String> = emptyList()
)

class AppRoutingStore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun load(): AppRoutingSettings {
        val mode = runCatching {
            AppRoutingMode.valueOf(prefs.getString(KEY_MODE, AppRoutingMode.ALL.name) ?: AppRoutingMode.ALL.name)
        }.getOrDefault(AppRoutingMode.ALL)
        // Preserve the saved policy exactly. In particular a missing INCLUDE
        // package must not silently disappear and become unprotected if Android
        // reinstalls it later. The native startup preflight rejects invalid
        // active lists; the UI allows explicit removal of an unavailable entry.
        val selected = prefs.getStringSet(KEY_PACKAGES, emptySet())?.toSet().orEmpty()
        return AppRoutingSettings(
            mode = mode,
            packages = selected,
            directCidrs = CidrRouting.parseStored(prefs.getString(KEY_DIRECT_CIDRS, null)),
            proxyCidrs = CidrRouting.parseStored(prefs.getString(KEY_PROXY_CIDRS, null))
        )
    }

    fun save(settings: AppRoutingSettings) {
        val directCidrs = CidrRouting.parseLines(settings.directCidrs.joinToString("\n"))
        val proxyCidrs = CidrRouting.parseLines(settings.proxyCidrs.joinToString("\n"))
        prefs.edit()
            .putString(KEY_MODE, settings.mode.name)
            .putStringSet(KEY_PACKAGES, settings.packages.toSet())
            .putString(KEY_DIRECT_CIDRS, directCidrs.joinToString("\n"))
            .putString(KEY_PROXY_CIDRS, proxyCidrs.joinToString("\n"))
            .apply()
    }

    companion object {
        private const val PREFS = "vento_app_routing"
        private const val KEY_MODE = "mode"
        private const val KEY_PACKAGES = "packages"
        private const val KEY_DIRECT_CIDRS = "direct_cidrs"
        private const val KEY_PROXY_CIDRS = "proxy_cidrs"
    }
}
