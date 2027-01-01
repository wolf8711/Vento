package com.vento.vpn.core.routing

import android.content.Context

enum class AppRoutingMode {
    ALL, INCLUDE, EXCLUDE
}

data class AppRoutingSettings(
    val mode: AppRoutingMode = AppRoutingMode.ALL,
    val packages: Set<String> = emptySet(),
    val directCidrs: List<String> = emptyList(),
    val proxyCidrs: List<String> = emptyList(),
    // Invalid persisted data stays invalid until an explicit reset; do not
    // interpret damaged policy as unrestricted VPN or empty CIDR lists.
    val valid: Boolean = true
) {
    fun requireValid(): AppRoutingSettings {
        check(valid) { "Повреждены правила маршрутизации VPN. Проверьте настройки." }
        return this
    }
}

class AppRoutingStore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun load(): AppRoutingSettings = try {
        decode(prefs.all)
    } catch (_: Exception) {
        AppRoutingSettings(valid = false)
    }

    /** Explicit reset only; never overwrite a restored valid policy. */
    fun resetInvalid(): AppRoutingSettings = synchronized(writeLock) {
        val current = load()
        if (current.valid) return@synchronized current
        check(prefs.edit().remove(KEY_MODE).remove(KEY_PACKAGES)
            .remove(KEY_DIRECT_CIDRS).remove(KEY_PROXY_CIDRS).commit()) {
            "Не удалось сбросить правила маршрутизации"
        }
        load().requireValid()
    }

    private fun editor(settings: AppRoutingSettings): android.content.SharedPreferences.Editor {
        settings.requireValid()
        require(settings.packages.all { it.isNotBlank() && it == it.trim() })
        val directCidrs = CidrRouting.parseLines(settings.directCidrs.joinToString("\n"))
        val proxyCidrs = CidrRouting.parseLines(settings.proxyCidrs.joinToString("\n"))
        return prefs.edit()
            .putString(KEY_MODE, settings.mode.name)
            .putStringSet(KEY_PACKAGES, settings.packages.toSet())
            .putString(KEY_DIRECT_CIDRS, directCidrs.joinToString("\n"))
            .putString(KEY_PROXY_CIDRS, proxyCidrs.joinToString("\n"))
    }

    fun save(settings: AppRoutingSettings) = synchronized(writeLock) {
        editor(settings).apply()
    }

    /** Save one complete user-confirmed draft. A stale UI cannot replace restored
     * settings or a new invalid snapshot. Call on an IO dispatcher. */
    fun replaceIfCurrent(expected: AppRoutingSettings, next: AppRoutingSettings): Boolean = synchronized(writeLock) {
        expected.requireValid()
        next.requireValid()
        require(next.mode != AppRoutingMode.INCLUDE || next.packages.isNotEmpty())
        val current = load()
        if (current != expected) return@synchronized false
        if (next == current) return@synchronized true
        val update = editor(next)
        if (!update.commit()) {
            // SharedPreferences may already have updated its in-memory map.
            // Best-effort restore the previous policy in the same process;
            // the caller must not report a successful durable save.
            editor(current).commit()
            error("Не удалось сохранить правила маршрутизации")
        }
        true
    }

    companion object {
        private val writeLock = Any()
        private const val PREFS = "vento_app_routing"
        private const val KEY_MODE = "mode"
        private const val KEY_PACKAGES = "packages"
        private const val KEY_DIRECT_CIDRS = "direct_cidrs"
        private const val KEY_PROXY_CIDRS = "proxy_cidrs"

        internal fun decode(raw: Map<String, *>): AppRoutingSettings = try {
            fun string(key: String, default: String): String =
                if (!raw.containsKey(key)) default else raw[key] as? String ?: error("invalid")
            val mode = AppRoutingMode.valueOf(string(KEY_MODE, AppRoutingMode.ALL.name))
            val packages = if (!raw.containsKey(KEY_PACKAGES)) emptySet() else {
                val values = raw[KEY_PACKAGES] as? Set<*> ?: error("invalid")
                values.map { v ->
                    val name = v as? String ?: error("invalid")
                    require(name.isNotBlank() && name == name.trim())
                    name
                }.toSet()
            }
            AppRoutingSettings(mode, packages,
                CidrRouting.parseLines(string(KEY_DIRECT_CIDRS, "")),
                CidrRouting.parseLines(string(KEY_PROXY_CIDRS, "")))
        } catch (_: Exception) {
            // Corrupt values, including package names and CIDRs, must not
            // appear in log/UI messages or silently become an all-app policy.
            AppRoutingSettings(valid = false)
        }
    }
}
