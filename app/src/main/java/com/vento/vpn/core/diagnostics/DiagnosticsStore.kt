package com.vento.vpn.core.diagnostics

import android.content.Context
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Bounded, secret-free diagnostic event log visible in the app. */
class DiagnosticsStore(context: Context) {
    private val prefs = context.getSharedPreferences("vento_diagnostics", Context.MODE_PRIVATE)

    fun add(event: String) = synchronized(LOCK) {
        val safe = event
            .replace(SHARE_URI_PATTERN, "$1://[скрыто]")
            .replace(UUID_PATTERN, "[UUID скрыт]")
            .replace(
                SECRET_PATTERN,
                "$1$2<скрыто>"
            )
            .take(240)
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        val old = prefs.getString(KEY, "").orEmpty().lines().filter { it.isNotBlank() }
        val entry = "$stamp  $safe"
        val editor = prefs.edit().putString(KEY, (old + entry).takeLast(300).joinToString("\n"))
        // Keep import structure separately: verbose native logs can fill 300 lines in seconds.
        if (safe.startsWith("HOME_IMPORT") || safe.startsWith("HOME_REFRESH") ||
            safe.startsWith("PROFILE_IMPORT") || safe.startsWith("SUBSCRIPTION_FORMAT")) {
            val important = prefs.getString(IMPORT_KEY, "").orEmpty().lines().filter { it.isNotBlank() }
            editor.putString(IMPORT_KEY, (important + entry).takeLast(50).joinToString("\n"))
        }
        editor.apply()
    }

    fun read(): String = synchronized(LOCK) {
        val recentImports = prefs.getString(IMPORT_KEY, "").orEmpty()
        if (recentImports.isBlank()) prefs.getString(KEY, "").orEmpty()
        else "=== Последние события импорта ===\n$recentImports\n=== Журнал VPN ===\n" + prefs.getString(KEY, "").orEmpty()
    }
    fun clear() = synchronized(LOCK) { prefs.edit().remove(KEY).remove(IMPORT_KEY).apply() }

    companion object {
        private val LOCK = Any()
        private val SHARE_URI_PATTERN = Regex("(?i)(vless|vmess|trojan|ss|ssr|hysteria2?|tuic|wireguard|wg)://[^\\s]+")
        private val UUID_PATTERN = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")
        private val SECRET_PATTERN = Regex("(?i)(uuid|password|passwd|token|secret|public[_-]?key|private[_-]?key|session[_-]?key|seq[_-]?key|x[_-]?padding[_-]?key|authorization|cookie|pbk|sid)([\\s:=]+)([^\\s,;\\\"}]+)")
        private const val KEY = "events"
        private const val IMPORT_KEY = "import_events"
    }
}
