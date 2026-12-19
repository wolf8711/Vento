package com.vento.vpn.core.diagnostics

import android.content.Context
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Bounded, secret-free diagnostic event log visible in the app. */
class DiagnosticsStore(context: Context) {
    private val prefs = context.getSharedPreferences("vento_diagnostics", Context.MODE_PRIVATE)

    @Synchronized fun add(event: String) {
        val safe = event
            .replace(Regex("(?i)(vless|vmess|trojan|ss|ssr|hysteria2?|tuic|wireguard|wg)://[^\\s]+"), "$1://[скрыто]")
            .replace(Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}"), "[UUID скрыт]")
            .replace(
                Regex("(?i)(uuid|password|passwd|token|secret|public[_-]?key|private[_-]?key|session[_-]?key|seq[_-]?key|x[_-]?padding[_-]?key|authorization|cookie|pbk|sid)([\\s:=]+)([^\\s,;\\\"}]+)"),
                "$1$2<скрыто>"
            )
            .take(240)
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        val old = prefs.getString(KEY, "").orEmpty().lines().filter { it.isNotBlank() }
        prefs.edit().putString(KEY, (old + "$stamp  $safe").takeLast(300).joinToString("\n")).apply()
    }

    fun read(): String = prefs.getString(KEY, "").orEmpty()
    fun clear() { prefs.edit().remove(KEY).apply() }

    companion object { private const val KEY = "events" }
}
