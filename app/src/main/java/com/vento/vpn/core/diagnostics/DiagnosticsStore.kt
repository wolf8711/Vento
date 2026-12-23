package com.vento.vpn.core.diagnostics

import android.content.Context
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Used only under the journal lock; bounded even when native callbacks flood the process. */
internal class NativeDiagnosticBuffer(private val capacity: Int = 300) {
    private val entries = ArrayDeque<String>()
    init { require(capacity > 0) }

    fun add(entry: String) {
        if (entries.size == capacity) entries.removeFirst()
        entries.addLast(entry)
    }

    fun drain(): List<String> = entries.toList().also { entries.clear() }
    fun clear() { entries.clear() }
}

/** Bounded, secret-free diagnostic event log visible in the app. */
class DiagnosticsStore(context: Context) {
    private val prefs = context.getSharedPreferences("vento_diagnostics", Context.MODE_PRIVATE)

    fun detailedNativeLogs(): Boolean = prefs.getBoolean("detailed_native_logs", false)
    fun setDetailedNativeLogs(enabled: Boolean) { prefs.edit().putBoolean("detailed_native_logs", enabled).apply() }

    private fun redact(event: String): String = event
        .replace(SHARE_URI_PATTERN, "$1://[скрыто]")
        .replace(UUID_PATTERN, "[UUID скрыт]")
        .replace(SECRET_PATTERN, "$1$2<скрыто>")
        .take(240)

    private fun entry(safe: String): String =
        "${TIME_FORMAT.format(Date())}  $safe"

    // Critical events are persisted immediately, in order after already queued native logs.
    fun add(event: String) = synchronized(LOCK) {
        val safe = redact(event)
        val line = entry(safe)
        val previous = prefs.getString(KEY, "").orEmpty().lines().filter { it.isNotBlank() }
        val editor = prefs.edit().putString(KEY, (previous + nativeBuffer.drain() + line).takeLast(300).joinToString("\n"))
        // Keep import structure separately: verbose native logs can fill 300 lines in seconds.
        if (safe.startsWith("HOME_IMPORT") || safe.startsWith("HOME_REFRESH") ||
            safe.startsWith("PROFILE_IMPORT") || safe.startsWith("SUBSCRIPTION_FORMAT")) {
            val important = prefs.getString(IMPORT_KEY, "").orEmpty().lines().filter { it.isNotBlank() }
            editor.putString(IMPORT_KEY, (important + line).takeLast(50).joinToString("\n"))
        }
        if (safe.startsWith("UI_ACTION") || safe.startsWith("VPN_ACTION") ||
            safe.startsWith("HOME_PING") || safe.startsWith("AUTO:") || safe.startsWith("APK_INSTALL")) {
            val actions = prefs.getString(ACTION_KEY, "").orEmpty().lines().filter { it.isNotBlank() }
            editor.putString(ACTION_KEY, (actions + line).takeLast(70).joinToString("\n"))
        }
        if (safe.startsWith("UI_FRAME")) {
            val reports = prefs.getString(FRAME_KEY, "").orEmpty().lines().filter { it.isNotBlank() }
            editor.putString(FRAME_KEY, (reports + line).takeLast(30).joinToString("\n"))
        }
        editor.apply()
    }

    /** Native debug traffic is batched, avoiding a shared-preferences rewrite for each Go callback. */
    fun addNative(event: String) {
        synchronized(LOCK) {
            nativeBuffer.add(entry(redact(event)))
            if (!nativeFlushScheduled) {
                nativeFlushScheduled = true
                flushExecutor.schedule({
                    synchronized(LOCK) {
                        nativeFlushScheduled = false
                        flushNativeLocked()
                    }
                }, 250L, TimeUnit.MILLISECONDS)
            }
        }
    }

    private fun flushNativeLocked() {
        val batch = nativeBuffer.drain()
        if (batch.isEmpty()) return
        val old = prefs.getString(KEY, "").orEmpty().lines().filter { it.isNotBlank() }
        prefs.edit().putString(KEY, (old + batch).takeLast(300).joinToString("\n")).apply()
    }

    fun read(): String = synchronized(LOCK) {
        flushNativeLocked()
        val recentImports = prefs.getString(IMPORT_KEY, "").orEmpty()
        val frameReports = prefs.getString(FRAME_KEY, "").orEmpty()
        val actions = prefs.getString(ACTION_KEY, "").orEmpty()
        buildString {
            if (actions.isNotBlank()) append("=== Действия подключения, пинга и обновления APK ===\n$actions\n")
            if (frameReports.isNotBlank()) append("=== Замеры плавности ===\n$frameReports\n")
            if (recentImports.isNotBlank()) append("=== Последние события импорта ===\n$recentImports\n")
            if (frameReports.isNotBlank() || recentImports.isNotBlank() || actions.isNotBlank()) append("=== Журнал VPN ===\n")
            append(prefs.getString(KEY, "").orEmpty())
        }
    }

    fun clear() = synchronized(LOCK) {
        nativeBuffer.clear()
        prefs.edit().remove(KEY).remove(IMPORT_KEY).remove(FRAME_KEY).remove(ACTION_KEY).apply()
    }

    companion object {
        private val LOCK = Any()
        private val TIME_FORMAT = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
        private val nativeBuffer = NativeDiagnosticBuffer()
        private val flushExecutor = Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "Vento-diagnostics-flush").apply { isDaemon = true }
        }
        private var nativeFlushScheduled = false
        private val SHARE_URI_PATTERN = Regex("(?i)(vless|vmess|trojan|ss|ssr|hysteria2?|tuic|wireguard|wg)://[^\\s]+")
        private val UUID_PATTERN = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")
        private val SECRET_PATTERN = Regex("(?i)(uuid|password|passwd|token|secret|public[_-]?key|private[_-]?key|session[_-]?key|seq[_-]?key|x[_-]?padding[_-]?key|authorization|cookie|pbk|sid)([\\s:=]+)([^\\s,;\\\"}]+)")
        private const val KEY = "events"
        private const val IMPORT_KEY = "import_events"
        private const val FRAME_KEY = "ui_frame_reports"
        private const val ACTION_KEY = "ui_action_events"
    }
}
