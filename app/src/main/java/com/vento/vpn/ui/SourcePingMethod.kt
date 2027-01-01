package com.vento.vpn.ui

import android.content.SharedPreferences
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.platform.SubscriptionKey
import com.vento.vpn.platform.SubscriptionMutationLock

/** A source preference is independent of the catalog, the global ping and AUTO. */
internal data class SourcePingMethodSnapshot(val url: String, val generation: Long, val method: String)

internal object SourcePingMethodPrefs {
    const val PREFIX = "source_ping_method_"
    const val INHERIT = ""
    val methods = listOf("tcp", "icmp", "proxy_get", "proxy_head")
    fun normalizeGlobal(value: String?): String = value?.takeIf { it in methods } ?: "tcp"
    fun normalizeOverride(value: String?): String = value?.takeIf { it in methods } ?: INHERIT
    fun resolve(global: String?, override: String?, remote: Boolean): String =
        normalizeOverride(override).takeIf { remote && it.isNotEmpty() } ?: normalizeGlobal(global)
    fun key(url: String): String = PREFIX + SubscriptionKey.stable(url)
    fun global(prefs: SharedPreferences): String =
        normalizeGlobal(runCatching { prefs.getString("ping_method", "tcp") }.getOrNull())
    private fun remote(url: String) = url.startsWith("https://", true)
    private fun stored(prefs: SharedPreferences, url: String): String =
        normalizeOverride(runCatching { prefs.getString(key(url), null) }.getOrNull())
    fun effective(prefs: SharedPreferences, url: String, global: String): String =
        resolve(global, stored(prefs, url), remote(url))
    fun capture(prefs: SharedPreferences, url: String): SourcePingMethodSnapshot? {
        if (!remote(url)) return null
        return runCatching {
            synchronized(SubscriptionMutationLock.lock) {
                if (url !in prefs.getStringSet("urls", emptySet()).orEmpty()) null
                else SourcePingMethodSnapshot(url, SubscriptionMutationLock.generation(prefs, url), stored(prefs, url))
            }
        }.getOrNull()
    }
    fun save(prefs: SharedPreferences, snapshot: SourcePingMethodSnapshot, method: String) {
        require(remote(snapshot.url) && (method == INHERIT || method in methods))
        SubscriptionMutationLock.withCurrent(prefs, snapshot.url, snapshot.generation) {
            check(stored(prefs, snapshot.url) == snapshot.method) { "Настройки подписки изменились" }
            val key = key(snapshot.url)
            val previous = prefs.all[key]
            if ((method == INHERIT && previous == null) || (method != INHERIT && previous == method)) return@withCurrent
            val editor = prefs.edit()
            if (method == INHERIT) editor.remove(key) else editor.putString(key, method)
            if (!editor.commit()) {
                // SharedPreferences can change its in-memory map before a failed
                // disk commit. Restore only this field, not other source metadata.
                val rollback = prefs.edit()
                when (previous) {
                    null -> rollback.remove(key)
                    is String -> rollback.putString(key, previous)
                    is Boolean -> rollback.putBoolean(key, previous)
                    is Int -> rollback.putInt(key, previous)
                    is Long -> rollback.putLong(key, previous)
                    is Float -> rollback.putFloat(key, previous)
                    is Set<*> -> rollback.putStringSet(key, previous.filterIsInstance<String>().toSet())
                    else -> error("Неизвестный тип настройки")
                }
                rollback.commit()
                error("Не удалось сохранить метод пинга")
            }
        }
    }
    fun label(value: String): String = when (value) {
        "proxy_get" -> "Proxy GET"
        "proxy_head" -> "Proxy HEAD"
        "icmp" -> "ICMP"
        else -> "TCP"
    }
}

@Composable
internal fun SourcePingMethodDialog(snapshot: SourcePingMethodSnapshot, global: String,
    onDismiss: () -> Unit, onSave: (String) -> Unit
) {
    var selected by remember(snapshot) { mutableStateOf(snapshot.method) }
    val choices = listOf(SourcePingMethodPrefs.INHERIT to "Общий метод (${SourcePingMethodPrefs.label(global)})",
        "tcp" to "TCP · напрямую", "icmp" to "ICMP · напрямую",
        "proxy_get" to "Proxy GET · через сервер", "proxy_head" to "Proxy HEAD · через сервер")
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Метод пинга подписки") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text("Только для ручной проверки этой подписки. Общий пинг и авто-пинг сохраняют общий метод.")
                choices.forEach { (key, title) ->
                    Row(Modifier.fillMaxWidth().clickable { selected = key },
                        verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = selected == key, onClick = { selected = key })
                        Text(title)
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = { onSave(selected) }) { Text("Сохранить") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } }
    )
}

/** All methods are read once off the UI thread; changing source presentation
 * does not restart a scan or replace a measurement with another method. */
internal data class ListPingHistory(
    val labels: Map<String, Map<String, String>> = emptyMap(),
    val times: Map<String, Map<String, Long>> = emptyMap()
) {
    fun withMeasurements(method: String, values: Map<String, String>, checked: Map<String, Long>): ListPingHistory {
        require(method in SourcePingMethodPrefs.methods && values.keys == checked.keys)
        return copy(labels = labels + (method to (labels[method].orEmpty() + values)),
            times = times + (method to (times[method].orEmpty() + checked)))
    }
}
internal fun readAllListPing(prefs: SharedPreferences, profiles: List<VpnProfile>): ListPingHistory {
    val labels = linkedMapOf<String, Map<String, String>>()
    val times = linkedMapOf<String, Map<String, Long>>()
    SourcePingMethodPrefs.methods.forEach { method ->
        val readings = profiles.mapNotNull { profile ->
            runCatching { readListPing(prefs, profile, method) }.getOrNull()?.let { profile.identity to it }
        }.toMap()
        labels[method] = readings.mapValues { it.value.first }
        times[method] = readings.mapValues { it.value.second }
    }
    return ListPingHistory(labels, times)
}
