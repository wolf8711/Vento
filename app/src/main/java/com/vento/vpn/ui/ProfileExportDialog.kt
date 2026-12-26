package com.vento.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.protocol.exportProfileJson
import kotlinx.coroutines.*

@Composable
internal fun ProfileExportDialog(profiles: List<VpnProfile>, dismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snapshot = remember { profiles.toList() }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<String?>(null) }
    fun complete(message: String) {
        Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
        dismiss()
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        val content = pending
        pending = null
        if (uri == null || content == null) {
            busy = false
        } else scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    checkNotNull(context.contentResolver.openOutputStream(uri, "wt"))
                        .bufferedWriter(Charsets.UTF_8).use { it.write(content) }
                }
                complete("Файл сохранён")
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                error = "Не удалось записать файл. Выберите другую папку."
            } finally { busy = false }
        }
    }
    fun export(file: Boolean) {
        if (busy) return
        busy = true
        error = ""
        scope.launch {
            try {
                val payload = withContext(Dispatchers.Default) { exportProfileJson(snapshot) }
                if (file) {
                    pending = payload
                    save.launch("Vento-servers.json")
                } else if (payload.length > 300_000) {
                    error = "Для такого объёма используйте файл."
                } else {
                    val clip = ClipData.newPlainText("Vento", payload)
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean("android.content.extra.IS_SENSITIVE", true)
                    }
                    checkNotNull(context.getSystemService(ClipboardManager::class.java)).setPrimaryClip(clip)
                    complete("Профили скопированы")
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                pending = null
                error = "Не удалось экспортировать все профили."
            } finally { if (pending == null) busy = false }
        }
    }
    AlertDialog(
        onDismissRequest = { if (!busy) dismiss() },
        title = { Text("Экспорт серверов") },
        text = {
            Text(when {
                busy -> "Подготовка JSON…"
                error.isNotBlank() -> error
                else -> "Профилей в JSON sing-box — ${snapshot.size}. В файле и буфере обмена будут пароли и ключи доступа. Храните их в безопасном месте. Группы и адреса подписок в экспорт не входят."
            })
        },
        confirmButton = {
            TextButton(onClick = { export(false) }, enabled = !busy) { Text("Копировать") }
            Button(onClick = { export(true) }, enabled = !busy) { Text("В файл") }
        },
        dismissButton = { TextButton(onClick = dismiss, enabled = !busy) { Text("Отмена") } }
    )
}
