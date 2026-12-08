package com.vento.vpn.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

private val UpdateMuted = Color(0xFF9EABC2)
private val UpdateAccent = Color(0xFF9A8CFF)

@Composable
private fun UpdatePanelCard(content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1A2942))
    ) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}

private data class VentoRelease(
    val version: String,
    val notes: String,
    val assetName: String,
    val downloadUrl: String
)

@Composable
fun UpdatesHub(modifier: Modifier) {
    val context = LocalContext.current
    var release by remember { mutableStateOf<VentoRelease?>(null) }
    var status by remember { mutableStateOf("Нажмите «Проверить обновления», чтобы узнать о новой версии.") }
    var busy by remember { mutableStateOf(false) }
    var downloadedFile by remember { mutableStateOf<File?>(null) }
    val installedInfo = remember {
        runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0)
        }.getOrNull()
    }
    val currentVersion = installedInfo?.versionName ?: "неизвестно"
    @Suppress("DEPRECATION")
    val currentVersionCode = installedInfo?.versionCode ?: 0
    fun releaseVersionCode(version: String): Int {
        val parts = version.trimStart('v').split(".").mapNotNull { it.toIntOrNull() }
        return if (parts.size >= 3) parts[0] * 1_000_000 + parts[1] * 1_000 + parts[2] else 0
    }
    fun updateAvailable(candidate: VentoRelease): Boolean =
        releaseVersionCode(candidate.version) > currentVersionCode ||
            (releaseVersionCode(candidate.version) == 0 && candidate.version.trimStart('v') != currentVersion.trimStart('v'))

    fun checkUpdates() {
        if (busy) return
        busy = true
        status = "Проверяем GitHub Releases…"
        Thread({
            val result = runCatching {
                val connection = (URL("https://api.github.com/repos/wolf8711/Vento/releases?per_page=20").openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15000
                    readTimeout = 15000
                    setRequestProperty("Accept", "application/vnd.github+json")
                    setRequestProperty("User-Agent", "Vento-Android-Updater")
                }
                try {
                    if (connection.responseCode !in 200..299) {
                        if (connection.responseCode == 404) throw IllegalStateException("Релизы Vento пока недоступны.")
                        throw IllegalStateException("GitHub вернул HTTP ${connection.responseCode}.")
                    }
                    val releases = org.json.JSONArray(connection.inputStream.bufferedReader().use { it.readText() })
                    val supported = Build.SUPPORTED_ABIS.map { it.lowercase(Locale.ROOT) }
                    val validReleases = (0 until releases.length()).map { releases.getJSONObject(it) }
                        .filter { !it.optBoolean("draft", false) && it.optString("published_at").isNotBlank() }
                        .mapNotNull { item ->
                            val tag = item.optString("tag_name")
                            val versionCode = releaseVersionCode(tag)
                            val assets = item.optJSONArray("assets") ?: return@mapNotNull null
                            val apkAssets = (0 until assets.length()).map { assets.getJSONObject(it) }
                                .filter { it.optString("name").lowercase(Locale.ROOT).endsWith(".apk") }
                            val chosen = apkAssets.firstOrNull { asset ->
                                val name = asset.optString("name").lowercase(Locale.ROOT)
                                supported.any { abi -> name.contains(abi) }
                            } ?: apkAssets.firstOrNull {
                                it.optString("name").lowercase(Locale.ROOT).endsWith("universal.apk")
                            }
                            if (chosen == null) null else Triple(item, chosen, versionCode)
                        }
                    val selectedRelease = validReleases.maxWithOrNull(
                        compareBy<Triple<JSONObject, JSONObject, Int>> { it.third }
                            .thenBy { it.first.optString("published_at") }
                    ) ?: throw IllegalStateException("Не найден опубликованный APK для архитектуры телефона.")
                    val json = selectedRelease.first
                    val chosen = selectedRelease.second
                    val downloadUrl = chosen.optString("browser_download_url")
                    if (!downloadUrl.startsWith("https://github.com/")) {
                        throw IllegalStateException("Ссылка на APK в релизе некорректна.")
                    }
                    VentoRelease(
                        version = json.optString("tag_name", "новая версия"),
                        notes = json.optString("body", "").take(1200),
                        assetName = chosen.optString("name"),
                        downloadUrl = downloadUrl
                    )
                } finally {
                    connection.disconnect()
                }
            }
            Handler(Looper.getMainLooper()).post {
                busy = false
                result.onSuccess {
                    release = it
                    downloadedFile = null
                    status = if (updateAvailable(it)) {
                        "Доступна версия ${it.version}. Текущая версия: $currentVersion (код $currentVersionCode)"
                    } else {
                        "Установлена последняя версия: $currentVersion"
                    }
                }.onFailure {
                    status = it.message ?: "Не удалось проверить обновления."
                }
            }
        }, "Vento-update-check").start()
    }

    fun downloadAndInstall() {
        val selected = release ?: return
        if (busy) return
        busy = true
        status = "Загружаем ${selected.assetName}…"
        Thread({
            val result = runCatching {
                val connection = (URL(selected.downloadUrl).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 20000
                    readTimeout = 30000
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", "Vento-Android-Updater")
                }
                try {
                    if (connection.responseCode !in 200..299) throw IllegalStateException("Ошибка загрузки: HTTP ${connection.responseCode}")
                    val target = File(context.cacheDir, selected.assetName)
                    connection.inputStream.use { input -> target.outputStream().use { output -> input.copyTo(output) } }
                    if (target.length() < 1024L * 1024L) throw IllegalStateException("APK загружен не полностью.")
                    target
                } finally {
                    connection.disconnect()
                }
            }
            Handler(Looper.getMainLooper()).post {
                busy = false
                result.onSuccess { file ->
                    downloadedFile = file
                    status = "Загрузка завершена. Открываем установщик Android…"
                    runCatching {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !context.packageManager.canRequestPackageInstalls()) {
                            status = "Разреши Vento устанавливать APK из этого источника в настройках Android, затем снова нажми «Скачать и установить»."
                            val settingsIntent = Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:${context.packageName}")
                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            context.startActivity(settingsIntent)
                        } else {
                            val uri: Uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                            val intent = Intent(Intent.ACTION_VIEW).apply {
                                setDataAndType(uri, "application/vnd.android.package-archive")
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            context.startActivity(intent)
                        }
                    }.onFailure {
                        status = "APK скачан, но Android не открыл установщик: ${it.localizedMessage}"
                    }
                }.onFailure {
                    status = it.message ?: "Не удалось загрузить APK."
                }
            }
        }, "Vento-update-download").start()
    }

    Column(
        modifier = modifier.padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Обновление приложения", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text("Установка новых версий Vento прямо на телефон", color = UpdateMuted, style = MaterialTheme.typography.bodyMedium)
        }
        UpdatePanelCard {
            Text("Текущая версия", fontWeight = FontWeight.SemiBold)
            Text(currentVersion, color = UpdateAccent, style = MaterialTheme.typography.titleLarge)
            Text(status, color = UpdateMuted, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedButton(onClick = { checkUpdates() }, enabled = !busy) {
                    if (busy && downloadedFile == null) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    else androidx.compose.material3.Icon(Icons.Default.Refresh, contentDescription = null)
                    Spacer(Modifier.size(6.dp))
                    Text("Проверить обновления")
                }
                Button(
                    onClick = { downloadAndInstall() },
                    enabled = !busy && release?.let { updateAvailable(it) } == true
                ) {
                    androidx.compose.material3.Icon(Icons.Default.Download, contentDescription = null)
                    Spacer(Modifier.size(6.dp))
                    Text("Скачать и установить")
                }
            }
        }
        release?.let { available ->
            UpdatePanelCard {
                Text("Релиз ${available.version}", fontWeight = FontWeight.SemiBold)
                Text(available.assetName, color = UpdateAccent, style = MaterialTheme.typography.bodySmall)
                if (available.notes.isNotBlank()) Text(available.notes, color = UpdateMuted, style = MaterialTheme.typography.bodySmall)
            }
        }
        Text(
            "Для обновления поверх установленной версии APK должен быть подписан тем же ключом. После загрузки Android покажет штатное окно установки. Подписки и настройки сохраняются при обычном обновлении.",
            color = UpdateMuted,
            style = MaterialTheme.typography.bodySmall
        )
    }
}
