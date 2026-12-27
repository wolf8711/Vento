package com.vento.vpn.ui

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll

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
import androidx.compose.material.icons.filled.HourglassEmpty
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import com.vento.vpn.platform.VentoApkInstaller
import com.vento.vpn.platform.isNewReleaseVersion
import com.vento.vpn.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import com.vento.vpn.platform.SubscriptionNetworkBinding
import com.vento.vpn.platform.withPinnedUpdateResponse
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
    var downloadedFile by remember { mutableStateOf<File?>(VentoApkInstaller.cachedApk(context).takeIf { it.isFile }) }
    val installState by VentoApkInstaller.state.collectAsState()
    LaunchedEffect(Unit) {
        val result = withContext(Dispatchers.IO) { runCatching { VentoApkInstaller.restore(context.applicationContext) } }
        result.onFailure { status = "Не удалось восстановить сессию установки: ${it.localizedMessage}" }
    }
    fun openConfirmation(intent: Intent) {
        runCatching { context.startActivity(Intent(intent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            .onFailure { status = "Android не открыл окно подтверждения: ${it.localizedMessage}" }
    }
    LaunchedEffect(installState.confirmation) {
        installState.confirmation?.let { openConfirmation(it) }
    }
    fun installDownloaded(file: File) {
        if (busy) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !context.packageManager.canRequestPackageInstalls()) {
            status = "Разрешите установку APK для Vento, вернитесь и нажмите «Установить скачанный APK»."
            runCatching {
                context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${context.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }.onFailure { status = "Не удалось открыть разрешения Android: ${it.localizedMessage}" }
            return
        }
        busy = true
        status = "Проверяем подпись, останавливаем VPN и готовим обновление…"
        Thread({
            val result = runCatching { VentoApkInstaller.install(context.applicationContext, file) }
            Handler(Looper.getMainLooper()).post {
                busy = false
                status = result.fold({ "APK передан системному установщику." }, { it.message ?: "Не удалось начать установку." })
            }
        }, "Vento-apk-install").start()
    }

    val chooseApk = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && !busy) {
            busy = true
            status = "Проверяем выбранный APK…"
            Thread({
                val result = runCatching {
                    val input = context.contentResolver.openInputStream(uri) ?: error("Не удалось открыть файл.")
                    input.use { VentoApkInstaller.cache(context.applicationContext, it) }
                }
                Handler(Looper.getMainLooper()).post {
                    busy = false
                    result.onSuccess {
                        downloadedFile = it
                        status = "APK проверен. Нажмите «Установить скачанный APK»."
                    }.onFailure { status = it.message ?: "Не удалось прочитать APK." }
                }
            }, "Vento-apk-copy").start()
        }
    }

    fun cancelInstall() {
        if (busy) return
        busy = true
        Thread({
            val result = runCatching { VentoApkInstaller.cancel(context.applicationContext) }
            Handler(Looper.getMainLooper()).post {
                busy = false
                status = result.fold({ "Можно повторить установку без скачивания." }, { it.message ?: "Android не позволил отменить сессию." })
            }
        }, "Vento-apk-cancel").start()
    }
    val installedInfo = remember {
        runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0)
        }.getOrNull()
    }
    val currentVersion = installedInfo?.versionName ?: "неизвестно"
    @Suppress("DEPRECATION")
    val currentVersionCode = installedInfo?.versionCode ?: 0
    fun updateAvailable(candidate: VentoRelease): Boolean =
        isNewReleaseVersion(currentVersion, candidate.version)

    fun checkUpdates() {
        if (busy) return
        busy = true
        release = null
        status = "Проверяем GitHub Releases…"
        Thread({
            val result = runCatching {
                val binding = SubscriptionNetworkBinding.capture(context.applicationContext)
                withPinnedUpdateResponse(binding, "https://api.github.com/repos/wolf8711/Vento/releases/latest",
                    mapOf("Accept" to "application/vnd.github+json", "Cache-Control" to "no-cache")) { response ->
                    if (response.code !in 200..299) {
                        if (response.code == 404) throw IllegalStateException("Опубликованный релиз Vento пока не найден.")
                        throw IllegalStateException("GitHub вернул HTTP ${response.code}.")
                    }
                    val json = JSONObject(requireNotNull(response.body).string())
                    if (json.optBoolean("draft", false) || json.optString("published_at").isBlank()) {
                        throw IllegalStateException("Последний релиз ещё не опубликован.")
                    }
                    val tag = json.optString("tag_name")
                    val assets = json.optJSONArray("assets") ?: throw IllegalStateException("В релизе нет списка файлов.")
                    val supported = Build.SUPPORTED_ABIS.map { it.lowercase(Locale.ROOT) }
                    val apkAssets = (0 until assets.length()).map { assets.getJSONObject(it) }
                        .filter { it.optString("name").lowercase(Locale.ROOT).endsWith(".apk") }
                    val chosen = apkAssets.firstOrNull { asset ->
                        val name = asset.optString("name").lowercase(Locale.ROOT)
                        supported.any { abi -> name.contains(abi) }
                    } ?: apkAssets.firstOrNull {
                        it.optString("name").lowercase(Locale.ROOT).endsWith("universal.apk")
                    } ?: throw IllegalStateException("Для архитектуры телефона APK не найден.")
                    val downloadUrl = chosen.optString("browser_download_url")
                    if (!downloadUrl.startsWith("https://github.com/")) {
                        throw IllegalStateException("Ссылка на APK в релизе некорректна.")
                    }
                    VentoRelease(
                        version = tag.ifBlank { "новая версия" },
                        notes = json.optString("body", "").take(1200),
                        assetName = chosen.optString("name"),
                        downloadUrl = downloadUrl
                    )
                }
            }
            Handler(Looper.getMainLooper()).post {
                busy = false
                result.onSuccess {
                    release = it
                    status = if (updateAvailable(it)) {
                        "Доступна версия ${it.version}. Текущая версия: $currentVersion (код $currentVersionCode)"
                    } else {
                        "Установлена последняя версия: $currentVersion"
                    }
                }.onFailure {
                    release = null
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
                val binding = SubscriptionNetworkBinding.capture(context.applicationContext)
                withPinnedUpdateResponse(binding, selected.downloadUrl) { response ->
                    if (response.code !in 200..299) throw IllegalStateException("Ошибка загрузки: HTTP ${response.code}")
                    val body = requireNotNull(response.body)
                    // Guard before each read as well as cancelling the socket on transition.
                    val guarded = object : java.io.FilterInputStream(body.byteStream()) {
                        override fun read(): Int {
                            binding.requireCurrent()
                            return super.read().also { binding.requireCurrent() }
                        }
                        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                            binding.requireCurrent()
                            return super.read(buffer, offset, length).also { binding.requireCurrent() }
                        }
                    }
                    guarded.use { VentoApkInstaller.cache(context.applicationContext, it, body.contentLength()) }
                }

            }
            Handler(Looper.getMainLooper()).post {
                busy = false
                result.onSuccess { file ->
                    downloadedFile = file
                    status = "APK проверен. Готовим установку…"
                    installDownloaded(file)
                }.onFailure {
                    status = it.message ?: "Не удалось загрузить APK."
                }
            }
        }, "Vento-update-download").start()
    }

    Column(
        modifier = modifier.verticalScroll(rememberScrollState()).padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Обновление приложения", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text("Установка новых версий Vento прямо на телефон", color = UpdateMuted, style = MaterialTheme.typography.bodyMedium)
        }
        UpdatePanelCard {
            Text("Текущая версия", fontWeight = FontWeight.SemiBold)
            Text(currentVersion, color = UpdateAccent, style = MaterialTheme.typography.titleLarge)
            Text("Сборка ${BuildConfig.CI_RUN_NUMBER} · код $currentVersionCode", color = UpdateMuted, style = MaterialTheme.typography.labelSmall)
            Text(status, color = UpdateMuted, style = MaterialTheme.typography.bodySmall)
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = { checkUpdates() },
                    enabled = !busy && installState.sessionId == null,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (busy && downloadedFile == null) androidx.compose.material3.Icon(Icons.Default.HourglassEmpty, contentDescription = "Загрузка", modifier = Modifier.size(16.dp))
                    else androidx.compose.material3.Icon(Icons.Default.Refresh, contentDescription = null)
                    Spacer(Modifier.size(8.dp))
                    Text("Проверить обновления")
                }
                Button(
                    onClick = { downloadAndInstall() },
                    enabled = !busy && installState.sessionId == null && release?.let { updateAvailable(it) } == true,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    androidx.compose.material3.Icon(Icons.Default.Download, contentDescription = null)
                    Spacer(Modifier.size(8.dp))
                    Text("Скачать и установить")
                }
                OutlinedButton(
                    onClick = { chooseApk.launch(arrayOf("*/*")) },
                    enabled = !busy && installState.sessionId == null,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Выбрать APK из файлов")
                }
                downloadedFile?.let { file ->
                    Button(
                        onClick = { installDownloaded(file) },
                        enabled = !busy && installState.sessionId == null,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Установить скачанный APK") }
                }
                installState.externalInstaller?.let { owner ->
                    Text("Android видит другую сессию Vento ($owner). Если она зависла, отмените её в исходном установщике. Vento не может отменить чужую сессию.",
                        color = Color(0xFFFFC247), style = MaterialTheme.typography.bodySmall)
                }
                if (installState.message.isNotBlank()) {
                    Text(installState.message, color = UpdateMuted, style = MaterialTheme.typography.bodySmall)
                }
                installState.confirmation?.let { confirmation ->
                    OutlinedButton(
                        onClick = { openConfirmation(confirmation) },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Подтвердить установку") }
                }
                if (installState.sessionId != null) {
                    OutlinedButton(
                        onClick = { cancelInstall() },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Отменить сессию Vento") }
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
            "Выберите распакованный APK или скачайте релиз. После проверки подписи Vento остановит свой VPN на время обновления и откроет подтверждение Android. Удалять приложение не нужно. Если зависла сессия Vento, отмените её и повторите без скачивания.",
            color = UpdateMuted,
            style = MaterialTheme.typography.bodySmall
        )
    }
}
