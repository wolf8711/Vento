package com.vento.vpn.platform

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.security.MessageDigest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class ApkInstallState(
    val sessionId: Int? = null,
    val message: String = "",
    val confirmation: Intent? = null,
    val externalInstaller: String? = null,
)

/**
 * The APK is copied into a session owned by Vento, not streamed by the
 * external file manager. Only the system installer can replace the app;
 * every commit still requests the user's confirmation.
 */
internal object VentoApkInstaller {
    private const val PREFS = "vento_apk_install"
    private const val SESSION = "session"
    private const val MESSAGE = "message"
    private const val TARGET_VERSION = "target_version"
    private const val PREVIOUS_UPDATE_TIME = "previous_update_time"
    private const val ACTION_RESULT = "com.vento.vpn.UPDATE_INSTALL_RESULT"
    private const val MAX_BYTES = 256L * 1024 * 1024
    private val mutableState = MutableStateFlow(ApkInstallState())
    val state = mutableState.asStateFlow()

    fun cachedApk(context: Context): File = File(context.cacheDir, "vento-update.apk")

    /** Copy to a private, fixed name; never trust a remote or document-provider filename. */
    fun cache(context: Context, input: InputStream, expectedBytes: Long = -1): File {
        val target = cachedApk(context)
        val part = File.createTempFile("vento-update-", ".part.apk", context.cacheDir)
        try {
            var total = 0L
            FileOutputStream(part).use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    check(total <= MAX_BYTES) { "APK слишком большой." }
                    output.write(buffer, 0, count)
                }
                check(total > 0 && (expectedBytes < 0 || total == expectedBytes)) { "APK загружен не полностью." }
                output.fd.sync()
            }
            validate(context, part)
            check(part.renameTo(target)) { "Не удалось сохранить APK." }
            return target
        } finally {
            part.delete()
        }
    }

    @Suppress("DEPRECATION")
    fun validate(context: Context, apk: File): UpdateApkIdentity {
        check(apk.isFile && apk.length() in 1..MAX_BYTES) { "Файл APK не найден или повреждён." }
        val pm = context.packageManager
        // Android 9/10's getPackageArchiveInfo only collects and verifies
        // certificates when the legacy flag is also present. Request both,
        // but continue comparing the modern active APK signer on API 28+.
        // Never fall back to a historical certificate or accept missing signers.
        val flags = if (Build.VERSION.SDK_INT >= 28)
            PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES
        else PackageManager.GET_SIGNATURES
        val candidate = pm.getPackageArchiveInfo(apk.absolutePath, flags)
            ?: error("Не удалось прочитать APK. Распакуйте ZIP и выберите файл .apk.")
        val installed = pm.getPackageInfo(context.packageName, flags)
        val currentIdentity = identity(installed)
        val candidateIdentity = identity(candidate)
        updateApkProblem(currentIdentity, candidateIdentity)?.let { error(it) }
        DiagnosticsStore(context).add("APK_INSTALL validated installed=${currentIdentity.versionCode} candidate=${candidateIdentity.versionCode}")
        return candidateIdentity
    }

    @Suppress("DEPRECATION")
    private fun identity(info: PackageInfo): UpdateApkIdentity {
        val signers = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        val digests = signers.orEmpty().map { signature ->
            MessageDigest.getInstance("SHA-256").digest(signature.toByteArray()).joinToString("") { "%02x".format(it) }
        }.toSet()
        val version = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
        return UpdateApkIdentity(info.packageName, version, digests)
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun ownSessions(context: Context) = context.packageManager.packageInstaller.mySessions
        .filter { it.appPackageName == context.packageName }

    /** Diagnose a visible session belonging to another installer; do not abandon it. */
    private fun externalInstaller(context: Context): String? = runCatching {
        context.packageManager.packageInstaller.allSessions.firstOrNull {
            it.appPackageName == context.packageName && it.installerPackageName != context.packageName
        }?.let { it.installerPackageName ?: "другой установщик" }
    }.getOrNull()

    private fun publish(context: Context, value: ApkInstallState): Boolean {
        val persisted = prefs(context).edit().putInt(SESSION, value.sessionId ?: -1)
            .putString(MESSAGE, value.message).commit()
        mutableState.value = value
        return persisted
    }

    // On app restart, recover only our own install session. An external installer's
    // sessions are not ours to abandon. Do not equate a missing session with success.
    @Synchronized
    fun restore(context: Context) {
        val pending = ownSessions(context).firstOrNull()
        val external = externalInstaller(context)
        val current = mutableState.value
        if (pending != null && pending.sessionId == current.sessionId) {
            mutableState.value = current.copy(externalInstaller = external)
            return
        }
        val saved = prefs(context)
        val storedId = saved.getInt(SESSION, -1)
        if (pending != null) {
            publish(context, ApkInstallState(pending.sessionId,
                "Незавершённая установка. Если окно не открывается, отмените сессию и повторите.", externalInstaller = external))
        } else {
            val message = if (storedId >= 0) {
                val expected = saved.getLong(TARGET_VERSION, -1L)
                val before = saved.getLong(PREVIOUS_UPDATE_TIME, -1L)
                @Suppress("DEPRECATION")
                val info = context.packageManager.getPackageInfo(context.packageName, 0)
                @Suppress("DEPRECATION")
                val actual = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
                if (expected >= 0 && before >= 0 && actual == expected && info.lastUpdateTime > before) {
                    DiagnosticsStore(context).add("APK_INSTALL recovered success version=$actual")
                    "Обновление Vento подтверждено Android (код $actual)."
                } else "Сессия закрыта, успешное обновление не подтверждено. Можно повторить."
            } else saved.getString(MESSAGE, "").orEmpty()
            publish(context, ApkInstallState(message = message, externalInstaller = external))
        }
    }

    /** Staging is intentionally separate from commit so an uncommitted copy can be cleaned up on error. */
    internal fun createStagedSession(context: Context, apk: File): Int {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(apk.length())
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                session.openWrite("base.apk", 0, apk.length()).use { output ->
                    apk.inputStream().use { input -> check(input.copyTo(output) == apk.length()) { "APK изменился при копировании." } }
                    session.fsync(output)
                }
            }
            return id
        } catch (failure: Exception) {
            runCatching { installer.abandonSession(id) }
            throw failure
        }
    }

    /** The APK is local and verified. Release our VPN/core before asking Android to replace this process. */
    private fun stopVpnForUpdate(app: Context) {
        VentoVpnService.reconcileOrphanedStatus(app)
        if (VentoVpnService.serviceLive) {
            DiagnosticsStore(app).add("APK_INSTALL stopping VPN before update")
            app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
            val deadline = SystemClock.elapsedRealtime() + 10_000L
            while (VentoVpnService.serviceLive && SystemClock.elapsedRealtime() < deadline) Thread.sleep(100L)
            check(!VentoVpnService.serviceLive) { "VPN ещё останавливается. Отключите его и повторите установку." }
        }
        VentoProbeSession.stop()
    }

    /** Call on a worker thread; all APK IO and signature verification happen off Main. */
    @Synchronized
    fun install(context: Context, apk: File) {
        val app = context.applicationContext
        val pm = app.packageManager
        if (Build.VERSION.SDK_INT >= 26) check(pm.canRequestPackageInstalls()) { "Разрешите установку APK для Vento." }
        restore(app)
        check(ownSessions(app).isEmpty()) { "Сначала отмените незавершённую сессию Vento." }
        externalInstaller(app)?.let { DiagnosticsStore(app).add("APK_INSTALL external session installer=$it") }
        val target = validate(app, apk)
        stopVpnForUpdate(app)
        @Suppress("DEPRECATION")
        val previousUpdateTime = pm.getPackageInfo(app.packageName, 0).lastUpdateTime
        val id = createStagedSession(app, apk)
        val installer = pm.packageInstaller
        try {
            // Persist the target and previous installation time before committing.
            check(prefs(app).edit().putLong(TARGET_VERSION, target.versionCode)
                .putLong(PREVIOUS_UPDATE_TIME, previousUpdateTime).commit()) { "Не удалось сохранить состояние обновления." }
            // Save the ID before commit; callbacks may arrive immediately, even after restart.
            check(publish(app, ApkInstallState(id, "APK подготовлен. Ожидаю подтверждения Android…"))) {
                "Не удалось сохранить ID установки."
            }
            val callback = Intent(app, VentoUpdateInstallReceiver::class.java).setAction(ACTION_RESULT)
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            val result = PendingIntent.getBroadcast(app, id, callback, flags)
            installer.openSession(id).use { it.commit(result.intentSender) }
            DiagnosticsStore(app).add("APK_INSTALL commit session=$id")
        } catch (failure: Exception) {
            runCatching { installer.abandonSession(id) }
            publish(app, ApkInstallState(message = "Установка не запущена: ${failure.localizedMessage}"))
            throw failure
        }
    }

    /** Explicit retry path; never touches installed app data, nor external installer sessions. */
    @Synchronized
    fun cancel(context: Context) {
        val installer = context.packageManager.packageInstaller
        val sessions = ownSessions(context)
        sessions.forEach { session -> runCatching { installer.abandonSession(session.sessionId) } }
        val remaining = ownSessions(context)
        if (remaining.isNotEmpty()) {
            publish(context, ApkInstallState(remaining.first().sessionId,
                "Android ещё обрабатывает установку. Сессия не отменена; не запускайте вторую."))
            error("Android ещё обрабатывает установку.")
        }
        publish(context, ApkInstallState(message = "Сессия Vento закрыта. Можно повторить установку.", externalInstaller = externalInstaller(context)))
        DiagnosticsStore(context).add("APK_INSTALL cancelled count=${sessions.size}")
    }

    @Suppress("DEPRECATION")
    @Synchronized
    fun receive(context: Context, intent: Intent) {
        if (intent.action != ACTION_RESULT) return
        val id = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        if (id < 0 || id != prefs(context).getInt(SESSION, -1)) return
        val code = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        DiagnosticsStore(context).add("APK_INSTALL result session=$id status=$code")
        when (code) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmation = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                    else intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                publish(context, ApkInstallState(id,
                    if (confirmation != null) "Подтвердите обновление в окне Android." else "Android не вернул окно подтверждения. Отмените сессию и повторите.",
                    confirmation))
            }
            PackageInstaller.STATUS_SUCCESS -> publish(context, ApkInstallState(message = "Android подтвердил обновление Vento."))
            else -> {
                val status = when (code) {
                    PackageInstaller.STATUS_FAILURE_ABORTED -> "Установка отменена."
                    PackageInstaller.STATUS_FAILURE_BLOCKED -> "Android заблокировал установку."
                    PackageInstaller.STATUS_FAILURE_CONFLICT -> "Конфликт пакета или подписи."
                    PackageInstaller.STATUS_FAILURE_STORAGE -> "Не хватает места для установки."
                    PackageInstaller.STATUS_FAILURE_INVALID -> "Android не принял APK."
                    PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "APK несовместим с устройством."
                    else -> "Android не завершил установку (код $code)."
                }
                val detail = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty().take(240)
                publish(context, ApkInstallState(message = listOf(status, detail).filter { it.isNotBlank() }.joinToString(" ")))
            }
        }
    }
}

/** Explicit, non-exported receiver for results sent via our mutable PendingIntent. */
class VentoUpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        VentoApkInstaller.receive(context, intent)
    }
}
