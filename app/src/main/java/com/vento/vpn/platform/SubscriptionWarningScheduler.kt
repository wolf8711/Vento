package com.vento.vpn.platform

import android.app.NotificationManager
import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import com.vento.vpn.core.profile.sha256ProfileHex
import com.vento.vpn.ui.SubscriptionAlertNotifier
import com.vento.vpn.ui.SubscriptionWarningPolicy
import java.util.concurrent.TimeUnit

/** Opt-in local metadata-only warning. No subscription fetch, DNS, sockets,
 *  VPN start, wake lock or raw provider names in scheduled notifications. */
object SubscriptionWarningScheduler {
    internal const val WORK = "vento-subscription-warning-local"
    private const val PREFS = "vento_subscription_warnings"
    private const val ENABLED = "enabled"
    private const val LAST = "last_warning_hash"
    private val lock = Any()

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(ENABLED, false)

    /** Called off the main thread. The persisted gate is authoritative even
     *  if an old WorkManager job is already running or cancellation is late. */
    fun setEnabled(context: Context, value: Boolean): Boolean = synchronized(lock) {
        val app = context.applicationContext
        val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val old = prefs.getBoolean(ENABLED,false)
        if (!prefs.edit().putBoolean(ENABLED,value).apply {
            if (old != value || !value) remove(LAST)
        }.commit()) return@synchronized false
        if (!value) {
            app.getSystemService(NotificationManager::class.java)?.cancel(SubscriptionAlertNotifier.SCHEDULED_ID)
            // Disable remains effective even if the scheduler reports an error.
            runCatching { WorkManager.getInstance(app).cancelUniqueWork(WORK) }
            return@synchronized true
        }
        try {
            val manager = WorkManager.getInstance(app)
            val work = PeriodicWorkRequestBuilder<SubscriptionWarningWorker>(1, TimeUnit.HOURS)
                .setInitialDelay(1, TimeUnit.HOURS).build()
            manager.enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.KEEP, work).result.get(10,TimeUnit.SECONDS)
            true
        } catch (_: Exception) {
            prefs.edit().putBoolean(ENABLED,false).remove(LAST).commit()
            false
        }
    }

    /** Snapshot a consistent metadata generation; deleted sources are absent.
     *  Include expiry timestamp but not changing remaining seconds or bytes in
     *  the warning signature so a dismissed warning is not repeated hourly. */
    internal fun checkNow(context: Context, now: Long = System.currentTimeMillis()/1000L): Unit = synchronized(lock) {
        val app = context.applicationContext
        val state = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (!state.getBoolean(ENABLED,false)) return@synchronized
        val rows = synchronized(SubscriptionMutationLock.lock) {
            val source = app.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
            // Older installs can have legacy metadata; reuse existing collision-safe migration.
            source.getStringSet("urls",emptySet()).orEmpty().toList().forEach { SubscriptionKey.key(source,it) }
            val snapshot = source.all
            val urls = (snapshot["urls"] as? Set<*>)?.filterIsInstance<String>().orEmpty()
            val days = app.getSharedPreferences("vento_home_layout",Context.MODE_PRIVATE)
                .getInt(SubscriptionWarningPolicy.KEY,SubscriptionWarningPolicy.DEFAULT_DAYS)
            urls.mapNotNull { url ->
                val key = SubscriptionKey.stable(url)
                fun long(prefix: String) = snapshot["${prefix}_$key"] as? Long ?: 0L
                val expiry = long("expire")
                val warning = SubscriptionWarningPolicy.evaluate(now,expiry,long("total"),long("upload"),long("download"),days)
                if (warning.present) listOf(key,if(warning.expired) "expired:$expiry" else if(warning.remainingSeconds!=null) "near:$expiry" else "-",
                    if(warning.quotaExhausted) "exhausted" else if(warning.quotaLow) "low" else "-").joinToString(":") else null
            }.sorted()
        }
        val manager = app.getSystemService(NotificationManager::class.java)
        if (rows.isEmpty()) {
            manager?.cancel(SubscriptionAlertNotifier.SCHEDULED_ID)
            if (state.contains(LAST)) state.edit().remove(LAST).commit()
            return@synchronized
        }
        val fingerprint = sha256ProfileHex(rows.joinToString("\n"))
        if (fingerprint == state.getString(LAST,null)) return@synchronized
        if (SubscriptionAlertNotifier.postScheduled(app,"Vento: подписки требуют внимания",
                "Подписок с предупреждениями: ${rows.size}. Откройте Vento для подробностей.")) {
            state.edit().putString(LAST,fingerprint).commit()
        }
        Unit
    }
}

class SubscriptionWarningWorker(context: Context, params: WorkerParameters) : Worker(context,params) {
    override fun doWork(): Result = try {
        SubscriptionWarningScheduler.checkNow(applicationContext)
        Result.success()
    } catch (_: RuntimeException) { Result.retry() }
}
