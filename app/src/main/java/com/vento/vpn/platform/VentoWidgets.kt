package com.vento.vpn.platform

import android.app.KeyguardManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.widget.RemoteViews
import com.vento.vpn.MainActivity
import com.vento.vpn.R
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** Commands are explicit immutable, one-use launcher capabilities, never public broadcasts. */
internal data class WidgetCommand(val action: QuickTileAction, val fingerprint: String) {
    fun isFresh(context: Context): Boolean =
        WidgetCommands.unlocked(context) &&
            WidgetCommands.snapshot(context).let { it.state.action == action && it.fingerprint == fingerprint }
}

internal data class WidgetSnapshot(val state: QuickTileState, val fingerprint: String)

internal fun widgetClickAllowed(
    issued: String?, received: String?, renderedFingerprint: String?,
    currentFingerprint: String, unlocked: Boolean
): Boolean = unlocked && !issued.isNullOrEmpty() && issued == received &&
    renderedFingerprint == currentFingerprint

internal fun widgetFingerprint(
    live: Boolean, epoch: String?, selectedRaw: String?, action: QuickTileAction, fields: List<Any?>
): String {
    val digest = MessageDigest.getInstance("SHA-256")
    fun add(value: Any?) {
        val bytes = (value?.toString() ?: "").toByteArray(Charsets.UTF_8)
        digest.update(bytes.size.toString().toByteArray(Charsets.UTF_8))
        digest.update(':'.code.toByte())
        digest.update(bytes)
    }
    add(live); add(if (live) epoch else null); add(selectedRaw); add(action)
    fields.forEach(::add)
    return digest.digest().joinToString("") { "%02x".format(it) }
}

internal object WidgetCommands {
    const val EXTRA_TOKEN = "com.vento.vpn.extra.WIDGET_TOKEN"
    const val EXTRA_ID = "com.vento.vpn.extra.WIDGET_ID"
    private const val ACTION_CLICK = "com.vento.vpn.action.WIDGET_CLICK"
    private const val PREFS = "vento_widget_tickets"
    private val pending = AtomicBoolean()
    private val handler = Handler(Looper.getMainLooper())
    private var observed = false
    @Volatile private var serviceEpoch = UUID.randomUUID().toString()
    private val statusKeys = setOf(
        VentoVpnService.KEY_STATE, VentoVpnService.KEY_DESIRED,
        VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID, VentoVpnService.KEY_MANUAL_COMMAND_GENERATION,
        VentoVpnService.KEY_ACTIVE_PROFILE_ID, VentoVpnService.KEY_CONNECTED_AT
    )
    private var statusListener: SharedPreferences.OnSharedPreferenceChangeListener? = null
    private var selectionListener: SharedPreferences.OnSharedPreferenceChangeListener? = null

    internal fun unlocked(context: Context): Boolean =
        context.getSystemService(KeyguardManager::class.java)?.let { !it.isKeyguardLocked && !it.isDeviceLocked } == true

    internal fun snapshot(context: Context): WidgetSnapshot {
        val values = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE).all
        val live = VentoVpnService.serviceLive
        val selected = context.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE).getString("selected", null)
        var state = quickTileState(
            values[VentoVpnService.KEY_STATE] as? String, live,
            values[VentoVpnService.KEY_DESIRED] as? Boolean ?: false,
            values[VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID] != null
        )
        if (state.action == QuickTileAction.START && selected.isNullOrBlank()) {
            state = state.copy(action = QuickTileAction.OPEN)
        }
        // Keep the exact selection/session stamp private. Never put a share
        // link, profile name, endpoint, or subscription URL into RemoteViews.
        return WidgetSnapshot(state, widgetFingerprint(live, serviceEpoch, selected, state.action,
            statusKeys.sorted().map { values[it] }))
    }

    private fun ticketPrefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun tokenKey(id: Int) = "ticket_$id"
    private fun stampKey(id: Int) = "stamp_$id"
    private fun clickIntent(context: Context, id: Int) = Intent(context, MainActivity::class.java)
        .setAction(ACTION_CLICK)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        .putExtra(EXTRA_ID, id)

    @Synchronized fun consume(context: Context, intent: Intent): WidgetCommand? {
        if (intent.action != ACTION_CLICK) return null
        val id = intent.getIntExtra(EXTRA_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
        if (id == AppWidgetManager.INVALID_APPWIDGET_ID) return null
        val prefs = ticketPrefs(context)
        val issued = prefs.getString(tokenKey(id), null) ?: return null
        val received = intent.getStringExtra(EXTRA_TOKEN)
        if (received != issued) return null
        // Invalidate before any command or permission dialog. A valid but stale
        // click opens Vento without changing the route, then renders a new ticket.
        val rendered = prefs.getString(stampKey(id), null)
        if (!prefs.edit().remove(tokenKey(id)).remove(stampKey(id)).commit()) return null
        refresh(context)
        val manager = AppWidgetManager.getInstance(context)
        val provider = manager.getAppWidgetInfo(id)?.provider
        if (provider == null || provider !in providers(context)) return null
        val current = snapshot(context)
        if (!widgetClickAllowed(issued, received, rendered, current.fingerprint, unlocked(context))) return null
        if (current.state.action == QuickTileAction.OPEN) return null
        return WidgetCommand(current.state.action, current.fingerprint)
    }

    private fun providers(context: Context) = listOf(
        ComponentName(context, VentoCompactWidget::class.java),
        ComponentName(context, VentoStatusWidget::class.java)
    )

    @Synchronized private fun ensureObserved(context: Context) {
        if (observed) return
        val app = context.applicationContext
        val status = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key in statusKeys) refresh(app)
        }
        val selection = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key == "selected") refresh(app)
        }
        statusListener = status
        selectionListener = selection
        app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
            .registerOnSharedPreferenceChangeListener(status)
        app.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE)
            .registerOnSharedPreferenceChangeListener(selection)
        observed = true
    }

    fun serviceCreated(context: Context) {
        serviceEpoch = UUID.randomUUID().toString()
        refresh(context)
    }

    /** Passive refresh; never starts the VPN, resolves a host, or reads provider data. */
    fun refresh(context: Context) {
        val app = context.applicationContext
        // A widget is optional. Its launcher or binder must never break the app.
        runCatching { ensureObserved(app) }
        if (pending.compareAndSet(false, true)) handler.post {
            pending.set(false)
            runCatching { renderAll(app) }
        }
    }

    fun refreshNow(context: Context) {
        val app = context.applicationContext
        runCatching { ensureObserved(app); renderAll(app) }
    }

    @Synchronized private fun renderAll(context: Context) {
        val manager = AppWidgetManager.getInstance(context)
        val components = providers(context)
        val compactIds = manager.getAppWidgetIds(components[0])
        val statusIds = manager.getAppWidgetIds(components[1])
        if (compactIds.isEmpty() && statusIds.isEmpty()) return
        val snapshot = snapshot(context)
        compactIds.forEach { render(context, manager, it, true, snapshot) }
        statusIds.forEach { render(context, manager, it, false, snapshot) }
    }

    private fun render(context: Context, manager: AppWidgetManager, id: Int, compact: Boolean, snapshot: WidgetSnapshot) {
        val state = snapshot.state
        val prefs = ticketPrefs(context)
        // Keep a steady widget tappable across ordinary app opens and Android
        // periodic refreshes. Only an actual stamp change or consumption
        // invalidates its immutable one-shot PendingIntent.
        val existing = if (prefs.getString(stampKey(id), null) == snapshot.fingerprint &&
            !prefs.getString(tokenKey(id), null).isNullOrEmpty())
            PendingIntent.getActivity(context, id, clickIntent(context, id),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_NO_CREATE)
        else null
        val click = existing ?: run {
            val token = UUID.randomUUID().toString()
            prefs.edit().putString(tokenKey(id), token).putString(stampKey(id), snapshot.fingerprint).apply()
            PendingIntent.getActivity(context, id,
                clickIntent(context, id).putExtra(EXTRA_TOKEN, token),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_CANCEL_CURRENT)
        }
        val views = RemoteViews(context.packageName,
            if (compact) R.layout.vento_widget_compact else R.layout.vento_widget_status)
        val color = when (state.label) {
            "HTTPS проверен" -> Color.rgb(98, 224, 172)
            "Туннель, без проверки" -> Color.rgb(255, 201, 111)
            else -> Color.rgb(174, 183, 207)
        }
        val short = when (state.label) {
            "HTTPS проверен" -> "HTTPS"
            "Туннель, без проверки" -> "Туннель"
            "Отключено" -> "Выкл."
            "Подключение" -> "Запуск…"
            "Отключение" -> "Стоп…"
            "Проверка" -> "Проверка"
            else -> "Открыть"
        }
        val action = when (state.action) {
            QuickTileAction.START -> "Включить VPN"
            QuickTileAction.STOP -> "Отключить VPN"
            QuickTileAction.OPEN -> "Открыть Vento"
        }
        views.setTextViewText(R.id.widget_state, if (compact) short else state.label)
        views.setTextColor(R.id.widget_state, color)
        views.setImageViewResource(R.id.widget_power, when (state.label) {
            "HTTPS проверен" -> R.drawable.vento_widget_power_verified
            "Туннель, без проверки" -> R.drawable.vento_widget_power_ready
            else -> R.drawable.vento_widget_power
        })
        if (!compact) views.setTextViewText(R.id.widget_action, action)
        views.setContentDescription(R.id.widget_root, "Vento · ${state.label} · $action")
        views.setOnClickPendingIntent(R.id.widget_root, click)
        manager.updateAppWidget(id, views)
    }

    @Synchronized fun delete(context: Context, ids: IntArray) {
        val edit = ticketPrefs(context).edit()
        ids.forEach { id ->
            edit.remove(tokenKey(id)).remove(stampKey(id))
            PendingIntent.getActivity(context, id, clickIntent(context, id),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_NO_CREATE)?.cancel()
        }
        edit.apply()
    }
}

abstract class VentoWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) = WidgetCommands.refreshNow(context)
    override fun onDeleted(context: Context, ids: IntArray) { runCatching { WidgetCommands.delete(context, ids) } }
    override fun onRestored(context: Context, oldIds: IntArray, newIds: IntArray) {
        onDeleted(context, oldIds)
        WidgetCommands.refreshNow(context)
    }
}

class VentoCompactWidget : VentoWidgetProvider()
class VentoStatusWidget : VentoWidgetProvider()
