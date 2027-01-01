package com.vento.vpn.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.net.VpnService
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Route
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.*
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.XrayRuntimePolicyStore
import com.vento.vpn.core.routing.AppRoutingStore
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.vento.vpn.core.protocol.SingBoxConfigValidator
import com.vento.vpn.platform.tunnelOptions
import com.vento.vpn.core.profile.VpnProfile
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.diagnostics.UiFrameSampler
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.platform.SubscriptionMutationLock
import com.vento.vpn.platform.TransitionProtection
import com.vento.vpn.platform.PersistedVpnUiStatus
import com.vento.vpn.platform.VpnUiStatusObserver
import com.vento.vpn.platform.AutoConnectCoordinator
import com.vento.vpn.platform.AutoConnectMode
import com.vento.vpn.platform.autoRuns
import com.vento.vpn.core.profile.AutoCandidateScope
import com.vento.vpn.core.profile.providerGroupAutoScope
import com.vento.vpn.core.profile.PresentedSubscriptionGroup

private data class ManualConnectTarget(val profileId: String, val sourceKey: String, val selector: String?) {
    override fun toString() = "ManualConnectTarget(redacted)"
}

private enum class VentoTab(val label: String) {
    HOME("Главная"), SERVERS("Серверы"), PING("Пинг"),
    MORE("Ещё"), ROUTING("Маршрут"), DIAGNOSTICS("Диагностика"), UPDATES("Обновление")
}

@Composable
fun VentoApp(tileAction: com.vento.vpn.platform.QuickTileAction? = null, validateTileAction: () -> Boolean = { true }, onTileHandled: () -> Unit = {}) {
    val context = LocalContext.current
    val uiLogScope = rememberCoroutineScope()
    fun logUiEvent(message: String) {
        uiLogScope.launch(Dispatchers.IO) { DiagnosticsStore(context.applicationContext).add(message) }
    }
    val saveableStateHolder = rememberSaveableStateHolder()
    val navigationPrefs = remember(context) {
        context.getSharedPreferences("vento_navigation", Context.MODE_PRIVATE)
    }
    var tab by rememberSaveable {
        mutableStateOf(
            runCatching {
                VentoTab.valueOf(
                    navigationPrefs.getString("last_tab", VentoTab.HOME.name) ?: VentoTab.HOME.name
                )
            }.getOrDefault(VentoTab.HOME)
        )
    }
    val library = remember { LibrarySession() }
    var pingOrigin by rememberSaveable { mutableStateOf(VentoTab.HOME) }
    LaunchedEffect(tab) { navigationPrefs.edit().putString("last_tab", tab.name).apply() }
    var showProfilesOverlay by remember { mutableStateOf(false) }
    LaunchedEffect(tab, showProfilesOverlay) {
        UiFrameSampler.markScreen(if (showProfilesOverlay) "PROFILES" else tab.name)
    }
    var profileImportAction by rememberSaveable { mutableStateOf("subscription") }
    var homeRefreshToken by remember { mutableIntStateOf(0) }
    var selectedProfileRevision by remember { mutableIntStateOf(0) }
    var vpnState by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
        )
    }
    // A permission dialog can outlive a composition or the selected row.
    // Persist only the requested identity/source, not endpoint credentials.
    var pendingManualProfileId by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingManualSourceKey by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingManualSelector by rememberSaveable { mutableStateOf<String?>(null) }
    // Keep ownership of an outstanding system dialog through recreation, even
    // after cancellation. AUTO's in-memory candidate scope is deliberately not
    // serialized; a restored dialog must not start a replacement scope.
    var permissionStage by rememberSaveable { mutableStateOf(VpnPermissionStage.NONE) }
    var pendingAutoMode by remember { mutableStateOf(AutoConnectMode.FAST) }
    var pendingAutoScope by remember { mutableStateOf<AutoCandidateScope?>(null) }
    var autoPermissionRunning by remember { mutableStateOf(false) }
    val processAuto by autoRuns.state.collectAsState()
    val autoConnectRunning = autoPermissionRunning || processAuto.busy
    var sawProcessAuto by remember { mutableStateOf(false) }
    var vpnMessage by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_MESSAGE, "VPN остановлен") ?: "VPN остановлен"
        )
    }
    LaunchedEffect(processAuto) {
        if (processAuto.busy) {
            sawProcessAuto = true
            vpnMessage = processAuto.message
        } else if (sawProcessAuto) {
            sawProcessAuto = false
            autoPermissionRunning = false
            pendingAutoScope = null
            vpnState = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
            vpnMessage = processAuto.message
            selectedProfileRevision++
        }
    }
    val connected = vpnState == VentoVpnService.STATUS_CONNECTED ||
        vpnState == VentoVpnService.STATUS_TUN_READY ||
        vpnState == VentoVpnService.STATUS_CONNECTING ||
        vpnState == VentoVpnService.STATUS_STOPPING

    DisposableEffect(context) {
        // Reconcile Compose-restored values with the VPN service's persisted state on every
        // fresh composition. The service is authoritative after process recreation.
        VentoVpnService.reconcileOrphanedStatus(context)
        val statusPrefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val observer = VpnUiStatusObserver()
        fun syncPersistedStatus() {
            // Read one atomic SharedPreferences snapshot, not potentially stale
            // extras carried by delayed Android status broadcasts.
            val values = statusPrefs.all
            val snapshot = PersistedVpnUiStatus(
                values[VentoVpnService.KEY_STATE] as? String ?: VentoVpnService.STATUS_DISCONNECTED,
                values[VentoVpnService.KEY_MESSAGE] as? String ?: "VPN остановлен",
                values[VentoVpnService.KEY_UPDATED_AT] as? Long ?: 0L
            )
            observer.accept(snapshot)?.let { latest ->
                vpnState = latest.state
                vpnMessage = latest.message
            }
        }
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key == VentoVpnService.KEY_STATE ||
                key == VentoVpnService.KEY_MESSAGE || key == VentoVpnService.KEY_UPDATED_AT) {
                syncPersistedStatus()
            }
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                if (intent?.action == VentoVpnService.ACTION_STATUS) syncPersistedStatus()
            }
        }
        statusPrefs.registerOnSharedPreferenceChangeListener(listener)
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(VentoVpnService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        // Synchronize after registering to close the observation gap.
        syncPersistedStatus()
        onDispose {
            statusPrefs.unregisterOnSharedPreferenceChangeListener(listener)
            runCatching { context.unregisterReceiver(receiver) }
        }
    }

    fun showTransitionRefused() {
        // Keep the actual active status. A refused switch is not a disconnect or
        // a new successful connection.
        autoPermissionRunning = false
        pendingAutoScope = null
        vpnState = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
            .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            ?: VentoVpnService.STATUS_DISCONNECTED
        vpnMessage = TransitionProtection.BLOCKED_MESSAGE
        logUiEvent("UI_ACTION transition_guard_blocked")
        android.widget.Toast.makeText(context, vpnMessage, android.widget.Toast.LENGTH_LONG).show()
    }

    val launchAutoCoordinator: (AutoConnectMode, AutoCandidateScope) -> Unit = launchAuto@{ mode, scope ->
        if (TransitionProtection.blocksTransition(context)) {
            showTransitionRefused()
            return@launchAuto
        }
        val startingFromOff = !TransitionProtection.activeOrPending(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_STATE, null))
        // The coordinator owns its process lease independently of this Activity.
        // Never start a second worker while an old composition is disappearing.
        if (autoRuns.busy()) {
            autoPermissionRunning = false
            pendingAutoScope = null
            return@launchAuto
        }
        autoPermissionRunning = false
        vpnState = VentoVpnService.STATUS_CONNECTING
        vpnMessage = if (startingFromOff) "AUTO: поиск до запуска VPN · канал ещё не защищён"
            else "Auto: подготовка кандидатов…"
        val appContext = context.applicationContext
        sawProcessAuto = true
        AutoConnectCoordinator.start(
            appContext,
            mode = mode,
            scope = scope,
            switchFromActive = true,
            onProgress = { /* Process state supplies progress to any composition. */ },
            // The coordinator commits the verified winner under its process lease;
            // this UI callback must not re-select a profile after external OFF.
            onFinished = { _, _, _ -> }
        )
    }

    fun clearPendingManualTarget() {
        pendingManualProfileId = null
        pendingManualSourceKey = null
        pendingManualSelector = null
    }

    fun captureManualTarget(expectedProfileId: String? = null): ManualConnectTarget = synchronized(SubscriptionMutationLock.lock) {
        val store = VpnProfileStore(context)
        val selected = checkNotNull(store.selected()) { "Не выбран профиль VPN" }
        check(expectedProfileId == null || selected.identity == expectedProfileId) {
            "Выбранный сервер изменился. Повторите подключение."
        }
        val binding = store.currentManualBinding()
        val source = XrayRuntimePolicyStore(context).selectedSourceKey().orEmpty()
        check(binding == null || store.validatesManualBinding(binding, selected.identity, source, true)) {
            "Группа изменилась. Выберите сервер заново."
        }
        ManualConnectTarget(selected.identity, source, binding)
    }

    fun rememberManualTarget(target: ManualConnectTarget) {
        pendingManualProfileId = target.profileId
        pendingManualSourceKey = target.sourceKey
        pendingManualSelector = target.selector
    }

    fun pendingManualTarget(): ManualConnectTarget? {
        val profile = pendingManualProfileId ?: return null
        val source = pendingManualSourceKey ?: return null
        return ManualConnectTarget(profile, source, pendingManualSelector)
    }

    fun reportCommandFailure(error: Throwable) {
        clearPendingManualTarget()
        TransitionProtection.endHandover(context, TransitionProtection.MANUAL)
        permissionStage = VpnPermissionStage.NONE
        pendingAutoScope = null
        autoPermissionRunning = false
        val failureMessage = "Не удалось запустить VPN: ${error.message.orEmpty()}"
        if (VentoVpnService.recordUnstartedCommandFailure(context, failureMessage)) {
            vpnState = VentoVpnService.STATUS_FAILED
            vpnMessage = failureMessage
        } else {
            // A rejected command cannot paint a live or pending session as failed.
            val status = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
            vpnState = status.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
            vpnMessage = status.getString(VentoVpnService.KEY_MESSAGE, "VPN остановлен").orEmpty()
        }
        logUiEvent("UI_ACTION build=${com.vento.vpn.BuildConfig.CI_RUN_NUMBER} command_failed type=${error.javaClass.simpleName}")
        android.widget.Toast.makeText(context, failureMessage, android.widget.Toast.LENGTH_LONG).show()
    }

    fun requestVpnStart(target: ManualConnectTarget, message: String = "Запуск VPN…", protectedTransition: Boolean = false) {
        clearPendingManualTarget()
        // This is a requested connection, not a confirmed tunnel. Publish the busy
        // UI state before dispatching; the service is still authoritative for CONNECTED.
        vpnState = VentoVpnService.STATUS_CONNECTING
        vpnMessage = message
        val requestedAt = android.os.SystemClock.elapsedRealtime()
        runCatching {
            check(captureManualTarget(target.profileId) == target) { "Выбранная группа или сервер изменились." }
            context.startService(Intent(context, VentoVpnService::class.java)
                .setAction(VentoVpnService.ACTION_START)
                .putExtra(VentoVpnService.EXTRA_EXPECTED_PROFILE_ID, target.profileId)
                .putExtra(VentoVpnService.EXTRA_POLICY_SOURCE_KEY, target.sourceKey)
                .putExtra(VentoVpnService.EXTRA_MANUAL_SELECTOR, target.selector.orEmpty())
                .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION, protectedTransition)
                .putExtra(VentoVpnService.EXTRA_START_REQUEST_ELAPSED, requestedAt))
        }.onSuccess {
            logUiEvent("CONNECT_TIMING stage=ui_start_dispatch ms=${android.os.SystemClock.elapsedRealtime() - requestedAt}")
        }.onFailure(::reportCommandFailure)
    }

    fun restoreActualVpnStatus(message: String) {
        autoPermissionRunning = false
        pendingAutoScope = null
        vpnState = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
            .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            ?: VentoVpnService.STATUS_DISCONNECTED
        vpnMessage = message
    }

    fun cancelAuto(message: String) {
        if (permissionStage == VpnPermissionStage.AUTO_VPN) {
            // Reserve the launcher until its own result arrives; no other
            // request may inherit a canceled consent or a restored AUTO scope.
            permissionStage = VpnPermissionStage.CANCELED_AUTO_VPN
            restoreActualVpnStatus(message)
        } else if (autoRuns.cancel(message)) {
            vpnMessage = message
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val target = pendingManualTarget()
        val scope = pendingAutoScope
        val disposition = permissionStage.vpnResult(
            approved = result.resultCode == Activity.RESULT_OK,
            hasManualTarget = target != null,
            hasAutoScope = scope != null
        )
        if (disposition != VpnPermissionDisposition.IGNORE) {
            permissionStage = VpnPermissionStage.NONE
            when (disposition) {
                VpnPermissionDisposition.START_AUTO -> launchAutoCoordinator(pendingAutoMode, checkNotNull(scope))
                VpnPermissionDisposition.START_MANUAL -> requestVpnStart(checkNotNull(target))
                VpnPermissionDisposition.DENIED -> {
                    clearPendingManualTarget()
                    restoreActualVpnStatus("Разрешение VPN отклонено")
                    android.widget.Toast.makeText(context, vpnMessage, android.widget.Toast.LENGTH_SHORT).show()
                    logUiEvent("UI_ACTION vpn_permission_denied")
                }
                VpnPermissionDisposition.DISCARD -> {
                    clearPendingManualTarget()
                    restoreActualVpnStatus("Запрос подключения отменён или устарел")
                    android.widget.Toast.makeText(context, vpnMessage, android.widget.Toast.LENGTH_SHORT).show()
                    logUiEvent("UI_ACTION vpn_permission_discarded")
                }
                VpnPermissionDisposition.IGNORE -> Unit
            }
        }
    }

    fun beginVpnConnection(expectedProfileId: String? = null, usePending: Boolean = false) {
        if (permissionStage != VpnPermissionStage.NONE || autoRuns.busy()) return
        logUiEvent("UI_ACTION build=${com.vento.vpn.BuildConfig.CI_RUN_NUMBER} connect")
        runCatching {
            val target = if (usePending) checkNotNull(pendingManualTarget()) {
                "Запрос подключения устарел. Выберите сервер."
            } else captureManualTarget(expectedProfileId)
            rememberManualTarget(target)
            val permission = VpnService.prepare(context)
            if (permission == null) requestVpnStart(target) else {
                permissionStage = VpnPermissionStage.MANUAL_VPN
                permissionLauncher.launch(permission)
            }
        }.onFailure(::reportCommandFailure)
    }

    val beginAutoConnection: (AutoConnectMode, AutoCandidateScope) -> Unit = beginAuto@{ mode, scope ->
        if (permissionStage != VpnPermissionStage.NONE || autoRuns.busy()) return@beginAuto
        if (TransitionProtection.blocksTransition(context)) {
            showTransitionRefused()
            return@beginAuto
        }
        logUiEvent("UI_ACTION build=${com.vento.vpn.BuildConfig.CI_RUN_NUMBER} auto mode=$mode count=${scope.identities.size}")
        clearPendingManualTarget()
        pendingAutoMode = mode
        pendingAutoScope = scope
        autoPermissionRunning = true
        runCatching {
            val permission = VpnService.prepare(context)
            if (permission == null) {
                launchAutoCoordinator(mode, scope)
            } else {
                permissionStage = VpnPermissionStage.AUTO_VPN
                permissionLauncher.launch(permission)
            }
        }.onFailure(::reportCommandFailure)
    }
    val autoConnectAction: (AutoConnectMode, AutoCandidateScope) -> Unit = { mode, scope ->
        if (autoPermissionRunning || autoRuns.busy() || permissionStage == VpnPermissionStage.AUTO_VPN) {
            cancelAuto("Auto: запрошена отмена…")
        } else if (permissionStage == VpnPermissionStage.NONE) beginAutoConnection(mode, scope)
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        // VPN connection itself is still allowed if notifications are denied.
        if (permissionStage == VpnPermissionStage.MANUAL_NOTIFICATION) {
            permissionStage = VpnPermissionStage.NONE
            beginVpnConnection(usePending = true)
        }
    }

    val onServerSelected: (VpnProfile) -> Unit = serverSelected@{ profile ->
        if (autoPermissionRunning || autoRuns.busy() || permissionStage == VpnPermissionStage.AUTO_VPN) {
            cancelAuto("AUTO отменён: выбран другой сервер")
            return@serverSelected
        }
        if (permissionStage != VpnPermissionStage.NONE) return@serverSelected
        if (TransitionProtection.blocksProfileSelection(context, profile.identity)) {
            showTransitionRefused()
            return@serverSelected
        }
        logUiEvent("UI_ACTION build=${com.vento.vpn.BuildConfig.CI_RUN_NUMBER} select protocol=${profile.protocol}")
        context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE).edit()
            .remove("home_auto_title_id").remove("home_auto_title").apply()
        selectedProfileRevision++
        VentoVpnService.reconcileOrphanedStatus(context)
        val currentStatus = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val activeIdentity = currentStatus.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
        val actualState = currentStatus.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
        if (actualState in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY, VentoVpnService.STATUS_CONNECTING, VentoVpnService.STATUS_STOPPING)) {
            val target = runCatching { captureManualTarget(profile.identity) }.getOrElse { reportCommandFailure(it); return@serverSelected }
            if (activeIdentity != profile.identity ||
                currentStatus.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, "").orEmpty() != target.sourceKey ||
                currentStatus.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR, null) != target.selector) {
                // The service serializes STOP -> START; do not restart when this exact profile is already active.
                TransitionProtection.beginHandover(context, TransitionProtection.MANUAL)
                runCatching {
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
                        .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION, true))
                }.onSuccess { requestVpnStart(target, "Переключение сервера…", protectedTransition = true) }
                    .onFailure(::reportCommandFailure)
            }
        } else {
            beginVpnConnection(expectedProfileId = profile.identity)
        }
    }

    val toggleVpn = {
        if (autoPermissionRunning || autoRuns.busy() || permissionStage == VpnPermissionStage.AUTO_VPN) {
            // Cancel either the permission-stage request or the running coordinator.
            cancelAuto("Auto: запрошена отмена…")
            logUiEvent("AUTO: отмена запрошена центральной кнопкой")
        } else if (permissionStage != VpnPermissionStage.NONE) {
            // An outstanding system callback still owns its launcher.
            Unit
        } else if (connected) {
            clearPendingManualTarget()
            // Reflect the user's OFF request immediately; native libbox shutdown continues in the service worker.
            vpnState = VentoVpnService.STATUS_STOPPING
            vpnMessage = "Отключение VPN…"
            runCatching {
                context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
            }.onFailure(::reportCommandFailure)
            logUiEvent("VPN: запрошена остановка")
        } else {
            val needsNotificationPermission = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            if (needsNotificationPermission) {
                runCatching {
                    rememberManualTarget(captureManualTarget())
                    permissionStage = VpnPermissionStage.MANUAL_NOTIFICATION
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }.onFailure(::reportCommandFailure)
            } else {
                beginVpnConnection()
            }
            logUiEvent("VPN: запрошено подключение")
        }
    }

    var validatingChanges by remember { mutableStateOf(false) }
    // Validate the effective profile before asking the service to tear down a working TUN.
    val applyVpnChanges: (() -> Unit)? = if (vpnState !in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY) ||
        autoConnectRunning || permissionStage != VpnPermissionStage.NONE || validatingChanges || library.pending != null) null else ({
        if (TransitionProtection.blocksTransition(context)) {
            showTransitionRefused()
        } else if (!validatingChanges) {
            validatingChanges = true
            val status = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
            val generation = status.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L)
            val active = status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
            val activeSource = status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null)
            uiLogScope.launch {
                try {
                    val readyTarget = withContext(Dispatchers.IO) {
                        runCatching {
                            val profile = checkNotNull(VpnProfileStore(context).selected())
                            check(active != null && activeSource != null && active == profile.identity)
                            val target = captureManualTarget(active)
                            check(target.sourceKey == activeSource &&
                                target.selector == status.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR, null))
                            val routing = AppRoutingStore(context).load()
                            val policy = XrayRuntimePolicyStore(context).forProfile(profile, activeSource.ifBlank { null })
                            val config = ProtocolSingBoxConfig.create(profile, fullRoute = true, appRouting = routing, runtimePolicy = policy)
                            SingBoxConfigValidator.requireValid(context.tunnelOptions().applyTo(config))
                            target
                        }.getOrNull()
                    }
                    if (readyTarget == null || autoRuns.busy() || autoConnectRunning || permissionStage != VpnPermissionStage.NONE || library.pending != null ||
                        status.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L) != generation ||
                        active == null || activeSource == null ||
                        status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) != active ||
                        status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null) != activeSource ||
                        status.getString(VentoVpnService.KEY_STATE, null) !in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY) ||
                        VpnService.prepare(context) != null) {
                        android.widget.Toast.makeText(context, "Перезапуск отменён. Проверьте текущий сервер, маршруты и разрешение VPN.", android.widget.Toast.LENGTH_LONG).show()
                    } else if (TransitionProtection.blocksTransition(context)) {
                        showTransitionRefused()
                    } else {
                        TransitionProtection.beginHandover(context, TransitionProtection.MANUAL)
                        runCatching {
                            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
                                .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION, true))
                        }.onSuccess {
                            requestVpnStart(readyTarget, "Применение настроек…", protectedTransition = true)
                            tab = VentoTab.HOME
                        }.onFailure(::reportCommandFailure)
                    }
                } finally { validatingChanges = false }
            }
        }
        Unit
    })

    LaunchedEffect(tileAction) {
        val action = tileAction ?: return@LaunchedEffect
        val permitted = validateTileAction()
        onTileHandled()
        tab = VentoTab.HOME
        showProfilesOverlay = false
        // Recheck after the system unlock/activity launch and use the exact
        // central button action. Never turn OFF into ON because state changed.
        val current = com.vento.vpn.platform.QuickTileCommands.current(context).action
        if (permitted && !autoRuns.busy() && !autoConnectRunning && permissionStage == VpnPermissionStage.NONE && action == current) {
            when (action) {
                com.vento.vpn.platform.QuickTileAction.START -> if (!connected) toggleVpn()
                com.vento.vpn.platform.QuickTileAction.STOP -> if (connected) toggleVpn()
                com.vento.vpn.platform.QuickTileAction.OPEN -> Unit
            }
        }
    }

    fun goBack() {
        if (showProfilesOverlay) {
            showProfilesOverlay = false
            homeRefreshToken++
        } else tab = when (tab) {
            VentoTab.PING -> pingOrigin
            VentoTab.DIAGNOSTICS, VentoTab.UPDATES, VentoTab.ROUTING -> VentoTab.MORE
            else -> VentoTab.HOME
        }
    }
    BackHandler(enabled = showProfilesOverlay || tab != VentoTab.HOME) { goBack() }
    val startGroup: (String, PresentedSubscriptionGroup) -> Unit = { url, group ->
        val scope = providerGroupAutoScope(url, group)
        if (scope.identities.isNotEmpty()) {
            context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE).edit()
                .putString("home_expanded_subscription", url)
                .putBoolean("home_all_subscriptions_collapsed", false).apply()
            showProfilesOverlay = false
            tab = VentoTab.HOME
            homeRefreshToken++
            autoConnectAction(preferredAutoMode(context), scope)
        }
    }

    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Color(0xFF9A8CFF),
            secondary = Color(0xFF62E0CF),
            background = Color(0xFF080D19),
            surface = Color(0xFF111A2B),
            surfaceVariant = Color(0xFF1A2740),
            onSurface = Color(0xFFF4F2FF),
            onSurfaceVariant = Color(0xFFA8B2C7)
        )
    ) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            // Navigation is intentionally kept off the home screen; Settings opens from the gear.
        ) { padding ->
            Box(
                Modifier.fillMaxSize().clipToBounds().then(if (tab == VentoTab.HOME && !showProfilesOverlay) Modifier.pointerInput(tab, showProfilesOverlay) {
                    var horizontalDistance = 0f
                    val threshold = 68.dp.toPx()
                    detectHorizontalDragGestures(
                        onHorizontalDrag = { change, dragAmount ->
                            horizontalDistance += dragAmount
                            change.consume()
                        },
                        onDragEnd = {
                            if (tab == VentoTab.HOME && !showProfilesOverlay) {
                                when {
                                    horizontalDistance >= threshold -> { tab = VentoTab.MORE }
                                    horizontalDistance <= -threshold -> {
                                        profileImportAction = "manage"
                                        showProfilesOverlay = true
                                    }
                                }
                            }
                            horizontalDistance = 0f
                        },
                        onDragCancel = { horizontalDistance = 0f }
                    )
                } else Modifier)
            ) {
                // Keep one catalog and one list-ping controller across destinations.
            Box(
                    Modifier.fillMaxSize()
                ) {
                    saveableStateHolder.SaveableStateProvider(VentoTab.HOME.name) {
                        HomeDashboard(
                            library = library,
                            modifier = androidx.compose.ui.Modifier.padding(padding),
                            refreshFromImport = homeRefreshToken,
                            selectionRevision = selectedProfileRevision,
                            homeVisible = tab == VentoTab.HOME && !showProfilesOverlay,
                            vpnState = vpnState, vpnMessage = vpnMessage,
                            onToggleVpn = toggleVpn,
                            onAutoConnect = autoConnectAction,
                            autoConnectRunning = autoConnectRunning,
                            onOpenServers = { tab = VentoTab.SERVERS },
                            onOpenProfiles = { action -> profileImportAction = action; showProfilesOverlay = true },
                            onOpenPing = { pingOrigin = tab; tab = VentoTab.PING },
                            onOpenSettings = { tab = VentoTab.MORE },
                            onSelectServer = onServerSelected,
                            onSubscriptionScopeChanged = {
                                if ((pendingAutoScope?.subscriptionUrl != null || processAuto.scoped) &&
                                    (autoConnectRunning || permissionStage == VpnPermissionStage.AUTO_VPN)) {
                                    cancelAuto("AUTO отменён: выбрана другая подписка")
                                    logUiEvent("AUTO: отмена из-за смены выбранной подписки")
                                }
                            }
                        )
                    }
                }
                if (!showProfilesOverlay && tab == VentoTab.SERVERS) {
                    saveableStateHolder.SaveableStateProvider(VentoTab.SERVERS.name) {
                        ServersHub(
                            modifier = Modifier.padding(padding), library = library, onBack = { goBack() },
                            onManage = { profileImportAction = "manage"; showProfilesOverlay = true },
                            onAutoGroupSelected = startGroup
                        )
                    }
                }
                if (!showProfilesOverlay && tab in setOf(VentoTab.PING, VentoTab.ROUTING, VentoTab.DIAGNOSTICS, VentoTab.UPDATES)) {
                    Column(Modifier.fillMaxSize().padding(padding)) {
                        TextButton(onClick = { goBack() }) {
                            Icon(Icons.Default.ArrowBack, "Назад")
                            Text(if (tab == VentoTab.PING && pingOrigin == VentoTab.HOME) "Главная" else "Настройки")
                        }
                        Box(Modifier.weight(1f)) {
                            saveableStateHolder.SaveableStateProvider(tab.name) {
                                when (tab) {
                                    VentoTab.PING -> PingHub(Modifier, selectedProfileRevision, library, autoConnectRunning)
                                    VentoTab.ROUTING -> RoutingHub(Modifier, applyVpnChanges)
                                    VentoTab.DIAGNOSTICS -> DiagnosticsHub(Modifier)
                                    VentoTab.UPDATES -> UpdatesHub(Modifier)
                                    else -> Unit
                                }
                            }
                        }
                    }
                }
                if (!showProfilesOverlay && tab == VentoTab.MORE) {
                    saveableStateHolder.SaveableStateProvider(VentoTab.MORE.name) {
                        SettingsHub(
                            onApplyVpn = applyVpnChanges,
                            modifier = Modifier.padding(padding),
                            onOpenProfiles = { profileImportAction = "manage"; showProfilesOverlay = true },
                            onOpenPing = { pingOrigin = tab; tab = VentoTab.PING },
                            onOpenRouting = { tab = VentoTab.ROUTING },
                            onOpenDiagnostics = { tab = VentoTab.DIAGNOSTICS },
                            onOpenUpdates = { tab = VentoTab.UPDATES },
                            onBack = { tab = VentoTab.HOME }
                        )
                    }
                }
            }
            if (showProfilesOverlay) ProfilesHub(
                modifier = Modifier.padding(padding), library = library,
                onDismiss = { goBack() }, initialAction = profileImportAction,
                onAutoGroupSelected = startGroup
            )
        }
    }
}


internal fun preferredAutoMode(context: Context): AutoConnectMode =
    if (context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).getBoolean("precise_auto", false))
        AutoConnectMode.FASTEST else AutoConnectMode.FAST
